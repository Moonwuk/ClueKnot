"""Shared application context and serialization helpers.

A single :class:`AppContext` bundles the settings, scope manager, rate governor
and HTTP client so every tool draws on the same rate limit and scope state.
"""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass, field

from .audit import AuditLog, setup_logging
from .auth import AuthContext
from .config import Settings, load_settings
from .findings import FindingsStore
from .flags import FlagStore, parse_subject, target_key
from .intel.oast import OastStore
from .intel.oast_server import CallbackServer
from .intercept import HistoryStore
from .journal_state import JournalView, open_stores
from .memory import MemoryStore
from .monitor import SnapshotStore
from .net.http import HttpClient
from .net.ratelimit import Governor
from .programs import ProgramStore
from .runs import RunStore
from .scope import ScopeManager
from .serialization import to_dict as to_dict
from .telemetry.collector import TelemetryCollector


@dataclass
class AppContext(JournalView):
    settings: Settings
    scope: ScopeManager
    governor: Governor
    http: HttpClient
    findings: FindingsStore
    auth: AuthContext
    oast: OastStore
    snapshots: SnapshotStore
    audit: AuditLog
    programs: ProgramStore
    history: HistoryStore
    memory: MemoryStore
    telemetry: TelemetryCollector
    runs: RunStore
    oast_server: CallbackServer | None = None
    flags: FlagStore = field(default_factory=FlagStore)

    def flag_subject(self, subject: str, *, target: str = "", run_id: str = "") -> str:
        """Resolve mirror aliases. For writes, verify the saved object and its owner."""
        kind, record_id = parse_subject(subject)
        if kind == "memory":
            item = self.memory.get(record_id)
            if item and item["finding_id"] is not None:
                record_id = item["finding_id"]
                kind = "finding"
                subject = f"finding:{record_id}"
            elif target and (not item or not item["target"]
                             or (item.get("run_id") and item["run_id"] != run_id)
                             or target_key(item["target"]) != target_key(target)):
                raise ValueError("memory item must exist and match the flag target and owning run")
        if target and kind == "finding":
            finding = self.findings.get(record_id)
            if (not finding or finding.run_id != run_id
                    or target_key(finding.target) != target_key(target)):
                raise ValueError("finding must exist and match the flag target and run")
        if target and kind == "artifact":
            if not run_id:
                raise ValueError("an artifact mark requires its run_id")
            self.runs.get_artifact(run_id, record_id)
        return subject

    def memory_brief(self, target: str, *, project: str = "", run_id: str | None = None) -> dict:
        data = self.memory.brief(target, run_id=run_id)
        self.flags.annotate(project, "memory", data["findings"] + data["lead_items"],
                            run_id=run_id or "")
        return data


def build_context(settings: Settings | None = None) -> AppContext:
    settings = settings or load_settings()
    if settings.state_dir and settings.state_dir != ":memory:":
        from .persistence import check_journal_root
        check_journal_root(settings.state_dir, prepare=True)
    setup_logging()
    scope = ScopeManager(enforce=settings.enforce_scope, block_private=settings.block_private)
    for entry in settings.scope:
        scope.add(entry)
    for entry in settings.scope_exclude:
        scope.exclude(entry)
    governor = Governor(rate=settings.rate_limit, max_concurrency=settings.max_concurrency)
    auth = AuthContext()
    programs = ProgramStore(state_dir=settings.state_dir or None)
    # If a program was persisted as active, apply its scope so a restart resumes
    # the same engagement rather than an empty scope.
    active = programs.active
    if active is not None:
        for entry in active.scope:
            scope.add(entry)
        for entry in active.scope_exclude:
            scope.exclude(entry)
    # Runtime scope additions (scope_add/scope_exclude) persist across restarts
    # in <state_dir>/scope.json so an engagement resumed mid-flight keeps its
    # authorization surface (gap B4 of the 2026-10-29 MoonMCP study).
    from .scope import apply_persisted_scope, persisted_scope_path  # local import: no cycle
    apply_persisted_scope(scope, persisted_scope_path(settings.state_dir or None))

    def _request_headers() -> dict[str, str]:
        # The active program's bug-bounty header + User-Agent, with engagement
        # credentials layered on top (auth wins on a key collision). Merged into
        # every in-scope request by the HTTP client.
        merged = dict(programs.active_headers())
        merged.update(auth.merged_headers())
        return merged

    # OPSEC engine: always on — browser-like headers + jitter for every request,
    # even without an active program (stealth is not optional). The BB header
    # itself arrives via auth_provider from the active program; OpsecEngine only
    # adds it too when one was active at build time (dict merge = no duplicate).
    from .opsec import OpsecConfig, OpsecEngine
    opsec_engine = OpsecEngine(OpsecConfig(
        bb_header_name=(active.header_name or "") if active else "",
        bb_header_value=(active.header_value or "") if active else "",
    ))

    # Proxy rule engine: the same singleton the proxy_rules MCP tool drives,
    # so rules registered via proxy_rules(action='add') apply to every request
    # sent through the unified egress (HttpClient).
    from .web.proxy_rules import get_engine as _get_proxy_engine
    proxy_engine = _get_proxy_engine()

    with ExitStack() as opened:
        journal = open_stores(opened, settings.state_dir or None, AuditLog.from_env())
        http = HttpClient(
            governor,
            user_agent=settings.user_agent,
            default_timeout=settings.timeout,
            connect_pin=scope.resolve_pin,
            auth_provider=_request_headers,
            opsec=opsec_engine,
            proxy_rules=proxy_engine,
            telemetry=journal.telemetry,
        )
        ctx = AppContext(
            settings=settings, scope=scope, governor=governor, http=http,
            findings=journal.findings, auth=auth, oast=OastStore.from_env(),
            snapshots=SnapshotStore(state_dir=settings.state_dir or None),
            audit=journal.audit, programs=programs, history=HistoryStore(),
            memory=journal.memory, telemetry=journal.telemetry,
            runs=journal.runs, flags=journal.flags,
        )
        from .execution import current_execution

        def _finding_run() -> str | None:
            execution = current_execution()
            return execution.run_id if execution is not None and execution.ctx is ctx else None

        ctx.findings.run_id_provider = _finding_run
        ctx.findings.on_record = lambda finding: ctx.telemetry.record_finding(finding.severity, finding.type)
        opened.pop_all()  # The completed context now owns these handles.
        return ctx
