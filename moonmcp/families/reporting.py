"""Reporting tool family. Public signatures and payloads remain compatible."""

from __future__ import annotations

import asyncio
import csv
import io
from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import asdict
from typing import TYPE_CHECKING, Any

from .. import __version__
from .. import cvss as cvssmod
from .. import leadpipe as leadpipemod
from .. import metrics as metricsmod
from .. import obsidian as obsidianmod
from ..findings import StaleDecisionError
from ..journal_state import JournalView
from ..report import csv_export, external, sarif
from ..report.autofix import RemediationGenerator
from ..report.markdown import render_vulnerability_md
from ..report.mirror import sync_finding
from ..report.privacy import counts_only, export_copy, share_row
from ..report.review import coverage_summary, fingerprint
from ..reporting import format_sarif
from ..scope import normalize_target
from ..serialization import to_dict
from . import local_registration

if TYPE_CHECKING:
    from ..context import AppContext


def _exported_ids(result: dict[str, Any]) -> Counter[str] | None:
    """Compare identities, including multiplicity, without logging any row data."""
    try:
        if result["format"] == "csv":
            reader = csv.DictReader(io.StringIO(result["csv"], newline=""), strict=True)
            if not reader.fieldnames or "id" not in reader.fieldnames:
                return None
            return Counter(row["id"] for row in reader)
        if result["format"] == "sarif":
            runs = result["sarif"]["runs"]
            if not runs:
                return None
            return Counter(str(row["properties"]["moonmcp"]["id"])
                           for run in runs for row in run["results"])
        return Counter(str(row["id"]) for row in result["findings"])
    except (csv.Error, KeyError, TypeError):
        return None


def register_resource(mcp: Any, get_context: Callable[[], JournalView]) -> Callable[[], str]:
    @mcp.resource("findings://current")
    def findings_resource() -> str:
        """The session's recorded findings (severity-ranked) with a summary."""

        import json

        return json.dumps(get_context().findings.as_dict(), indent=2)

    return findings_resource


def register_documents(
    mcp: Any, safe_tool: Callable, get_context: Callable[[], JournalView],
) -> tuple[Callable[..., Awaitable[dict]], Callable[..., Awaitable[dict]]]:
    """Bind the two offline document readers in their original order."""
    @local_registration(mcp, safe_tool)
    async def render_finding_md(finding_id: int, project: str = "") -> dict:
        """Render a single finding as structured markdown (Strix-style report).

        Fields: ID, Severity, Target, Endpoint, CVE, CWE, CVSS, Description,
        Impact, Technical Analysis, PoC, Remediation, Suggested Fix.

        Pass a finding_id from list_findings. No network.
        """
        ctx = get_context()
        finding = ctx.findings.get(finding_id)
        if finding is None:
            return {"error": "not_found", "detail": f"Finding #{finding_id} not found"}
        item = asdict(finding)
        ctx.flags.annotate(project, "finding", [item])
        markdown = render_vulnerability_md(item)
        ctx.audit.record("render_finding_md", tool="render_finding_md", decision="export", count=1)
        return {"finding_id": finding_id, "markdown": markdown}

    @local_registration(mcp, safe_tool)
    async def generate_remediation(finding_id: int, code_context: str | None = None) -> dict:
        """**Auto-fix & Remediation** — generate concrete, vulnerability-class-
        specific remediation text (and optionally a suggested code patch) for a
        recorded finding.

        Uses the OWASP Cheat Sheets (120 sheets) as the authoritative reference,
        supplemented by built-in templates for each vulnerability class:

        - **SQLi** → parameterized queries / prepared statements
        - **XSS** → context-aware output encoding + CSP
        - **SSRF** → URL allowlist + metadata IP blocking
        - **IDOR/BOLA** → object-level authorization checks
        - **CSRF** → synchronizer tokens + SameSite cookies
        - **XXE** → disable external entity resolution
        - **SSTI** → logic-less templates / sandboxing
        - **Command Injection** → safe APIs (no shell)
        - ...and 20+ more classes.

        Pass a ``finding_id`` from ``list_findings``. Optionally pass
        ``code_context`` (the vulnerable source code snippet) to also receive a
        suggested unified-diff code patch.

        No network — reads the findings store and the local OWASP cheat sheet
        knowledge base.
        """

        ctx = get_context()
        # Preserve the journal's listing rules for grouped drafts.
        finding = None
        for row in ctx.findings.list():
            item = row if isinstance(row, dict) else vars(row)
            if item.get("id") == finding_id:
                finding = item
                break
        if finding is None:
            return {"error": "not_found", "detail": f"Finding #{finding_id} not found"}

        gen = RemediationGenerator()
        remediation = gen.generate_remediation(finding)

        result: dict[str, Any] = {
            "finding_id": finding_id,
            "vulnerability_type": finding.get("type", ""),
            "severity": finding.get("severity", ""),
            "target": finding.get("target", ""),
            "remediation": remediation,
        }

        if code_context:
            patch = gen.generate_patch(finding, code_context)
            result["suggested_patch"] = patch

        return result

    return render_finding_md, generate_remediation


def register_csv(
    mcp: Any, safe_tool: Callable, get_context: Callable[[], JournalView],
) -> Callable[..., Awaitable[dict]]:
    """Bind the legacy CSV export at its original position in the tool list."""
    @local_registration(mcp, safe_tool)
    async def export_csv(target: str | None = None,
                         severity: str | None = None) -> dict:
        """Legacy six-column CSV. Use export_findings(format="csv") for verdicts, runs and flags."""

        ctx = get_context()
        findings = ctx.finding_view(target, severity)["findings"]
        csv_text = csv_export.render_findings_csv(findings)
        ctx.audit.record("export_csv", tool="export_csv", decision="export", count=len(findings))
        return {"format": "csv", "count": len(findings), "csv": csv_text}

    return export_csv


def register(mcp: Any, safe_tool: Callable, get_context: Callable[[], AppContext], _host_key: Callable[[str], str]) -> dict[str, Callable]:
    """Bind tools to this server; imports do not register or create context."""
    exported: dict[str, Callable] = {}
    local = local_registration(mcp, safe_tool, exported)

    @local
    async def add_finding(target: str, severity: str, title: str, detail: str = "",
                          evidence: str = "", type: str = "manual", run_id: str = "",
                          idempotency_key: str = "", cwe: str = "", confidence: str = "",
                          confidence_reason: str = "", source_tool: str = "") -> dict:
        """Record a finding in the persistent findings store (severity: critical/high/
        medium/low/info). Findings are also readable via the `findings://current`
        resource, list_findings and export_findings. Use recorded.id for finding:<id> flags.
        Optional CWE and self-reported source_tool are labels. Confidence (low, medium,
        high) requires a reason. None of these fields confirms the finding.
        Reuse idempotency_key for retries within this run. A pending sync is saved
        and retried on restart. Managed execution associates the current run automatically.
        """

        from datetime import datetime, timezone

        ctx = get_context()
        from ..execution import current_execution, target_in_run

        execution = current_execution()
        if execution is not None and execution.ctx is ctx:
            if run_id and run_id != execution.run_id:
                raise ValueError("finding run must match the executing run")
            run_id = execution.run_id
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        tgt = target.strip() if "://" in target else target.strip().lower()
        if run_id:
            if not target_in_run(target, ctx.runs.get(run_id)["target"]):
                raise ValueError("finding target must match its run target")
        f = ctx.findings.add(target=tgt, severity=severity, title=title,
                             detail=detail, evidence=evidence, type=type, source="manual",
                             created_at=ts, run_id=run_id or None, mirror=True,
                             idempotency_key=idempotency_key, cwe=cwe, confidence=confidence,
                             confidence_reason=confidence_reason, source_tool=source_tool)
        # Refer to the durable row without copying free text into a second log.
        ctx.audit.record("add_finding", tool="add_finding", finding_id=f.id,
                         decision="record", severity=f.severity)
        mid = sync_finding(ctx.findings, ctx.memory, f, _host_key)
        return {"recorded": to_dict(f), "subject": f"finding:{f.id}", "memory_id": mid,
                "sync": "pending" if mid is None else "complete",
                "summary": ctx.findings.summary(run_id=f.run_id or None)}

    @local
    async def promote_lead(target: str, kind: str, detail: str = "", evidence: str = "",
                           severity: str = "medium", record: bool = True) -> dict:
        """**Lead → PoC pipeline.** Turn an edge-probe's `review` lead into a confirmation
        plan: classifies the lead by `kind` (e.g. `multistep_bola`, `step_skip`,
        `value_tampering`, `race`, `path_bypass`, `cache_deception`, `sqli`, `ssrf`, …),
        routes it (**confirm_finding** for injection classes, **side-effect
        re-observation** for logic/authz/financial, a **Strix** PoC brief for smuggling),
        and states exactly what "confirmed" looks like. With `record`, files the lead into
        the findings store + shared memory so it's tracked and shared across agents. This is
        the bridge that converts the honest `review` leads into proven findings. Offline; no
        traffic. See `business_logic_hunt` for the hunting side.
        """

        from datetime import datetime, timezone

        ctx = get_context()
        tgt = target.strip()
        plan = leadpipemod.confirmation_plan(kind, tgt, detail)
        out: dict = {"target": tgt, **plan}
        if record:
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            store_target = normalize_target(tgt) if "://" in tgt else tgt.lower()
            f = ctx.findings.add(target=store_target, severity=severity,
                                 title=f"Lead ({plan['family']}): {plan['kind']} on {tgt}",
                                 type="lead", detail=detail, evidence=evidence,
                                 source="promote_lead", created_at=ts)
            # A lead is observed/asserted-by-a-tool, not a vetted conclusion → untrusted.
            mid = ctx.memory.add(kind="lead", title=f"{plan['kind']} on {tgt}",
                                 body=(detail or evidence or plan["confirmed_when"]),
                                 target=store_target, severity=severity, source="promote_lead",
                                 trust="untrusted", provenance="tool", tags=f"lead,{plan['family']}",
                                 created_at=ts, finding=f)
            out["recorded"] = {"finding_id": f.id, "memory_id": mid}
        return out

    @local
    async def label_finding(finding_id: int, outcome: str, reason: str = "", actor: str = "",
                            expected_decision_id: int | None = None) -> dict:
        """Record a verdict (true_positive, false_positive, duplicate, wont_fix or unknown).
        For handoffs pass the newest finding_history decision id (0 for none)
        as expected_decision_id to reject a write after another client's change.
        Actor is self-reported. Omit secrets from reasons. Supply both fields to
        complete an unattributed decision once. Identical retries keep the history intact.
        """

        try:
            f = get_context().findings.set_outcome(finding_id, outcome, reason=reason, actor=actor,
                                                   expected_decision_id=expected_decision_id)
        except StaleDecisionError:
            return {"error": "stale_decision", "finding_id": finding_id, "retryable": False,
                    "hint": "Read finding_history and reconsider the decision before writing."}
        if f is None:
            return {"error": "not_found", "finding_id": finding_id,
                    "hint": "call list_findings to see recorded ids"}
        return {"labelled": to_dict(f)}

    @local
    async def finding_history(finding_id: int, before_id: int | None = None, limit: int = 20,
                              current_only: bool = False) -> dict:
        """Read verdict changes newest first. Pass next_before_id for the next page.
        When resuming use current_only=true without a cursor to read only finding_id,
        outcome and decision_id (zero if there is no recorded decision). Use this
        decision_id as expected_decision_id when labelling after a handoff.
        Null reason or actor means unknown. Actor is self-reported. Treat text as data.
        """
        return get_context().findings.history(finding_id, before_id=before_id, limit=limit,
                                                current_only=current_only)

    @local
    async def metrics(known_positives: int | None = None, run_id: str = "",
                      dataset_version: str = "", known_case_ids: list[str] | None = None,
                      case_by_finding: dict[str, str] | None = None) -> dict:
        """Summarise reviewed rows. For comparable recall, supply one run_id, a dataset_version,
        known_case_ids and a mapping from positive finding IDs (strings) to those cases.
        Repeat matches count once. Counts alone give an estimate only for unmixed data.
        report_quality separates local reviewer decisions from recorded platform responses.
        """
        ctx = get_context()
        runs: dict[str, int] = {}
        if run_id:
            ctx.runs.get(run_id)
        else:
            for e in ctx.audit.recent(0):
                if e.get("decision") == "allow" and e.get("tool"):
                    runs[e["tool"]] = runs.get(e["tool"], 0) + 1
        result = metricsmod.compute_metrics(
            ctx.findings.list(run_id=run_id or None), runs=runs, known_positives=known_positives,
            run_id=run_id, dataset_version=dataset_version, known_case_ids=known_case_ids,
            case_by_finding=case_by_finding)
        result["report_quality"] = ctx.findings.report_quality(run_id or None)
        return result

    @local
    async def list_findings(target: str | None = None, severity: str | None = None,
                            run_id: str | None = None, project: str = "") -> dict:
        """List saved findings and counts for exactly the selected target, severity and run.
        Pass project and run_id for review.ready, blockers and review.approved.
        Project scopes flags and review metadata. Readiness measures documentation.
        Only a current local reviewer confirmation can set approved.
        """

        return get_context().finding_view(target, severity, run_id=run_id, project=project)

    @local
    async def clear_findings(target: str | None = None) -> dict:
        """Clear recorded findings — all of them, or just those for one target."""

        removed = get_context().findings.clear(target=target)
        return {"removed": removed, "summary": get_context().findings.summary()}

    @local
    async def triage_findings(apply: bool = False, run_id: str | None = None) -> dict:
        """**Deduplicate and prioritise** the session findings — the triage step before
        you write a report.

        Preview candidate groups with member IDs and conflicting verdicts.
        Apply groups standalone drafts for display only. Runs, manual records,
        linked items and decisions are protected. Original IDs remain readable.
        """
        ctx = get_context()
        out: dict[str, Any] = {}
        if apply:
            reserved = ctx.flags.marked_findings() | ctx.memory.mirrored_findings()
            out["deduped"] = ctx.findings.dedupe(run_id=run_id, protected=reserved)
        out["triage"] = ctx.findings.triage(run_id=run_id)
        return out

    @local
    async def review_external_report(source: str = "", report_id: str = "",
                                     expected_revision: str = "") -> dict:
        """Review saved external reports offline (Strix, SARIF). Counts only.

        No arguments lists formats and configuration. Give source to list shared
        aliases in MOONMCP_REPORTS_DIR, then source and report_id for a summary.
        Pass expected_revision to reject a changed copy. Null means unknown.
        Process completion does not prove coverage. No execution or journal import.
        """
        return await asyncio.to_thread(external.review, source, report_id, expected_revision)

    @local
    async def cvss_score(vector: str | None = None, av: str | None = None, ac: str | None = None,
                         pr: str | None = None, ui: str | None = None, s: str | None = None,
                         c: str | None = None, i: str | None = None, a: str | None = None) -> dict:
        """Compute a **CVSS 3.1 base score** + severity band from a `vector`
        (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) and/or individual metrics
        (`av`/`ac`/`pr`/`ui`/`s`/`c`/`i`/`a`), so a confirmed finding carries a
        defensible standard severity. Metrics you omit default to a conservative
        low-impact base (C/I/A = None). Offline — pure calculation.
        """

        metrics = {k: v for k, v in (("AV", av), ("AC", ac), ("PR", pr), ("UI", ui),
                                     ("S", s), ("C", c), ("I", i), ("A", a)) if v}
        return cvssmod.base_score(metrics or None, vector=vector)

    @local
    async def export_obsidian(out_dir: str | None = None, include_kb: bool = True,
                              canvas: bool = True, engagement: str = "engagement",
                              dedupe: bool = True, run_id: str | None = None,
                              project: str = "") -> dict:
        """Export the session into an **Obsidian vault** as a navigable knowledge
        graph: a Home MOC, one note per asset and finding (cross-linked, tagged by
        severity), and — with `include_kb` — the knowledge bases as a linked web
        (each vulnerability `[[wikilinks]]` to its **root cause**), plus an Obsidian
        **Canvas** (`.canvas`) graph. Also emits a Graphify-style `graph.json`
        (NetworkX node-link, provenance-tagged edges) and a `GRAPH_REPORT.md`
        ("god nodes"). By default `dedupe` collapses duplicate findings first so the
        graph stays clean. Filter by run_id and pass project to include its flags. Writes to
        an empty or new `out_dir` (or MOONMCP_VAULT_DIR, else ./moonmcp-vault).
        Choose a new folder for each snapshot. Local files only.
        """

        import os

        ctx = get_context()
        root = out_dir or os.environ.get("MOONMCP_VAULT_DIR") or os.path.join(os.getcwd(), "moonmcp-vault")
        rows = ctx.findings.list(run_id=run_id)
        src = ctx.findings.unique(rows) if dedupe else rows
        findings = [asdict(f) for f in src]
        ctx.flags.annotate(project, "finding", findings, run_id=run_id or "")
        inj: list[dict] | None = None
        vulns: list[dict] | None = None
        rc: list[dict] | None = None
        tech: list[dict] | None = None
        if include_kb:
            from ..knowledge.injections_data import INJECTIONS
            from ..knowledge.techniques_data import TECHNIQUES
            from ..knowledge.vulns_data import ROOT_CAUSES, SERVER_SIDE_VULNS

            inj, tech, rc, vulns = INJECTIONS, TECHNIQUES, ROOT_CAUSES, SERVER_SIDE_VULNS
        manifest = obsidianmod.build_vault(
            root, engagement=engagement, findings=findings, injections=inj, vulns=vulns,
            root_causes=rc, techniques=tech, want_canvas=canvas,
        )
        if dedupe:
            manifest["duplicates_folded"] = len(rows) - len(src)
        ctx.audit.record("export_obsidian", tool="export_obsidian", count=len(findings), decision="write")
        return manifest

    @local
    async def surface_diff(name: str, items: list[str]) -> dict:
        """Track how the attack surface **changes** over time. Pass a snapshot `name`
        (e.g. `acme-subdomains`) and the current list of `items` (subdomains, live
        hosts, endpoints, params). The first call sets the baseline; every later call
        returns only what was **added** / **removed** since last time — the fresh,
        under-competed surface. Persists across runs if MOONMCP_STATE_DIR is set.
        """

        return get_context().snapshots.diff(name, items)

    @local
    async def surface_snapshots(clear: str | None = None) -> dict:
        """List the tracked surface snapshots (name → item count), or clear one by
        name (or all with `clear="*"`).
        """

        ctx = get_context()
        if clear is not None:
            removed = ctx.snapshots.clear(None if clear == "*" else clear)
            return {"cleared": removed, "snapshots": ctx.snapshots.names()}
        return {"snapshots": ctx.snapshots.names()}

    @local
    async def export_findings(format: str = "sarif", target: str | None = None,
                              severity: str | None = None,
                              enhanced: bool = True, run_id: str | None = None,
                              project: str = "", ready_only: bool = False,
                              approved_only: bool = False, audience: str = "internal") -> dict:
        """Export counts only (summary), or masked copies as json, csv or sarif.

        For transfer use audience=share for fixed fields without targets, notes, flags or
        evidence. Internal (default) includes masked previews for local review.
        Use summary to exclude all free text. Masking is best effort. Evidence
        previews are capped at 2000 characters. Filter by target, severity
        or run_id. Set project to include its flag references on the selected rows.
        ready_only requires a project and run_id. It selects attributed true_positive
        decisions with evidence and current dependencies. Check selection.coverage
        separately. Set approved_only for a final copy with a current local human review.
        It implies ready_only. Neither option submits anything to a platform.
        """

        ctx = get_context()
        if audience not in ("internal", "share"):
            raise ValueError("audience must be internal or share")
        fmt = format.strip().lower()
        if fmt not in {"summary", "json", "csv", "sarif"}:
            return {"error": "invalid_input", "detail": "Expected summary, json, csv or sarif"}
        ready_only = ready_only or approved_only
        if ready_only and not (project.strip() and run_id and run_id.strip()):
            raise ValueError("ready_only requires a project and run_id")
        if audience == "share" and project.strip():
            if not run_id or ctx.flags.project_scope(run_id, project, bind=False) != "bound":
                raise ValueError("Shared project export requires a matching, bound run")
        result: dict[str, Any]
        if ready_only:
            assert run_id is not None
            coverage = ctx.runs.get(run_id)["coverage"]
            project_scope = ctx.flags.project_scope(run_id, project, bind=not approved_only)
        data = ctx.finding_view(target, severity, run_id=run_id, project=project)
        findings = data["findings"]
        if ready_only:
            assert run_id is not None
            original = findings
            field = "approved" if approved_only else "ready"
            findings = [row for row in original if row["review"][field]]
            data = {"summary": counts_only(findings), "findings": findings}
        if audience == "share":
            findings = [share_row(item) for item in findings]
            data = {"summary": counts_only(findings), "findings": findings}
        expected = Counter(str(row["id"]) for row in findings) if fmt != "summary" else None
        if fmt == "summary":
            result = {"format": "summary", "summary": counts_only(findings)}
        elif fmt == "json":
            result = {"format": "json", **export_copy(data)}
        elif fmt == "csv":
            result = {"format": "csv", "count": len(findings),
                      "csv": csv_export.render_findings_csv(findings, metadata=True)}
        else:
            if enhanced:
                sarif_doc = sarif.format_sarif_enhanced(findings, version=__version__)
            else:
                sarif_doc = format_sarif(findings, version=__version__)
            result = {"format": "sarif", "enhanced": enhanced, "sarif": sarif_doc}
        if expected is not None:
            actual = _exported_ids(result)
            if actual != expected:
                count = sum(actual.values()) if actual is not None else None
                ctx.audit.record("export_findings", tool="export_findings", format=fmt,
                                 decision="partial", count=count, expected_count=sum(expected.values()))
                return {"format": fmt, "ok": False, "state": "partial", "error": "partial_result",
                        "detail": "Exported record identities could not be verified. Output withheld.",
                        "expected_count": sum(expected.values()), "exported_count": count,
                        "retryable": False}
        if ready_only:
            selection: dict[str, Any] = {"selected": len(findings), "withheld": len(original) - len(findings),
                                         "coverage": coverage_summary(coverage)}
            selection["project_scope"] = project_scope
            if approved_only:
                selection["approved_only"] = True
            if project_scope == "mismatch":
                selection["status"] = "project_mismatch"
            elif audience == "internal" and fmt != "summary" and (not approved_only or project_scope == "bound"):
                scope = fingerprint([run_id, target, severity] + (["approved"] if approved_only else []))
                revision = fingerprint([project.strip(), scope, original, coverage])
                checks = {f["id"]: f.get("source_checks", []) + f.get("review_source_checks", [])
                          for row in original for f in row["flags"] if f.get("purpose") != "bookmark"
                          and ("source_checks" in f or "review_source_checks" in f)}
                selection.update(ctx.flags.save_report_review(project.strip(), scope, revision, checks))
            result["selection"] = selection
        if audience == "share":
            result["audience"] = audience
        ctx.audit.record("export_findings", tool="export_findings", format=fmt,
                         decision="export", count=len(findings),
                         **({"audience": "share"} if audience == "share" else {}))
        return result

    return exported
