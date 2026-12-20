"""Application-owned local journal connections and their shutdown boundary."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Generic, TypeVar

from .audit import AuditLog
from .findings import FindingsStore
from .flags import FlagStore
from .memory import MemoryStore
from .persistence import check_journal_root
from .report.editorial import finding_view
from .report.mirror import recover_mirrors
from .runs import RunStore
from .telemetry.collector import TelemetryCollector


class JournalView:
    """The state needed by local readers and exporters."""

    findings: FindingsStore
    memory: MemoryStore
    runs: RunStore
    flags: FlagStore
    audit: AuditLog
    telemetry: TelemetryCollector

    def close_journal(self) -> None:
        """Release every journal connection, even if an earlier close raises."""
        with ExitStack() as stack:
            for store in (self.findings, self.memory, self.runs, self.flags):
                stack.callback(store.close)

    def finding_view(self, target: str | None = None, severity: str | None = None, *,
                     run_id: str | None = None, project: str = "",
                     citation_versions: dict[int, dict] | None = None) -> dict:
        """One filtered snapshot for the list, summaries and offline exports."""
        return finding_view(self.findings, self.flags, target, severity,
                            run_id=run_id, project=project, citation_versions=citation_versions)


@dataclass
class JournalState(JournalView):
    findings: FindingsStore
    memory: MemoryStore
    runs: RunStore
    flags: FlagStore
    audit: AuditLog
    telemetry: TelemetryCollector


def open_stores(stack: ExitStack, directory: str | None, audit: AuditLog) -> JournalState:
    """Open stores under an already checked root. The caller takes ownership on success."""
    findings = FindingsStore.from_env(directory)
    stack.callback(findings.close)
    memory = MemoryStore(str(Path(directory) / "memory.db") if directory else None,
                         findings=findings)
    stack.callback(memory.close)
    recover_mirrors(findings, memory)
    runs = RunStore.from_env(directory)
    stack.callback(runs.close)
    flags = FlagStore(memory.db_path)
    stack.callback(flags.close)
    return JournalState(findings, memory, runs, flags, audit, TelemetryCollector())


_View = TypeVar("_View", bound=JournalView)


class ContextOwner(Generic[_View]):
    """Own one lazy context. Shut it down after readers have finished."""

    def __init__(self, factory: Callable[[], _View]) -> None:
        self._factory = factory
        self._lock = Lock()
        self._value: _View | None = None
        self._closed = False

    def get(self) -> _View:
        with self._lock:
            if self._closed:
                raise RuntimeError("application context closed")
            if self._value is None:
                self._value = self._factory()
            return self._value

    def close(self) -> None:
        with self._lock:
            self._closed = True
            value, self._value = self._value, None
        if value is not None:
            value.close_journal()


@dataclass(frozen=True)
class JournalReader:
    """Expose the bound root without opening any of its stores."""

    directory: Path
    _read: Callable[[], JournalState]

    def __call__(self) -> JournalState:
        return self._read()


@contextmanager
def journal_context(directory: Path) -> Iterator[JournalReader]:
    """Bind embedded readers to one directory, keeping audit and telemetry in memory."""
    root = directory.absolute()

    def build() -> JournalState:
        check_journal_root(str(root), prepare=True)
        with ExitStack() as opened:
            journal = open_stores(opened, str(root), AuditLog())
            opened.pop_all()
            return journal

    owner = ContextOwner(build)
    try:
        yield JournalReader(root, owner.get)
    finally:
        owner.close()
