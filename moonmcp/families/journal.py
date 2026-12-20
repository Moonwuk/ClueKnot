"""Ordered local journal readers shared by the embedded and standard applications."""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable, Iterator, Mapping, Set
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..journal_state import JournalReader, JournalView
    from ..sdk import MoonMCPFastMCP


_ReaderTool = Callable[..., Awaitable[dict]]
_Resource = Callable[[], str]

# Only the relative order of journal entries is fixed. Other registrations may
# occur between these entries on the main server.
_READER_NAMES = ("audit_log", "render_finding_md", "generate_remediation", "export_csv", "telemetry")
_READER_URIS = ("findings://current", "audit://recent", "memory://recent", "runs://recent")


@dataclass(frozen=True)
class JournalRegistration:
    """Bind the local readers to one application without resolving its context.

    The server calls these at their legacy positions to preserve the stdio order.
    """

    mcp: MoonMCPFastMCP
    safe: Callable[[_ReaderTool], _ReaderTool]
    context: Callable[[], JournalView]

    def register_readers(self) -> None:
        """Install the existing local readers together for an embedded journal."""
        from ..journal_state import JournalReader
        from ..sdk import MoonMCPFastMCP, registered_tools

        # A conflict in the last group must not leave the first groups installed.
        names = registered_tools(self.mcp)
        for name in _READER_NAMES:
            if name in names:
                raise ValueError(f"duplicate tool name: {name}")
        for uri in _READER_URIS:
            if uri in self.mcp.static_resource_uris:
                raise ValueError(f"duplicate resource URI: {uri}")
        self.register_audit_log()
        self.register_documents()
        self.register_resources()
        self.register_outputs()
        # A failed second registration must not redirect an existing journal's counters.
        if isinstance(self.context, JournalReader) and isinstance(self.mcp, MoonMCPFastMCP):
            self.mcp.bind_journal_usage(_READER_NAMES, self.context.directory)

    def finalize(self, env: Mapping[str, str], *, expected_tools: Set[str] | None = None) -> None:
        """Validate both installation paths before a profile can hide omissions."""
        from ..visibility import finalize_visibility

        finalize_visibility(self.mcp, env, expected_tools=expected_tools, verify=self._verify)

    def _verify(self) -> None:
        from ..sdk import registered_tools

        names = tuple(name for name in registered_tools(self.mcp) if name in _READER_NAMES)
        uris = tuple(uri for uri in self.mcp.static_resource_uris if uri in _READER_URIS)
        if names != _READER_NAMES or uris != _READER_URIS:
            raise RuntimeError("missing or out-of-order journal registrations")

    def register_audit_log(self) -> _ReaderTool:
        from . import monitoring

        return monitoring.register_audit_log(self.mcp, self.safe, self.context)

    def register_documents(self) -> tuple[_ReaderTool, _ReaderTool]:
        from . import reporting

        return reporting.register_documents(self.mcp, self.safe, self.context)

    def register_resources(self) -> tuple[_Resource, _Resource, _Resource, _Resource]:
        from . import memory, monitoring, reporting, runs

        return (
            reporting.register_resource(self.mcp, self.context),
            monitoring.register_audit_resource(self.mcp, self.context),
            memory.register_resource(self.mcp, self.context),
            runs.register_resource(self.mcp, self.context),
        )

    def register_outputs(self) -> tuple[_ReaderTool, _ReaderTool]:
        from . import monitoring, reporting

        return (
            reporting.register_csv(self.mcp, self.safe, self.context),
            monitoring.register_telemetry(self.mcp, self.safe, self.context),
        )


@contextmanager
def journal_application(directory: Path) -> Iterator[tuple[MoonMCPFastMCP, JournalReader]]:
    """Build only the embedded journal readers. Closing the application releases its stores."""
    from ..journal_state import journal_context
    from ..outcomes import safe_tool
    from ..sdk import MoonMCPFastMCP

    with journal_context(directory) as read:
        app = MoonMCPFastMCP("journal")
        app.usage_directory = read.directory
        readers = JournalRegistration(app, safe_tool, read)
        readers.register_readers()
        readers.finalize(os.environ, expected_tools=frozenset(_READER_NAMES))
        yield app, read
