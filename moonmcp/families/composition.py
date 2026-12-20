"""Explicit family assembly. Apply the server profile after every registration."""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..journal_state import JournalReader, JournalView
    from ..sdk import MoonMCPFastMCP


_ReaderTool = Callable[..., Awaitable[dict]]
_Resource = Callable[[], str]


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
        from ..sdk import MoonMCPFastMCP

        self.register_audit_log()
        self.register_documents()
        self.register_resources()
        self.register_outputs()
        # A failed second registration must not redirect an existing journal's counters.
        if isinstance(self.context, JournalReader) and isinstance(self.mcp, MoonMCPFastMCP):
            self.mcp.usage_directory = self.context.directory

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
    from ..visibility import finalize_visibility

    with journal_context(directory) as read:
        app = MoonMCPFastMCP("journal")
        JournalRegistration(app, safe_tool, read).register_readers()
        finalize_visibility(app, os.environ)
        yield app, read


def assemble(mcp: Any, safe: Callable, active: Callable, context: Callable,
             scope_check: Callable, split_host: Callable, host_key: Callable) -> dict[str, Callable]:
    from .. import agent_tools
    from . import (
        discovery,
        infrastructure,
        journal_peers,
        knowledge,
        memory,
        network,
        passive,
        pipeline,
        reporting,
        research,
        runs,
    )

    registrations = (
        discovery.register(mcp, safe, context),
        passive.register(mcp, safe, active, context),
        network.register(mcp, active, context, scope_check, split_host),
        infrastructure.register(mcp, active, context, scope_check, split_host),
        knowledge.register(mcp, safe),
        memory.register(mcp, safe, context, host_key),
        pipeline.register(mcp, safe),
        reporting.register(mcp, safe, context, host_key),
        journal_peers.register(mcp, safe, context),
        runs.register(mcp, safe, context),
        research.register(mcp, safe, context),
        agent_tools.register(mcp, safe, active, context),
    )
    exports: dict[str, Callable] = {}
    for family in registrations:
        conflicts = exports.keys() & family.keys()
        if conflicts:
            raise ValueError(f"duplicate family exports: {sorted(conflicts)}")
        exports.update(family)
    return exports
