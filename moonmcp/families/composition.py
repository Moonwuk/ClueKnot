"""Explicit family assembly. Apply the server profile after every registration."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..journal_state import JournalView


@dataclass(frozen=True)
class JournalRegistration:
    """Bind the local readers to one application without resolving its context.

    The server calls these at their legacy positions to preserve the stdio order.
    """

    mcp: Any
    safe: Callable
    context: Callable[[], JournalView]

    def register_readers(self) -> None:
        """Install the existing local readers together for an embedded journal."""
        self.register_audit_log()
        self.register_documents()
        self.register_resources()
        self.register_outputs()

    def register_audit_log(self) -> Callable:
        from . import monitoring

        return monitoring.register_audit_log(self.mcp, self.safe, self.context)

    def register_documents(self) -> tuple[Callable, Callable]:
        from . import reporting

        return reporting.register_documents(self.mcp, self.safe, self.context)

    def register_resources(self) -> tuple[Callable[[], str], ...]:
        from . import memory, monitoring, reporting, runs

        return (
            reporting.register_resource(self.mcp, self.context),
            monitoring.register_audit_resource(self.mcp, self.context),
            memory.register_resource(self.mcp, self.context),
            runs.register_resource(self.mcp, self.context),
        )

    def register_outputs(self) -> tuple[Callable, Callable]:
        from . import monitoring, reporting

        return (
            reporting.register_csv(self.mcp, self.safe, self.context),
            monitoring.register_telemetry(self.mcp, self.safe, self.context),
        )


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
