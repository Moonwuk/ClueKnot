"""Explicit family assembly. Apply the server profile after every registration."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .journal import JournalRegistration as JournalRegistration
from .journal import journal_application as journal_application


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
