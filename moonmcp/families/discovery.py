"""Local discovery bound to the active server instance and client profile."""

from __future__ import annotations

import os
import platform
from collections.abc import Callable
from typing import Any

from .. import __version__, sdk
from .. import catalog as catalogmod
from ..external import cli
from ..journal_check import runtime
from ..net import dns as dnsmod
from ..reporting import TOOL_NAME
from . import local_registration


def register(mcp: Any, safe_tool: Callable, get_context: Callable) -> dict[str, Callable]:
    exported: dict[str, Callable] = {}
    local = local_registration(mcp, safe_tool, exported)

    @local
    async def server_status() -> dict:
        """Report MoonMCP's configuration and capabilities.

        Shows the active scope, whether enforcement/intrusive scanning are enabled,
        which optional enhancers (dnspython) are present, and which external security
        CLIs (nuclei, httpx, subfinder, nmap, ...) were detected on PATH. Call this
        first to understand what the server can do in the current environment.
        """

        ctx = get_context()
        s = ctx.settings
        tools = cli.detect_tools()
        from .. import toolspec
        return {
            "name": TOOL_NAME,
            "version": __version__,
            "runtime": runtime(s.state_dir or ""),
            "python": platform.python_version(),
            "scope": ctx.scope.entries(),
            "scope_enforced": s.enforce_scope,
            "tool_profile": os.environ.get("MOONMCP_PROFILE") or "full",
            "tools_exposed": len(sdk.list_registered(mcp)),
            "compact_mode": mcp.advertised_tools is not None,
            "tools_advertised": len(await mcp.list_tools()),
            "capabilities": toolspec.capabilities(s),
            "active_program": ctx.programs.active.summary() if ctx.programs.active else None,
            "auth_context": ctx.auth.redacted(),
            "block_private_addresses": s.block_private,
            "intrusive_allowed": s.allow_intrusive,
            "external_tools_allowed": s.allow_external_tools,
            "rate_limit_per_sec": s.rate_limit,
            "max_concurrency": s.max_concurrency,
            "enhancers": {"dnspython": dnsmod.dnspython_available()},
            "external_tools_detected": {k: v["available"] for k, v in tools.items()},
            "osint_keys": {
                "shodan": bool(s.shodan_api_key),
                "nvd": bool(s.nvd_api_key),
            },
        }


    def _tool_meta() -> dict[str, dict]:
        """Live name -> {description, gated, intrusive} for every registered tool."""

        out: dict[str, dict] = {}
        for t in sdk.list_registered(mcp):
            out[t.name] = {
                "description": t.description or "",
                "gated": getattr(t.fn, "__moonmcp_gated__", False),
                "intrusive": getattr(t.fn, "__moonmcp_intrusive__", False),
            }
        return out


    @local
    async def tool_catalog(family: str | None = None) -> dict:
        """Get a self-describing MAP of MoonMCP's own tools — call this second (after
        `server_status`) to orient before you start.

        Groups every tool into a family (setup, passive_osint, light_active,
        intrusive, orchestration, knowledge, reporting, external) with a one-line
        purpose and, crucially, how much each touches the target: `scope_gated`
        (refuses out-of-scope targets) and `intrusive` (needs MOONMCP_ALLOW_INTRUSIVE
        + consent). Also returns the recommended recon→report `workflow`. Pass a
        `family` to drill into one group. Offline — describes the server itself.
        """

        return catalogmod.build_catalog(_tool_meta(), family=family)


    @local
    async def tool_search(query: str, phase: str = "", available_only: bool = True,
                          limit: int = 5) -> dict:
        """Find the RIGHT tool for the task at hand — short candidate cards with
        the reason each matched, instead of reading the full 200-tool catalog.

        Phase (optional) biases the ranking: recon, injection, auth, logic, infra,
        ssrf, report, knowledge, oast, run. Every card keeps the scope_gated /
        intrusive flags: rank is never permission — gates apply per tool.

        Returns at most `limit` (default 5) candidates; each card has name, family,
        one-line purpose, and why it matched. This fixes the CHOICE problem; the
        client still loads each tool's schema on call (per the navigation plan,
        search cannot shrink what the client loads by itself).
        """
        from .. import toolsearch
        return toolsearch.search(query, phase=phase, available_only=available_only,
                                 limit=limit, server=mcp)


    exported["_tool_meta"] = _tool_meta
    return exported
