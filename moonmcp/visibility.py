"""Restrict a completed application catalog before the client can see it."""

from __future__ import annotations

import sys
from collections.abc import Mapping

from . import catalog, sdk
from .config import split_entries
from .registry import COMPACT_TOOLS


def restrict_tools(application: sdk.MoonMCPFastMCP, env: Mapping[str, str]) -> None:
    """Remove disallowed tools from the SDK registry, including indirect lookups."""
    profile = env.get("MOONMCP_PROFILE")
    expose = split_entries(env.get("MOONMCP_EXPOSE_TOOLS"))
    hide = split_entries(env.get("MOONMCP_HIDE_TOOLS"))
    if not (profile or expose or hide):
        return
    if profile and profile.strip().lower() not in catalog.PROFILES:
        print("[moonmcp] unknown MOONMCP_PROFILE; known: "
              f"{catalog.profile_names()} — FAILING CLOSED: only orientation "
              "tools (server_status, tool_catalog, scope_list) are exposed. "
              "Fix the profile name and restart.", file=sys.stderr)
    names = set(sdk.registered_tools(application))
    allowed = catalog.select_profile(names, profile=profile, expose=expose, hide=hide)
    sdk.retain_tools(application, allowed)


def finalize_visibility(application: sdk.MoonMCPFastMCP, env: Mapping[str, str]) -> None:
    """Apply the access policy first. Compact mode may only narrow its visible names."""
    restrict_tools(application, env)
    requested = env.get("MOONMCP_COMPACT", "").strip().lower() in {"1", "true", "yes", "on"}
    application.compact_requested = requested
    if requested:
        remaining = set(sdk.registered_tools(application))
        if {"run_execute", "run_start"} <= remaining:
            application.advertised_tools = COMPACT_TOOLS & remaining
