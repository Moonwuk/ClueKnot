"""Read the current session's local audit and telemetry data."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from ..journal_state import JournalView
from . import local_registration


def register_audit_log(
    mcp: Any, safe_tool: Callable, get_context: Callable[[], JournalView],
) -> Callable[..., Awaitable[dict]]:
    @local_registration(mcp, safe_tool)
    async def audit_log(limit: int = 100, event: str | None = None) -> dict:
        """Read the session **audit trail** — one record per scope decision (allow /
        deny / SSRF-block / intrusive-block) and external command. Optionally filter by
        `event`. Also on the `audit://recent` resource, and persisted to JSONL when
        MOONMCP_AUDIT_LOG is set. Use it to review exactly what the agent touched.
        """

        ctx = get_context()
        events = ctx.audit.recent(max(1, min(limit, 1000)))
        if event:
            events = [e for e in events if e.get("event") == event]
        return {"summary": ctx.audit.summary(), "count": len(events), "events": events}

    return audit_log


def register_audit_resource(
    mcp: Any, get_context: Callable[[], JournalView],
) -> Callable[[], str]:
    @mcp.resource("audit://recent")
    def audit_resource() -> str:
        """The recent audit trail: scope decisions and external commands."""

        import json

        ctx = get_context()
        return json.dumps({"summary": ctx.audit.summary(), "events": ctx.audit.recent(200)}, indent=2)

    return audit_resource


def register_telemetry(
    mcp: Any, safe_tool: Callable, get_context: Callable[[], JournalView],
) -> Callable[..., Awaitable[dict]]:
    @local_registration(mcp, safe_tool)
    async def telemetry(action: str = "stats",
                         minutes: int = 10) -> dict:
        """**Real-time telemetry** — live scan-progress monitoring for the session.

        Tracks HTTP request volume, error rate, finding counts by severity,
        agent status changes, and endpoint coverage. All data is kept in a bounded
        ring buffer (1000 entries); cumulative counters survive ring eviction.

        `action`:
        - `stats` — aggregate snapshot: ``requests_total``, ``requests_per_min``,
          ``findings_by_severity``, ``error_rate``, ``avg_response_time``,
          ``endpoints_tested``, ``coverage_pct``.
        - `timeline` — chronological event list (request / finding /
          agent_status_change) from the last ``minutes`` minutes.

        No network — reads the in-memory collector. Offline.
        """

        ctx = get_context()
        act = action.strip().lower()

        if act == "stats":
            return ctx.telemetry.get_stats()

        if act == "timeline":
            return {"events": ctx.telemetry.get_timeline(minutes=minutes),
                    "minutes": minutes}

        return {"error": "unknown_action", "detail": f"action '{action}' not recognised"}

    return telemetry
