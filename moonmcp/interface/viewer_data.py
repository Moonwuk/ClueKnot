"""Read-only presentation callbacks for the legacy local viewer."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..context import AppContext
    from ..strix_adapted import AgentGraph
    from .viewer import DataProvider


def providers(ctx: AppContext, get_graph: Callable[[], AgentGraph]) -> dict[str, DataProvider]:
    """Capture this viewer's stores and fetch current data only when requested."""

    def overview() -> dict[str, Any]:
        sm = ctx.findings.summary()
        return {
            "run_status": "active",
            "severity_breakdown": sm.get("by_severity", {}),
            "total_findings": sm.get("total", 0),
            "scope": ctx.scope.entries(),
        }

    def findings() -> dict[str, Any]:
        return ctx.findings.as_dict()

    def agents() -> dict[str, Any]:
        g = get_graph()
        return {"tree": g.render_tree(), "active": g.active_count()}

    def history() -> dict[str, Any]:
        items = ctx.history.list(limit=50)
        return {
            "count": ctx.history.count,
            "shown": len(items),
            "exchanges": [
                {
                    "id": e.id,
                    "source": e.source,
                    "method": e.method,
                    "url": e.url,
                    "status": e.status,
                    "resp_bytes": e.resp_len,
                    "elapsed_ms": e.elapsed_ms,
                    "label": e.label,
                }
                for e in items
            ],
        }

    return {"/": overview, "/findings": findings, "/agents": agents, "/history": history}
