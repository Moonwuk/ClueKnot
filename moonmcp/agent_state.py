"""In-memory tree of names, status labels and snapshots for display."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

Status = str  # "running" | "waiting" | "completed" | "stopped" | "crashed" | "failed"


class AgentGraph:
    """Multi-agent tree state tracker.

    Tracks parent/child relationships, statuses, and budget stops.
    Adapted from Strix's AgentCoordinator (simplified, no asyncio).
    """

    def __init__(self) -> None:
        self.statuses: dict[str, Status] = {}
        self.parent_of: dict[str, str | None] = {}
        self.names: dict[str, str] = {}
        self.metadata: dict[str, dict[str, Any]] = {}
        self._budget_stopped: bool = False

    def register(self, agent_id: str, name: str, parent: str | None = None) -> None:
        self.statuses[agent_id] = "running"
        self.parent_of[agent_id] = parent
        self.names[agent_id] = name
        self.metadata[agent_id] = {}

    def update_status(self, agent_id: str, status: Status) -> None:
        self.statuses[agent_id] = status

    def set_metadata(self, agent_id: str, key: str, value: Any) -> None:
        self.metadata.setdefault(agent_id, {})[key] = value

    def trigger_budget_stop(self) -> None:
        self._budget_stopped = True

    @property
    def budget_stopped(self) -> bool:
        return self._budget_stopped

    def active_count(self) -> int:
        return sum(1 for s in self.statuses.values() if s in ("running", "waiting"))

    def render_tree(self, highlight: str | None = None) -> str:
        """Render agent tree as indented bullet list."""
        lines: list[str] = []
        # Build children map
        children: dict[str | None, list[str]] = {}
        for aid, parent in self.parent_of.items():
            children.setdefault(parent, []).append(aid)

        def _render(node: str | None, indent: int = 0) -> None:
            for aid in sorted(children.get(node, [])):
                status = self.statuses.get(aid, "?")
                name = self.names.get(aid, aid)
                marker = " ← you" if aid == highlight else ""
                lines.append(f"{'  ' * indent}- [{status}] {name} ({aid}){marker}")
                _render(aid, indent + 1)

        _render(None)
        return "\n".join(lines) if lines else "(no agents)"

    def snapshot(self) -> dict:
        """Serializable snapshot for resume."""
        return {
            "statuses": dict(self.statuses),
            "parent_of": dict(self.parent_of),
            "names": dict(self.names),
            "metadata": {k: dict(v) for k, v in self.metadata.items()},
            "budget_stopped": self._budget_stopped,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
