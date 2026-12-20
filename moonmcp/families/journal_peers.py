"""Opt-in reporting tools. The only reachable peer operation is journal_check."""

from __future__ import annotations

import asyncio
import os
import threading
from collections.abc import Callable
from http.client import HTTPException
from typing import Any

from .. import check_status, report_transport
from ..context import AppContext
from ..journal_checks import SECTIONS, Section
from ..registry import JOURNAL_PEERS_ENABLED
from . import local_registration


class JournalSources:
    """Freeze operator settings at startup and isolate failures per configured source."""

    def __init__(self) -> None:
        self.plans = report_transport.peer_plans(os.environ["MOONMCP_JOURNAL_PEERS"].split())
        self.locks = {name: threading.Lock() for name in self.plans}
        self.blocked = {name: threading.Event() for name in self.plans}

    def sources(self) -> dict:
        return {
            "sections": list(SECTIONS),
            "sources": [
                {
                    "source": name,
                    "snapshot_sha256": plan[2],
                    "state": "quarantined" if self.blocked[name].is_set() else "configured",
                }
                for name, plan in self.plans.items()
            ],
        }

    def _read(self, name: str, section: Section) -> dict:
        lock = self.locks[name]
        if not lock.acquire(blocking=False):
            return {"error": "journal_busy", "retryable": True}
        try:
            if self.blocked[name].is_set():
                return {"error": "journal_quarantined", "retryable": False}
            result = report_transport.fetch(*self.plans[name], section=section)
            return {"source": name, "trust": "untrusted", **result}
        except (ValueError, RecursionError, HTTPException, OverflowError):
            self.blocked[name].set()
            return {"error": "journal_quarantined", "retryable": False}
        except OSError:
            return {"error": "journal_unavailable", "retryable": True}
        finally:
            lock.release()

    async def read(self, source: str, section: Section) -> dict:
        if source not in self.plans or section not in SECTIONS:
            return {"error": "invalid_input", "retryable": False}
        try:
            return await asyncio.wait_for(asyncio.to_thread(self._read, source, section), 8)
        except asyncio.TimeoutError:
            return {"error": "timeout", "retryable": True}


def _assessment(section: Section, reply: dict) -> dict:
    """Add local metadata after verification, preserving the pinned peer protocol."""
    error = reply.get("error")
    if error in ("journal_busy", "journal_unavailable", "timeout"):
        return check_status.check("unavailable", error)
    if error:
        return check_status.failed(error)
    data = reply["result"]
    if not (data["calls"] if section == "usage" else data["total"]):
        return check_status.check("empty", "no_records")
    if section == "usage":
        # Errors are historical usage metrics, not errors reading this snapshot.
        return check_status.check("complete")
    if section == "integrity":
        if data["damaged"]:
            return check_status.check("complete", "damaged", result="failed")
        return check_status.check("complete", result="passed")
    if any(data["missing"].values()):
        return check_status.check("partial", "missing_fields")
    return check_status.check("complete")


def register(
    mcp: Any, safe_tool: Callable, get_context: Callable[[], AppContext]
) -> dict[str, Callable]:
    if not JOURNAL_PEERS_ENABLED:
        return {}
    peers = JournalSources()
    exported: dict[str, Callable] = {}
    local = local_registration(mcp, safe_tool, exported)

    @local
    async def journal_sources() -> dict:
        """List operator-configured journal aliases and pins without contacting them.
        Use journal_check with a listed source and section. Configured does not imply online.
        """
        return peers.sources()

    @local
    async def journal_check(source: str, section: Section) -> dict:
        """Read an aggregate check from a configured loopback journal via MCP.
        Use journal_sources for aliases. Integrity compares artifact hashes, completeness
        counts missing fields and usage reports errors and latency. Snapshot data only.
        """
        ctx = get_context()
        result = await peers.read(source, section)
        result["check"] = _assessment(section, result)
        ctx.audit.record(
            "journal_check",
            tool="journal_check",
            decision="deny" if "error" in result else "allow",
            section=section,
            check_status=result.get("error", "ok"),
        )
        return result

    return exported
