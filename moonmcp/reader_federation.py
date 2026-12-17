"""Namespaced read-only federation over approved, pinned sections of local snapshots."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from http.client import HTTPException

from . import journal_access, journal_checks, report_transport
from .report_transport import VERSIONS, ReaderDenied, encode


def fingerprint(view: dict) -> str:
    return hashlib.sha256(encode(view)).hexdigest()


def pins(data: dict, access: journal_access.AgentAccess) -> dict:
    return {
        name: fingerprint(
            journal_checks.tool_result(data, name, restricted=True)["structuredContent"]
        )
        for name in access.available
    }


def publish_counts(kind: str, counts: dict) -> None:
    access = journal_access.AgentAccess(note_kind=kind)
    with report_transport.server(counts, 0, access=access) as http:
        print(json.dumps({"port": http.server_port, "pins": pins(counts, access)}), flush=True)
        journal_access.console(http, access)


def _check_view(view: dict, section: str) -> None:
    """Only numeric summaries and fixed status labels may flow back to a reader."""
    if set(view) != {"section", "result"} or view["section"] != section:
        raise ValueError("unexpected section")
    data = view["result"]

    def counter(n):
        return type(n) is int and 0 <= n < 2**63

    if type(data) is not dict:
        raise ValueError("invalid result")
    if section in journal_checks.NOTE_FIELDS:
        journal_checks.note_counts(data, section)
        return
    if section == "usage":
        if (
            set(data) != {"calls", "errors", "mean_ms", "error_percent"}
            or not counter(data["calls"])
            or not counter(data["errors"])
            or data["errors"] > data["calls"]
        ):
            raise ValueError("invalid usage")
        if data["calls"]:
            if (
                type(data["mean_ms"]) not in (int, float)
                or not 0 <= data["mean_ms"] < 2**63
                or type(data["error_percent"]) is not float
                or data["error_percent"] != round(100 * data["errors"] / data["calls"], 2)
            ):
                raise ValueError("invalid usage metrics")
        elif data["mean_ms"] is not None or data["error_percent"] is not None:
            raise ValueError("unexpected usage")
        return
    if not counter(data.get("total")):
        raise ValueError("invalid count")
    total = data["total"]
    if section == "integrity":
        if (
            set(data) != {"total", "damaged", "verified", "status"}
            or not counter(data["damaged"])
            or not counter(data["verified"])
            or data["damaged"] + data["verified"] != total
            or data["status"]
            != ("empty" if not total else "mismatch" if data["damaged"] else "matched")
        ):
            raise ValueError("invalid integrity")
    elif section == "completeness":
        missing = data.get("missing")
        if (
            set(data) != {"total", "missing"}
            or type(missing) is not dict
            or set(missing) != set(journal_checks.COMPLETENESS)
            or not all(counter(n) and n <= total for n in missing.values())
        ):
            raise ValueError("invalid coverage")
    else:
        raise ValueError("unknown section")


def _read(port: int, credential: str, pin: str, section: str) -> dict:
    request = report_transport.local_requester(port, credential)
    init = request(
        "initialize",
        1,
        protocolVersion=VERSIONS[-1],
        capabilities={},
        clientInfo={"name": "summary-reader", "version": "1"},
    )
    if init.get("protocolVersion") != VERSIONS[-1] or init.get("capabilities") != {"tools": {}}:
        raise ValueError("unexpected service")
    request("notifications/initialized", None)
    catalog = request("tools/list", 2)
    advertised = catalog["tools"][0]["inputSchema"]["properties"]["section"]["enum"]
    scope = (section,) if section in journal_checks.NOTE_FIELDS else journal_checks.SECTIONS
    if (
        type(advertised) is not list
        or not 1 <= len(advertised) <= len(scope)
        or not all(s in scope for s in advertised)
        or len(set(advertised)) != len(advertised)
        or encode(catalog) != encode(journal_checks.catalog(tuple(advertised)))
    ):
        raise ValueError("descriptor changed")
    if section not in advertised:
        raise ReaderDenied("section unavailable")
    reply = request("tools/call", 3, name="journal_check", arguments={"section": section})
    view = reply["structuredContent"]
    if type(view) is not dict or not hmac.compare_digest(fingerprint(view), pin):
        raise ValueError("changed section")
    _check_view(view, section)
    if encode(reply) != encode(
        {
            "structuredContent": view,
            "content": [{"type": "text", "text": encode(view).decode()}],
            "isError": False,
        }
    ):
        raise ValueError("inconsistent reply")
    return view["result"]


class Federation:
    """One reader. Never combine identities or cache a previously authorized result."""

    def __init__(self, peers: list[str], section: str):
        if section not in (*journal_checks.SECTIONS, *journal_checks.NOTE_FIELDS):
            raise ValueError("unknown section")
        self.section = section
        self._plans = report_transport.peer_plans(peers)
        self._locks = {k: threading.Lock() for k in self._plans}
        self._blocked = {k: threading.Event() for k in self._plans}

    def sources(self) -> dict:
        return {
            "section": self.section,
            "sources": {
                name: "quarantined" if flag.is_set() else "configured"
                for name, flag in self._blocked.items()
            },
        }

    def read(self, name: str) -> dict:
        if name not in self._plans:
            return {"status": "unknown_source"}
        lock = self._locks[name]
        if not lock.acquire(blocking=False):
            return {"status": "busy"}
        try:
            if not self._blocked[name].is_set():
                counts = _read(*self._plans[name], self.section)
                return {"status": "ok", "trust": "untrusted", "result": counts}
        except ReaderDenied:
            return {"status": "denied"}
        except (OSError, HTTPException):
            return {"status": "unavailable"}
        except (TypeError, KeyError, IndexError, ValueError, RecursionError, OverflowError):
            self._blocked[name].set()
        finally:
            lock.release()
        return {"status": "quarantined"}

    def snapshot(self) -> dict:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=len(self._plans)) as pool:
            rows = dict(zip(self._plans, pool.map(self.read, self._plans), strict=True))
        return {
            "section": self.section,
            "sources": rows,
            "complete": all(row["status"] == "ok" for row in rows.values()),
        }

    def stdio(self) -> None:
        from .sdk import FastMCP

        app = FastMCP("moonmcp-summary-reader")

        @app.tool()
        def summary_sources() -> dict:
            """List the operator's aliases and fixed section without reading remote data."""
            return self.sources()

        @app.tool()
        def summary_read(source: str) -> dict:
            """Read the selected local summary. Each source authorizes each new read."""
            if source not in self._plans:
                return {"status": "unknown_source"}
            return {"source": source, "section": self.section, **self.read(source)}

        app.run(transport="stdio")
