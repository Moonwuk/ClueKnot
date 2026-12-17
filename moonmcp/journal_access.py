"""Operator-owned grants for the lifetime of one local, aggregate-only MCP service."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import sys
import time
from collections import deque
from dataclasses import dataclass
from http.server import HTTPServer
from threading import Lock, Thread

from .journal_checks import NOTE_FIELDS, SECTIONS

PREFIX = "MOONMCP_READER_"


@dataclass
class Grant:
    sections: tuple[str, ...]
    deadline: float
    remaining: int
    state: str = "active"

    def status(self, now: float) -> str:
        if self.state == "revoked":
            return "revoked"
        if now >= self.deadline:
            return "expired"
        return self.state if self.remaining else "exhausted"


class AgentAccess:
    """The owner controls grants on stdin. The HTTP handler can only spend them."""

    def __init__(self, *, note_kind: str | None = None) -> None:
        if note_kind is not None and note_kind not in NOTE_FIELDS:
            raise ValueError("unknown note section")
        self.note_kind = note_kind
        self.available = (note_kind,) if note_kind else SECTIONS
        self._keys: dict[str, bytes] = {}
        self._grants: dict[str, Grant] = {}
        self._lock = Lock()
        self._events: deque[dict] = deque(maxlen=200)
        for key, value in os.environ.items():
            if not key.startswith(PREFIX):
                continue
            name = key[len(PREFIX) :]
            digest = hashlib.sha256(("Bearer " + value).encode()).digest()
            if (
                not re.fullmatch(r"[A-Z][A-Z0-9_]{0,23}", name)
                or not re.fullmatch(r"[a-f0-9]{64}", value)
                or value == os.getenv("MOONMCP_REPORT_TOKEN")
                or digest in self._keys.values()
            ):
                raise ValueError("invalid or shared reader credentials")
            self._keys[name] = digest
        if not 1 <= len(self._keys) <= 32:
            raise ValueError("expected one to 32 named readers")

    def _record(self, name: str | None, event: str, section: str | None = None) -> None:
        # Only known aliases, fixed events and validated section names reach the operator.
        self._events.append(dict(time=int(time.time()), reader=name, event=event, section=section))

    def authenticate(self, authorization: str) -> str | None:
        digest = hashlib.sha256(authorization.encode()).digest()
        with self._lock:
            for name, key in self._keys.items():
                if hmac.compare_digest(key, digest):
                    return name
            self._record(None, "unknown_credential")
            return None

    def sections(self, name: str) -> tuple[str, ...]:
        with self._lock:
            grant = self._grants.get(name)
            if grant and grant.status(time.monotonic()) == "active":
                return grant.sections
            self._record(name, "access_denied")
            return ()

    def spend(self, name: str, section: str) -> bool:
        # Recheck after the request body arrives, even for an initialized client.
        with self._lock:
            grant = self._grants.get(name)
            if (
                not grant
                or grant.status(time.monotonic()) != "active"
                or section not in grant.sections
            ):
                self._record(name, "read_denied", section if section in self.available else None)
                return False
            grant.remaining -= 1
            self._record(name, "read_granted", section)
            return True

    def close(self) -> None:
        """Block undecided requests before waiting for the HTTP worker to stop."""
        with self._lock:
            for grant in self._grants.values():
                grant.state = "revoked"
            self._keys.clear()

    def command(self, line: str) -> dict:
        """Trusted local console only. Never echo input, even on a syntax error."""
        args = line.split()
        with self._lock:
            now = time.monotonic()
            if args == ["events"]:
                return {"events": list(self._events)}
            if args == ["status"]:
                readers = {}
                for name in sorted(self._keys):
                    g = self._grants.get(name)
                    readers[name] = (
                        dict(
                            state=g.status(now),
                            sections=g.sections,
                            remaining=g.remaining,
                            seconds_left=max(0, math.ceil(g.deadline - now)),
                        )
                        if g
                        else {"state": "ungranted"}
                    )
                return {"readers": readers}
            if len(args) not in (2, 5) or args[1] not in self._keys:
                raise ValueError("invalid command")
            action, name, *options = args
            grant = self._grants.get(name)
            if action == "grant" and len(options) == 3 and not grant:
                sections = tuple(options[0].split(","))
                if (
                    not set(sections) <= set(self.available)
                    or len(sections) != len(set(sections))
                    or not all(re.fullmatch(r"[1-9][0-9]{0,4}", n) for n in options[1:])
                    or int(options[1]) > 86400
                    or int(options[2]) > 10000
                ):
                    raise ValueError("invalid grant")
                grant = Grant(sections, now + int(options[1]), int(options[2]))
                self._grants[name] = grant
            elif grant and not options:
                state = grant.status(now)
                if action == "pause" and state == "active":
                    grant.state = "paused"
                elif action == "resume" and state == "paused":
                    grant.state = "active"
                elif action == "revoke" and state != "revoked":
                    grant.state = "revoked"
                else:
                    raise ValueError("invalid transition")
            else:
                raise ValueError("invalid command")
            self._record(name, action)
            return {"reader": name, "state": grant.status(now)}


def console(http: HTTPServer, access: AgentAccess) -> None:
    """Closing the owner's input ends the server and all grants."""
    worker = Thread(target=http.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    worker.start()
    try:
        for line in sys.stdin:
            if line.strip() == "quit":
                break
            try:
                reply = access.command(line)
            except ValueError:
                reply = {"error": "invalid_command_or_transition"}
            print(json.dumps(reply), flush=True)
    finally:
        access.close()
        http.shutdown()
        worker.join()
