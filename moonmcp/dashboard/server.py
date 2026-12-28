"""A local dashboard with short-lived views. No MCP endpoint or action dispatch."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
from threading import Lock

from .. import journal_views, osi_map
from . import health, labdata, ledger, storage

ASSETS = {
    "/": ("index.html", "text/html"),
    "/ui.css": ("ui.css", "text/css"),
    "/osi-layout.js": ("osi-layout.js", "text/javascript"),
    "/osi.js": ("osi.js", "text/javascript"),
    "/osi.css": ("osi.css", "text/css"),
    "/studio.css": ("studio.css", "text/css"),
    "/studio.js": ("studio.js", "text/javascript"),
    "/snapshots.js": ("snapshots.js", "text/javascript"),
    "/review.js": ("review.js", "text/javascript"),
    "/review.css": ("review.css", "text/css"),
    "/graph.js": ("graph.js", "text/javascript"),
    "/workspace.css": ("workspace.css", "text/css"),
    "/workspace.js": ("workspace.js", "text/javascript"),
    "/board.js": ("board.js", "text/javascript"),
    "/notebook.js": ("notebook.js", "text/javascript"),
    "/activity.js": ("activity.js", "text/javascript"),
    "/health.js": ("health.js", "text/javascript"),
    "/evolution.css": ("evolution.css", "text/css"),
    "/evolution.js": ("evolution.js", "text/javascript"),
    "/lab.css": ("lab.css", "text/css"),
    "/lab.js": ("lab.js", "text/javascript"),
    "/activity.css": ("activity.css", "text/css"),
    "/saved.js": ("saved.js", "text/javascript"),
    "/pages.js": ("pages.js", "text/javascript"),
    "/ui.js": ("ui.js", "text/javascript"),
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
ROLES = {"reader", "summary", "billing"}


class Access:
    """Opaque grants live only until revocation, deadline or process exit."""

    def __init__(self) -> None:
        self.users: dict[str, dict] = {}
        self.keys: dict[str, bytes] = {}
        self.lock = Lock()

    def issue(self, name: str, role: str, minutes: int) -> str:
        with self.lock:
            if (
                not re.fullmatch(r"[a-zA-Z0-9_-]{1,24}", name)
                or name in self.users
                or len(self.users) >= 64
                or type(minutes) is not int
                or not 1 <= minutes <= 480
                or (role not in ROLES and not (role == "owner" and not self.users))
            ):
                raise ValueError
            key = secrets.token_urlsafe(24)
            until = time.monotonic() + 60 * minutes
            if self.users:
                until = min(until, next(iter(self.users.values()))["until"])
            self.users[name] = {"role": role, "until": until}
            self.keys[name] = hashlib.sha256(key.encode()).digest()
            return key

    def authenticate(self, authorization: str) -> str | None:
        if not re.fullmatch(r"Bearer [A-Za-z0-9_-]{32}", authorization):
            return None
        digest = hashlib.sha256(authorization[7:].encode()).digest()
        with self.lock:
            for name, reference in self.keys.items():
                if (
                    hmac.compare_digest(digest, reference)
                    and self.users[name]["until"] > time.monotonic()
                ):
                    return name
        return None

    def revoke(self, name: str) -> None:
        with self.lock:
            if name not in self.keys or self.users[name]["role"] == "owner":
                raise ValueError
            del self.keys[name]

    def listing(self) -> list:
        with self.lock:
            return [
                dict(
                    name=name,
                    role=item["role"],
                    revoked=name not in self.keys,
                    seconds=max(0, int(item["until"] - time.monotonic())),
                )
                for name, item in self.users.items()
            ]


class Dashboard:
    def __init__(
        self,
        root: Path,
        folder: Path | None,
        totals: Path | None,
        *,
        demo: bool = False,
        osi: tuple[osi_map.Connection, ...] = (),
    ):
        self.osi = osi
        self.root = root
        self.archives = storage.Archives(root, folder)
        self.totals = totals
        self.demo = demo
        self.access = Access()

    def view(self, role: str) -> dict:
        data: dict = {"role": role, "demo": self.demo}
        if role in {"billing", "owner"}:
            data["tokens"] = storage.usage(self.totals)
        if role == "owner":
            data.update(
                users=self.access.listing(),
                archives=self.archives.inventory(),
                lab=labdata.dataset(),
            )
        if role == "billing":
            return data
        try:
            anchors: dict[str, str] = {}
            journal = ledger.snapshot(self.root, owner=role == "owner", anchors=anchors)
        except (ValueError, sqlite3.Error, OSError, TypeError, OverflowError):
            data["journal"] = {"coverage": "unavailable", "sections": {}, "totals": {}}
            return data
        if role == "owner":
            data["identity"] = {
                **journal_views.describe(self.root, anchors),
                "projection": journal_views.projection(anchors),
            }
            data["usage"] = storage.usage_counts(self.root)
        totals = {k: len(journal[k]) for k in ("nodes", "edges", "events")}
        totals["versions"] = sum(len(n["versions"]) for n in journal["nodes"])
        if role in {"owner", "reader"}:
            data["osi"] = osi_map.project(journal, self.osi)
        if role == "summary":
            journal = {k: journal[k] for k in ("coverage", "sections")}
        data["journal"] = {**journal, "totals": totals}
        return data

    def request(self, name: str, action: str, body: dict) -> dict:
        role = self.access.users[name]["role"]
        if action == "alive" and not body:
            return {"role": role}
        if action == "view" and not body:
            return self.view(role)
        if role != "owner":
            raise PermissionError
        if action == "saveviews":
            anchors: dict[str, str] = {}
            ledger.snapshot(self.root, owner=True, anchors=anchors)
            return journal_views.save(self.root, body, anchors)
        if action == "diagnose" and not body:
            return health.diagnose(self.root)
        if action == "page":
            return health.page(self.root, body)
        if action == "grant" and set(body) == {"name", "role", "minutes"}:
            return {"key": self.access.issue(**body)}
        if action == "revoke" and set(body) == {"name"}:
            self.access.revoke(body["name"])
            return {"ok": True}
        return self.archives.action(action, body)


def server(app: Dashboard, port: int = 0) -> HTTPServer:
    assets = {
        url: ((Path(__file__).parent / file).read_bytes(), mime)
        for url, (file, mime) in ASSETS.items()
    }

    class Handler(BaseHTTPRequestHandler):
        timeout = 3
        server_version = "ClueKnot"
        sys_version = ""

        def log_message(self, *args):
            pass

        def send_error(self, code, message=None, explain=None):
            self.respond(code)

        def respond(self, code, payload=b"{}", mime="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.end_headers()
            self.wfile.write(payload)

        def local(self, *, post=False):
            host = f"127.0.0.1:{self.server.server_port}"
            origin = self.headers.get_all("Origin")
            return (
                self.headers.get_all("Host") == [host]
                and (origin == ["http://" + host] or (not post and origin is None))
                and self.headers.get("Sec-Fetch-Site", "none") in ("same-origin", "none")
            )

        def do_GET(self):
            if not self.local() or self.path not in assets:
                return self.respond(404)
            self.respond(200, *assets[self.path])

        def do_POST(self):
            if (
                not self.local(post=True)
                or "Transfer-Encoding" in self.headers
                or self.headers.get_all("Content-Type") != ["application/json"]
                or not re.fullmatch(r"/api/[a-z]+", self.path)
            ):
                return self.respond(403)
            auth = self.headers.get_all("Authorization", [])
            name = app.access.authenticate(auth[0]) if len(auth) == 1 else None
            if name is None:
                return self.respond(401)
            lengths = self.headers.get_all("Content-Length", [])
            limit = (
                journal_views.MAX_BYTES
                if self.path == "/api/saveviews" and app.access.users[name]["role"] == "owner"
                else 9999
            )
            if (
                len(lengths) != 1
                or not re.fullmatch(r"[1-9][0-9]{0,7}", lengths[0])
                or int(lengths[0]) > limit
            ):
                return self.respond(400)
            try:
                raw = self.rfile.read(int(lengths[0]))
                data = json.loads(raw, object_pairs_hook=storage.distinct_keys)
                if not isinstance(data, dict) or len(raw) != int(lengths[0]):
                    raise ValueError
                if app.access.authenticate(auth[0]) != name:
                    return self.respond(401)
                result = app.request(name, self.path[5:], data)
                if app.access.authenticate(auth[0]) != name:
                    return self.respond(401)
                self.respond(200, json.dumps(result, separators=(",", ":")).encode())
            except PermissionError:
                self.respond(403)
            except (ValueError, TypeError, OSError, sqlite3.Error, OverflowError, RecursionError):
                self.respond(400)

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)
