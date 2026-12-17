"""Loopback-only MCP resource for immutable aggregates. Optional read-only aggregate checks."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer

from . import __version__, journal_checks

URI = "moonmcp://journal/aggregate/v1"
RESOURCE = {"uri": URI, "name": "journal_counts_v1", "mimeType": "application/json"}
VERSIONS = ("2025-03-26", "2025-06-18", "2025-11-25")
LIMIT = 32768


def encode(data: object) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def decode(raw: bytes) -> dict:
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("ambiguous response")
        return obj

    if len(raw) > LIMIT:
        raise ValueError("oversized response")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if type(data) is not dict:
        raise ValueError("invalid message")
    return data


def token(name: str) -> str:
    value = os.getenv(name, "")
    if not re.fullmatch(r"[a-zA-Z0-9._~-]{32,256}", value):
        raise ValueError("missing or invalid report credential")
    return "Bearer " + value


def server(report: dict, port: int, *, checks: bool = False) -> HTTPServer:
    """Stateless Streamable HTTP subset with JSON replies and one read-only resource."""
    from .insights import aggregate, prometheus

    data = aggregate(report)
    payload = encode(data).decode()
    metrics = prometheus(data).encode()
    credential = token("MOONMCP_REPORT_TOKEN")

    class Handler(BaseHTTPRequestHandler):
        timeout = 3
        server_version = "MoonMCP"
        sys_version = ""

        def log_message(self, *args):
            pass

        def send_error(self, code, message=None, explain=None):
            self.reply(code)

        def reply(self, status, body=b"", mime="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if body:
                self.wfile.write(body)

        def allowed(self):
            if (
                self.headers.get_all("Host") != [f"127.0.0.1:{self.server.server_port}"]
                or "Origin" in self.headers
                or "Transfer-Encoding" in self.headers
            ):
                self.reply(403)
                return False
            auth = self.headers.get_all("Authorization", [])
            if len(auth) != 1 or not hmac.compare_digest(auth[0].encode(), credential.encode()):
                self.reply(401)
                return False
            return True

        def do_GET(self):
            if self.allowed():
                if self.path == "/metrics":
                    self.reply(200, metrics, "text/plain; version=0.0.4; charset=utf-8")
                else:
                    self.reply(405 if self.path == "/mcp" else 404)

        def do_POST(self):
            if not self.allowed():
                return
            if self.path != "/mcp":
                return self.reply(404)
            lengths = self.headers.get_all("Content-Length", [])
            if (
                self.headers.get_content_type() != "application/json"
                or len(lengths) != 1
                or not re.fullmatch("[0-9]{1,5}", lengths[0])
                or int(lengths[0]) > LIMIT
                or self.headers.get("MCP-Protocol-Version", VERSIONS[-1]) not in VERSIONS
            ):
                return self.reply(400)
            try:
                obj = decode(self.rfile.read(int(lengths[0])))
            except (ValueError, RecursionError):
                return self.reply(400)
            ident, method, params = obj.get("id"), obj.get("method"), obj.get("params", {})
            if obj.get("jsonrpc") != "2.0" or type(params) is not dict or type(method) is not str:
                return self.reply(400)
            if "id" not in obj and method.startswith("notifications/"):
                return self.reply(202)
            if type(ident) not in (int, str):
                return self.reply(400)
            response = {"jsonrpc": "2.0", "id": ident}
            if method == "initialize":
                version = params.get("protocolVersion")
                response["result"] = {
                    "protocolVersion": version if version in VERSIONS else VERSIONS[-1],
                    "serverInfo": {"name": "moonmcp-journal", "version": __version__},
                    "capabilities": {"resources": {}, "tools": {}} if checks else {"resources": {}},
                }
            elif method == "ping":
                response["result"] = {}
            elif checks and method == "tools/list":
                response["result"] = journal_checks.catalog()
            elif checks and method == "tools/call":
                try:
                    response["result"] = journal_checks.tool_result(data, params)
                except ValueError:
                    response["error"] = {"code": -32602, "message": "Invalid journal check"}
            elif method == "resources/list":
                response["result"] = {"resources": [RESOURCE]}
            elif method == "resources/templates/list":
                response["result"] = {"resourceTemplates": []}
            elif method == "resources/read" and params.get("uri") == URI:
                response["result"] = {
                    "contents": [{"uri": URI, "mimeType": "application/json", "text": payload}]
                }
            else:
                response["error"] = {"code": -32601, "message": "Method or resource unavailable"}
            self.reply(200, encode(response))

    return HTTPServer(("127.0.0.1", port), Handler)


def fetch(port: int, credential: str, pin: str, *, section: str | None = None) -> dict:
    """Direct loopback only. No environment proxies, redirects, SSE or auto-repin."""
    from .insights import aggregate

    if section is not None and section not in journal_checks.SECTIONS:
        raise ValueError("unknown journal section")

    def request(method, ident, **params):
        obj = {"jsonrpc": "2.0", "method": method, "params": params}
        if ident is not None:
            obj["id"] = ident
        conn = HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            conn.request(
                "POST",
                "/mcp",
                encode(obj),
                {
                    "Authorization": credential,
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "MCP-Protocol-Version": VERSIONS[-1],
                },
            )
            res = conn.getresponse()
            if ident is None and res.status == 202:
                return {}
            if (
                res.status != 200
                or res.getheader("Content-Type") != "application/json"
                or res.getheader("Transfer-Encoding") is not None
                or res.length is None
                or res.length > LIMIT
            ):
                raise ValueError("invalid peer response")
            result = decode(res.read())
            if (
                result.get("jsonrpc") != "2.0"
                or type(result.get("id")) is not int
                or result["id"] != ident
                or "error" in result
                or type(result.get("result")) is not dict
            ):
                raise ValueError("invalid peer reply")
            return result["result"]
        finally:
            conn.close()

    init = request(
        "initialize",
        1,
        protocolVersion=VERSIONS[-1],
        capabilities={},
        clientInfo={"name": "journal-reader", "version": __version__},
    )
    caps = init.get("capabilities")
    has_checks = caps == {"resources": {}, "tools": {}}
    if init.get("protocolVersion") != VERSIONS[-1] or not (
        has_checks or (caps == {"resources": {}} and section is None)
    ):
        raise ValueError("unexpected capabilities")
    request("notifications/initialized", None)
    if request("resources/list", 2) != {"resources": [RESOURCE]}:
        raise ValueError("resource catalog drift")
    if has_checks and encode(request("tools/list", 3)) != encode(journal_checks.catalog()):
        raise ValueError("journal check catalog drift")
    body = request("resources/read", 4, uri=URI).get("contents")
    if (
        type(body) is not list
        or len(body) != 1
        or type(body[0]) is not dict
        or set(body[0]) != {"text", "uri", "mimeType"}
        or body[0].get("uri") != URI
        or body[0].get("mimeType") != "application/json"
        or type(body[0].get("text")) is not str
    ):
        raise ValueError("invalid aggregate")
    data = aggregate(decode(body[0]["text"].encode()))
    if not hmac.compare_digest(hashlib.sha256(encode(data)).hexdigest(), pin):
        raise ValueError("pinned snapshot changed")
    if section is None:
        return data
    # Operator-pinned data and compiled schema are both checked before tools/call.
    reply = request("tools/call", 5, name="journal_check", arguments={"section": section})
    expected = journal_checks.tool_result(
        data, {"name": "journal_check", "arguments": {"section": section}}
    )
    if encode(reply) != encode(expected):
        raise ValueError("inconsistent journal check")
    return expected["structuredContent"]


def peer_plans(peers: list[str]) -> dict[str, tuple[int, str, str]]:
    """Validate all operator inputs before connecting to any source."""
    if not 1 <= len(peers) <= 8:
        raise ValueError("expected one to eight peers")
    plans = {}
    seen = set()
    ports: set[int] = set()
    for spec in peers:
        match = re.fullmatch(r"([A-Z][A-Z0-9_]{0,23})=([0-9]{1,5}),([a-f0-9]{64})", spec)
        if not match:
            raise ValueError("invalid peer")
        name, number, pin = match.groups()
        port = int(number)
        secret = token("MOONMCP_PEER_" + name)
        if name in plans or secret in seen or port in ports or not 1024 <= port <= 65535:
            raise ValueError("ambiguous peer configuration")
        seen.add(secret)
        ports.add(port)
        plans[name] = (port, secret, pin)
    return plans


def federate(peers: list[str]) -> dict:
    """All-or-nothing namespace mapping. No summing possibly overlapping journals."""
    plans = peer_plans(peers)
    try:
        return {name: fetch(*plan) for name, plan in plans.items()}
    except (OSError, HTTPException, ValueError, RecursionError) as exc:
        raise ValueError("peer unavailable or quarantined") from exc
