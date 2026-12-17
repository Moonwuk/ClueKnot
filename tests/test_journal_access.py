"""Synthetic journal readers. Only the operator's stdin can grant access."""

from __future__ import annotations

import io
import json
import os
import secrets
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection
from threading import Thread
from types import SimpleNamespace

import pytest

from moonmcp import insights, journal_access, report_transport
from moonmcp.journal_access import AgentAccess


@pytest.fixture
def keys(monkeypatch):
    for name in os.environ.copy():
        if name.startswith("MOONMCP_READER_"):
            monkeypatch.delenv(name)
    monkeypatch.delenv("MOONMCP_REPORT_TOKEN", raising=False)
    values = {name: secrets.token_hex(32) for name in ("ONE", "TWO")}
    for name, value in values.items():
        monkeypatch.setenv("MOONMCP_READER_" + name, value)
    return values


def report():
    counts = dict.fromkeys(insights.FIELDS, 0)
    counts.update(artifacts=3, damaged=1, calls=12345, findings=54321)
    return {"version": 1, "counts": counts}


@contextmanager
def serve(access):
    with report_transport.server(report(), 0, access=access) as http:
        t = Thread(target=http.serve_forever, args=(0.02,), daemon=True)
        t.start()
        try:
            yield http.server_port
        finally:
            http.shutdown()
            t.join(3)


def request(port, key, method, params=None, *, status=200, headers=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        h = {"Authorization": "Bearer " + key, "Content-Type": "application/json"}
        h.update(headers or {})
        if method == "/metrics":
            connection.request("GET", method, headers=h)
        else:
            body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
            connection.request("POST", "/mcp", json.dumps(body), h)
        response = connection.getresponse()
        payload = response.read()
        assert response.status == status
        assert response.getheader("Cache-Control") == "no-store"
        if status != 200:
            assert not payload
            return {}
        return json.loads(payload)
    finally:
        connection.close()


def check(section):
    return {"name": "journal_check", "arguments": {"section": section}}


def test_two_live_grants_and_no_alternate_read_path(keys, monkeypatch):
    shared = secrets.token_hex(32)
    monkeypatch.setenv("MOONMCP_REPORT_TOKEN", shared)
    access = AgentAccess()
    with pytest.raises(ValueError):
        report_transport.server(report(), 0, access=access, checks=True)
    with serve(access) as port:
        one, two = keys["ONE"], keys["TWO"]
        request(port, shared, "initialize", status=401)
        request(port, one, "initialize", status=403)
        access.command("grant ONE integrity 60 2")
        access.command("grant TWO usage,completeness 60 2")
        request(port, one, "initialize", headers={"Origin": "null"}, status=403)
        for key, sections in [(one, ["integrity"]), (two, ["usage", "completeness"])]:
            init = request(port, key, "initialize")["result"]
            assert init["capabilities"] == {"tools": {}}
            (tool,) = request(port, key, "tools/list")["result"]["tools"]
            assert tool["inputSchema"]["properties"]["section"]["enum"] == sections
            assert request(port, key, "resources/list")["result"] == {"resources": []}
            assert "error" in request(port, key, "resources/read", {"uri": report_transport.URI})
            request(port, key, "/metrics", status=403)

        request(port, one, "tools/call", check("usage"), status=403)
        for bad in (check("private-value"), {"name": "resume"}, {**check("integrity"), "x": 0}):
            assert "error" in request(port, one, "tools/call", bad)
        assert access.command("status")["readers"]["ONE"]["remaining"] == 2
        reply = request(port, one, "tools/call", check("integrity"))["result"]
        assert reply["structuredContent"]["result"]["damaged"] == 1
        assert json.loads(reply["content"][0]["text"]) == reply["structuredContent"]
        assert all(s not in str(reply) for s in ("12345", "54321", "snapshot_sha256"))

        access.command("pause ONE")
        request(port, one, "tools/call", check("integrity"), status=403)
        assert (
            request(port, two, "tools/call", check("usage"))["result"]["structuredContent"][
                "result"
            ]["calls"]
            == 12345
        )
        access.command("resume ONE")
        access.command("revoke TWO")
        request(port, two, "tools/call", check("usage"), status=403)
        request(port, one, "tools/call", check("integrity"))
        request(port, one, "tools/call", check("integrity"), status=403)
        states = access.command("status")["readers"]
        assert states["ONE"]["state"] == "exhausted"
        assert states["TWO"]["state"] == "revoked"
        events = access.command("events")["events"]
        assert sum(e["event"] == "read_granted" for e in events) == 3
        assert any(e["event"] == "read_denied" for e in events)
        for marker in (one, two, shared, "private-value", "12345", "54321"):
            assert marker not in str([states, events])


def test_spend_rechecks_after_authorization_and_is_atomic(keys):
    access = AgentAccess()
    access.command("grant ONE integrity 60 1")
    assert access.sections("ONE")
    access.command("pause ONE")
    assert not access.spend("ONE", "integrity")
    access.command("resume ONE")
    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(lambda _: access.spend("ONE", "integrity"), range(40))) == 1
    for cmd in ("resume ONE", "grant ONE usage 90 2", "pause ONE"):
        with pytest.raises(ValueError):
            access.command(cmd)
    access.command("revoke ONE")
    with pytest.raises(ValueError):
        access.command("resume ONE")


def test_pause_does_not_extend_expiry(keys, monkeypatch):
    now = 100
    monkeypatch.setattr(
        journal_access, "time", SimpleNamespace(monotonic=lambda: now, time=lambda: 0)
    )
    access = AgentAccess()
    access.command("grant ONE integrity 5 10")
    access.command("grant TWO usage 5 10")
    access.command("pause ONE")
    now += 5
    with pytest.raises(ValueError):
        access.command("resume ONE")
    assert not access.spend("TWO", "usage")
    assert all(r["state"] == "expired" for r in access.command("status")["readers"].values())


@pytest.mark.parametrize(
    "line",
    [
        "grant ONE integrity 0 1",
        "grant ONE usage 86401 10",
        "grant ONE usage 60 10001",
        "grant ONE other 60 1",
        "grant ONE usage,usage 60 1",
        "grant THREE integrity 60 1",
        "revoke ONE",
        "resume ONE",
        "grant ONE",
        "status ONE",
        "grant ONE usage 2 -1",
    ],
)
def test_bad_commands_do_not_grant(keys, line):
    access = AgentAccess()
    with pytest.raises(ValueError):
        access.command(line)
    assert not access.sections("ONE")


def test_requires_independent_keys(keys, monkeypatch):
    monkeypatch.setenv("MOONMCP_REPORT_TOKEN", keys["ONE"])
    with pytest.raises(ValueError):
        AgentAccess()
    monkeypatch.delenv("MOONMCP_REPORT_TOKEN")
    for bad in ("short", keys["ONE"]):
        monkeypatch.setenv("MOONMCP_READER_TWO", bad)
        with pytest.raises(ValueError):
            AgentAccess()
    for name in keys:
        monkeypatch.delenv("MOONMCP_READER_" + name)
    with pytest.raises(ValueError):
        AgentAccess()


def test_operator_console_and_eof(keys, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(insights, "inspect", lambda _: {"report": report()})
    monkeypatch.setattr(sys, "argv", ["moonmcp-journal", "serve", "--agents"])
    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO(f"{keys['ONE']}\ngrant ONE usage 300 1\nstatus\nrevoke ONE\nevents\n"),
    )
    assert insights.main() == 0
    stdout = capsys.readouterr().out
    assert keys["ONE"] not in stdout
    ready, error, grant, status, revoked, events = map(json.loads, stdout.splitlines())
    assert ready["mode"] == "agents"
    assert "error" in error
    assert grant["state"] == "active" and revoked["state"] == "revoked"
    assert status["readers"]["TWO"]["state"] == "ungranted"
    assert [e["event"] for e in events["events"]] == ["grant", "revoke"]


def test_close_blocks_pending_reads_and_forgets_all_credentials(keys):
    access = AgentAccess()
    access.command("grant ONE usage 30 2")
    assert access.authenticate("Bearer " + keys["ONE"]) == "ONE"
    access.close()
    assert not access.spend("ONE", "usage")
    assert access.authenticate("Bearer " + keys["ONE"]) is None
    with pytest.raises(ValueError):
        access.command("grant TWO usage 30 2")


def test_event_buffer_is_bounded_and_drops_unknown_credentials(keys):
    access = AgentAccess()
    for _ in range(225):
        assert access.authenticate("private-value") is None
    entries = access.command("events")["events"]
    assert len(entries) == 200 and "private-value" not in str(entries)
