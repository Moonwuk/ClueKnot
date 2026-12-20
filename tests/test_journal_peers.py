"""Synthetic journal calls only. All sockets are bound to loopback."""

import asyncio
import hashlib
import json
import secrets
from contextlib import contextmanager
from http.client import HTTPConnection
from threading import Thread

import pytest

from moonmcp import insights, journal_checks, report_transport
from moonmcp.config import validate_config
from moonmcp.families.journal_peers import JournalSources

from .test_agent_workflow_protocol import _error, _ok, _session


def snapshot(**counts):
    return {"version": 1, "counts": {**dict.fromkeys(insights.FIELDS, 0), **counts}}


@contextmanager
def publish(monkeypatch, alias, data, *, checks=True):
    key = secrets.token_hex(32)
    monkeypatch.setenv("MOONMCP_REPORT_TOKEN", key)
    monkeypatch.setenv("MOONMCP_PEER_" + alias, key)
    with report_transport.server(data, 0, checks=checks) as http:
        # Capture the actual wire-level requests, separately from client-side verification.
        requests = []
        handler = http.RequestHandlerClass
        original = handler.do_POST

        def record(self):
            if self.headers.get("Content-Length"):
                import io

                content = self.rfile.read(int(self.headers["Content-Length"]))
                requests.append(json.loads(content))
                body = self.rfile
                try:
                    self.rfile = io.BytesIO(content)
                    original(self)
                finally:
                    self.rfile = body

        handler.do_POST = record
        worker = Thread(target=http.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            pin = hashlib.sha256(report_transport.encode(data)).hexdigest()
            yield f"{alias}={http.server_port},{pin}", key, requests
        finally:
            http.shutdown()
            worker.join(3)


async def test_real_stdio_calls_two_local_reports_without_forwarding_client_data(
    monkeypatch, tmp_path
):
    a = snapshot(findings=5, classified=2, explained=1)
    b = snapshot(artifacts=4, damaged=1, calls=4, errors=1, elapsed_ms=71)
    with (
        publish(monkeypatch, "FIRST", a) as (first, key1, seen1),
        publish(monkeypatch, "SECOND", b) as (second, key2, seen2),
    ):
        config = dict(
            MOONMCP_JOURNAL_PEERS=f"{first} {second}",
            MOONMCP_PEER_FIRST=key1,
            MOONMCP_PEER_SECOND=key2,
            MOONMCP_COMPACT="1",
            MOONMCP_AUDIT_LOG=str(tmp_path / "audit.jsonl"),
        )
        async with _session(tmp_path, **config) as client:
            names = {t.name for t in (await client.list_tools()).tools}
            assert {"journal_sources", "journal_check"} <= names
            inventory = await _ok(client, "journal_sources")
            assert [r["source"] for r in inventory["sources"]] == ["FIRST", "SECOND"]
            assert not seen1 and not seen2
            assert (
                key1 not in str(inventory)
                and key2 not in str(inventory)
                and "127.0.0.1" not in str(inventory)
            )
            for args in (
                dict(source="UNKNOWN", section="usage"),
                dict(source="FIRST", section="other"),
                dict(source="SECOND", section="integrity", port=8080),
            ):
                await _error(client, "journal_check", **args)
            assert not seen1 and not seen2
            result = await _ok(client, "journal_check", source="FIRST", section="completeness")
            assert result["check"]["status"] == "partial"
            assert result["source"] == "FIRST" and result["trust"] == "untrusted"
            assert result["result"]["missing"]["classified"] == 3
            assert result["result"]["missing"]["explained"] == 4
            assert not seen2
            integrity = await _ok(client, "journal_check", source="SECOND", section="integrity")
            assert integrity["check"]["status"] == "failed"
            assert integrity["check"]["coverage"] == "complete"
            assert integrity["result"] == dict(total=4, verified=3, damaged=1, status="mismatch")
            usage = await _ok(client, "journal_check", source="SECOND", section="usage")
            assert usage["check"]["status"] == "complete"
            assert usage["check"]["result"] == "unknown"
            assert usage["result"] == dict(calls=4, errors=1, mean_ms=17.75, error_percent=25)
            assert usage["snapshot_sha256"] == second.split(",")[1]
            assert [r["params"] for r in seen1 if r["method"] == "tools/call"] == [
                {"name": "journal_check", "arguments": {"section": "completeness"}}
            ]
            assert [r["params"]["arguments"] for r in seen2 if r["method"] == "tools/call"] == [
                {"section": "integrity"},
                {"section": "usage"},
            ]
        log = (tmp_path / "audit.jsonl").read_text()
        assert "journal_check" in log and "completeness" in log
        assert all(
            secret not in log + str(seen1) + str(seen2)
            for secret in (key1, key2, "UNKNOWN", "FIRST", "SECOND")
        )


async def test_opt_in_and_profile_filter(monkeypatch, tmp_path):
    async with _session(tmp_path) as c:
        assert not {"journal_sources", "journal_check"} & {
            t.name for t in (await c.list_tools()).tools
        }
    with publish(monkeypatch, "LAB", snapshot()) as (spec, key, seen):
        async with _session(
            tmp_path, MOONMCP_JOURNAL_PEERS=spec, MOONMCP_PEER_LAB=key, MOONMCP_PROFILE="knowledge"
        ) as c:
            assert not {"journal_sources", "journal_check"} & {
                t.name for t in (await c.list_tools()).tools
            }
            await _error(c, "journal_check", source="LAB", section="usage")
            assert not seen


def test_preflight_hides_credentials_and_rejects_bad_config(monkeypatch):
    key = secrets.token_hex(32)
    spec = "ALPHA=6101," + "0" * 64
    monkeypatch.setenv("MOONMCP_PEER_ALPHA", key)
    for invalid in [spec + " " + spec, "NOT_A_PORT", spec.replace("ALPHA", "BETA")]:
        monkeypatch.setenv("MOONMCP_JOURNAL_PEERS", invalid)
        result = validate_config()
        assert "MOONMCP_JOURNAL_PEERS" in result["invalid"]
        assert invalid not in str(result) and key not in str(result)
    monkeypatch.setenv("MOONMCP_JOURNAL_PEERS", spec)
    assert "MOONMCP_JOURNAL_PEERS" not in validate_config()["invalid"]


@pytest.mark.parametrize("changes", ["pin", "legacy", "description", "reply"])
async def test_drift_quarantines_only_offending_source(monkeypatch, changes):
    with publish(monkeypatch, "LAB", snapshot(), checks=changes != "legacy") as (spec, _, seen):
        if changes == "pin":
            spec = spec.split(",")[0] + "," + "0" * 64
        monkeypatch.setenv("MOONMCP_JOURNAL_PEERS", spec)
        peers = JournalSources()
        original = report_transport.decode

        def drift(raw):
            obj = original(raw)
            result = obj.get("result", {})
            if changes == "description" and "tools" in result:
                result["tools"][0]["description"] = "changed"
            if changes == "reply" and "structuredContent" in result:
                result["structuredContent"]["result"]["calls"] = True
            return obj

        monkeypatch.setattr(report_transport, "decode", drift)
        assert (await peers.read("LAB", "usage"))["error"] == "journal_quarantined"
        assert peers.sources()["sources"][0]["state"] == "quarantined"
        assert any(r["method"] == "tools/call" for r in seen) == (changes == "reply")
        n = len(seen)
        assert (await peers.read("LAB", "usage"))["error"] == "journal_quarantined"
        assert len(seen) == n


def test_only_closed_tool_and_arguments_allowed(monkeypatch):
    with publish(monkeypatch, "LAB", snapshot()) as (spec, key, _):
        port = int(spec.split("=")[1].split(",")[0])
        for name, args in [
            ("other", {}),
            ("journal_check", {"section": "other"}),
            ("journal_check", {"section": "integrity", "unexpected": "text"}),
        ]:
            conn = HTTPConnection("127.0.0.1", port, timeout=2)
            try:
                conn.request(
                    "POST",
                    "/mcp",
                    report_transport.encode(
                        dict(
                            jsonrpc="2.0",
                            id=2,
                            method="tools/call",
                            params=dict(name=name, arguments=args),
                        )
                    ),
                    headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"},
                )
                result = json.loads(conn.getresponse().read())
                assert result["error"]["code"] == -32602 and "result" not in result
            finally:
                conn.close()


async def test_unavailable_source_does_not_disable_another_or_return_fallback(monkeypatch):
    with publish(monkeypatch, "DOWN", snapshot()) as (down, _, _):
        with publish(monkeypatch, "UP", snapshot()) as (up, _, _):
            monkeypatch.setenv("MOONMCP_JOURNAL_PEERS", down + " " + up)
            peers = JournalSources()
            original = report_transport.fetch

            def unavailable(port, *args, **kwargs):
                if port == peers.plans["DOWN"][0]:
                    raise ConnectionError("private message")
                return original(port, *args, **kwargs)

            monkeypatch.setattr(report_transport, "fetch", unavailable)
            failed, ok = await asyncio.gather(
                peers.read("DOWN", "usage"), peers.read("UP", "usage")
            )
            assert failed == {"error": "journal_unavailable", "retryable": True}
            assert ok["result"]["mean_ms"] is None
            assert ok["result"]["error_percent"] is None
            assert journal_checks.calculate(snapshot(), "integrity")["result"]["status"] == "empty"


def test_reused_local_endpoint_refused(monkeypatch):
    monkeypatch.setenv("MOONMCP_PEER_LAB", secrets.token_hex(32))
    monkeypatch.setenv("MOONMCP_PEER_TEAM", secrets.token_hex(32))
    with pytest.raises(ValueError, match="ambiguous"):
        report_transport.peer_plans(["LAB=6144," + "1" * 64, "TEAM=6144," + "2" * 64])


async def test_busy_and_changed_pin_do_not_affect_other_source(monkeypatch):
    with (
        publish(monkeypatch, "FIRST", snapshot()) as (spec1, _, seen1),
        publish(monkeypatch, "SECOND", snapshot(calls=2)) as (spec2, _, seen2),
    ):
        monkeypatch.setenv(
            "MOONMCP_JOURNAL_PEERS", spec1.split(",")[0] + "," + "0" * 64 + " " + spec2
        )
        peers = JournalSources()
        with peers.locks["FIRST"]:
            assert (await peers.read("FIRST", "usage"))["error"] == "journal_busy"
            assert not seen1
        assert (await peers.read("FIRST", "usage"))["error"] == "journal_quarantined"
        assert not seen2
        assert (await peers.read("SECOND", "usage"))["result"]["calls"] == 2
        assert [s["state"] for s in peers.sources()["sources"]] == ["quarantined", "configured"]
