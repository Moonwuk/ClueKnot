"""Local regression cases for the privacy and handoff contract."""

import hashlib
import json
import os
import sqlite3
import time
from dataclasses import asdict
from http.client import HTTPConnection
from threading import Thread
from xml.etree import ElementTree as ET

import pytest

from moonmcp import insights, report_retention, report_transport, usage
from moonmcp.audit import AuditLog
from moonmcp.config import Settings, validate_config
from moonmcp.context import build_context
from moonmcp.findings import FindingsStore
from moonmcp.persistence import check_journal_root
from moonmcp.recon.secrets import scan_text

from .test_agent_workflow_protocol import TARGET, _error, _ok, _session

MARKER = "only-in-the-original"
CLAIMS = dict(cwe="CWE-359", source_tool="demo", confidence="medium", confidence_reason=MARKER)


@pytest.fixture
def journal(tmp_path, monkeypatch):
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("MOONMCP_EXPECTED_LOCATION_ID", raising=False)
    ctx = build_context(Settings(state_dir=str(tmp_path)))
    run = ctx.runs.create(TARGET)["id"]
    row = ctx.findings.add(
        target=TARGET, title=MARKER, evidence=MARKER, severity="low", run_id=run, **CLAIMS
    )
    ctx.runs.add_artifact(run, "record", MARKER, MARKER)
    return ctx, row


def test_audit_and_fingerprint_are_closed(tmp_path, caplog):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path=str(path))
    rec = log.record(
        "scope_check",
        decision="deny",
        reason=MARKER,
        target=MARKER,
        tool=MARKER,
        arguments={"raw": MARKER},
    )
    assert rec["reason"] == "scope_denied" and rec["tool"] == "other"
    assert MARKER not in str(rec) + caplog.text + path.read_text()
    token = "ghp_" + "Z" * 36
    text = f'{MARKER} token="{token}"'
    hit = next(h for h in scan_text(text, MARKER) if h.type == "GitHub PAT")
    assert MARKER not in str(asdict(hit)) and "ZZZZ" not in str(asdict(hit))
    assert hit.length == len(token) and hit.offset == text.index(token)
    assert len(hit.redacted) == 24 and hit.redacted != hit.source


def test_config_does_not_create_state_or_echo_values(tmp_path, monkeypatch):
    folder = tmp_path / "not-yet"
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(folder))
    monkeypatch.setenv("MOONMCP_RATE_LIMIT", "NaN")
    monkeypatch.setenv("MOONMCP_PROFILE", MARKER)
    monkeypatch.setenv("MOONMCP_HIDE_TOOLS", MARKER)
    monkeypatch.setenv("MOONMCP_BLOCK_PRIVATE", MARKER)
    report = validate_config()
    assert not report["ok"] and not folder.exists() and MARKER not in str(report)
    assert {
        "MOONMCP_RATE_LIMIT",
        "MOONMCP_PROFILE",
        "MOONMCP_HIDE_TOOLS",
        "MOONMCP_BLOCK_PRIVATE",
    } <= set(report["invalid"])


def test_private_modes_and_alias_refusal(tmp_path):
    root = tmp_path / "new"
    check_journal_root(str(root), prepare=True)
    for name in ("findings.db", "memory.db", "runs.db"):
        assert not (root / name).stat().st_mode & 0o077
    link = tmp_path / "link"
    link.symlink_to(root)
    with pytest.raises(ValueError):
        check_journal_root(str(link))
    os.link(root / "memory.db", root / "usage.db")
    with pytest.raises(ValueError):
        check_journal_root(str(root))


def test_integrity_on_every_body_read(journal, tmp_path):
    ctx, item = journal
    runs, run = ctx.runs, item.run_id
    assert runs.artifact_read(run, 1, limit=1)["content"] == MARKER[0]
    with runs._db:
        runs._db.execute("UPDATE artifacts SET content = content || 'x'")
    with pytest.raises(ValueError, match="integrity"):
        runs.artifact_read(run, 1, limit=1)
    with pytest.raises(ValueError, match="integrity"):
        runs.artifacts(run, include_content=True)
    assert "content" not in runs.artifacts(run)[0]
    result = insights.inspect(tmp_path)
    assert result["report"]["counts"]["damaged"] == 1
    assert "failure" in insights.junit(result["report"])
    assert MARKER not in str(result)


def test_atomic_handoff_with_two_connections(journal, tmp_path):
    ctx, row = journal
    other = FindingsStore(db_path=str(tmp_path / "findings.db"))
    assert other.get(row.id).confidence_reason == MARKER
    ctx.findings.set_outcome(row.id, "duplicate", expected_decision_id=0)
    first = other.history(row.id)["decisions"][0]["id"]
    other.set_outcome(row.id, "wont_fix", expected_decision_id=first)
    with pytest.raises(ValueError, match="stale"):
        ctx.findings.set_outcome(row.id, "duplicate", expected_decision_id=first)
    assert ctx.findings.get(row.id).outcome == "wont_fix"
    assert len(other.history(row.id)["decisions"]) == 2
    latest = ctx.findings.history(row.id, current_only=True)
    assert latest == dict(finding_id=row.id, decision_id=first + 1, outcome="wont_fix")
    assert (
        ctx.findings.history(row.id, current_only=True, before_id=first)["error"] == "invalid_input"
    )


@pytest.mark.parametrize(
    "extra",
    [
        {"cwe": "CWE-1x"},
        {"confidence": "high"},
        {"confidence_reason": "yes"},
        {"source_tool": "a/b"},
    ],
)
def test_bad_provenance(extra):
    with pytest.raises(ValueError):
        FindingsStore().add(target=TARGET, severity="info", title="record", **extra)


@pytest.mark.asyncio
async def test_public_exports_and_usage_across_protocol(tmp_path):
    args = dict(
        target=TARGET,
        severity="info",
        title=MARKER,
        detail=MARKER,
        evidence=MARKER,
        idempotency_key="single",
        **CLAIMS,
    )
    async with _session(tmp_path, MOONMCP_USAGE="1") as client:
        run = (await _ok(client, "run_start", target=TARGET))["run"]["id"]
        args["run_id"] = run
        row = (await _ok(client, "add_finding", **args))["recorded"]
        assert row["cwe"] == "CWE-359"
        current = await _ok(client, "finding_history", finding_id=row["id"], current_only=True)
        assert current == {"finding_id": row["id"], "outcome": "", "decision_id": 0}
        assert (await _ok(client, "add_finding", **args))["recorded"]["id"] == row["id"]
        await _error(client, "add_finding", **dict(args, cwe="CWE-42"))
        await _error(client, "export_findings", project="unbound", run_id=run, audience="share")
        for fmt in ("csv", "json", "summary", "sarif"):
            out = await _ok(client, "export_findings", format=fmt, audience="share")
            assert MARKER not in json.dumps(out) and TARGET not in json.dumps(out)
            assert out["audience"] == "share"
        assert MARKER in str(await _ok(client, "export_findings", format="json"))
        await _ok(
            client,
            "label_finding",
            finding_id=row["id"],
            outcome="duplicate",
            expected_decision_id=0,
        )
        await _error(
            client,
            "label_finding",
            "stale_decision",
            finding_id=row["id"],
            outcome="wont_fix",
            expected_decision_id=0,
        )
        current = await _ok(client, "finding_history", finding_id=row["id"], current_only=True)
        assert current == {"finding_id": row["id"], "outcome": "duplicate", "decision_id": 1}
    stats = {r["tool"]: r for r in usage.totals(tmp_path)}
    assert stats["add_finding"]["calls"] == 3 and stats["add_finding"]["errors"] == 1
    assert MARKER.encode() not in (tmp_path / "usage.db").read_bytes()


def test_dashboard_and_formats(journal, tmp_path):
    v = insights.inspect(tmp_path)
    assert v == insights.inspect(tmp_path)
    report = v["report"]
    for field in ("linked", "explained", "classified", "attributed", "evidence", "artifacts"):
        assert report["counts"][field] == 1
    assert report["counts"]["reviewed"] == report["counts"]["platform_events"] == 0
    assert "moonmcp_findings 1" in insights.prometheus(report)
    assert ET.fromstring(insights.junit(report)).get("failures") == "0"
    assert json.loads(insights.otlp(report))["resourceMetrics"]
    assert MARKER not in insights.viewer(v) and TARGET not in insights.viewer(v)
    assert not (tmp_path / "usage.db").exists()


def test_prune_dry_run_change_then_confirm(journal, tmp_path, monkeypatch):
    monkeypatch.setenv("MOONMCP_USAGE", "1")
    usage.record("add_finding", True, time.monotonic())
    with sqlite3.connect(tmp_path / "usage.db") as db:
        db.execute("UPDATE usage SET day='1999-01-01'")
    path = tmp_path / "journal-reports" / report_retention.save(tmp_path, "html", "fixture")
    assert not path.stat().st_mode & 0o077
    keep = path.parent / "other.html"
    keep.write_text("test")
    os.utime(path, (1, 1))
    first = report_retention.expire(tmp_path, 30)
    assert first["usage_rows"] == first["reports"] == 1 and path.exists()
    os.utime(path, (2, 2))
    with pytest.raises(ValueError):
        report_retention.expire(tmp_path, 30, first["plan"])
    assert usage.totals(tmp_path) and path.exists()
    new = report_retention.expire(tmp_path, 30)
    report_retention.expire(tmp_path, 30, new["plan"])
    assert not path.exists() and keep.exists() and not usage.totals(tmp_path)
    assert insights.inspect(tmp_path)["report"]["counts"]["artifacts"] == 1


def test_aggregate_schema_is_closed(journal, tmp_path):
    report = insights.inspect(tmp_path)["report"]
    for bad in [{"calls": True}, {"unknown": MARKER}, {"damaged": 100}, {"errors": -1}]:
        with pytest.raises(ValueError):
            insights.aggregate(dict(report, counts={**report["counts"], **bad}))
    with pytest.raises(ValueError):
        report_transport.decode(b'{"x":1,"x":1}')


def test_read_only_federation(journal, tmp_path, monkeypatch):
    report = insights.inspect(tmp_path)["report"]
    key = "test-only" * 5
    monkeypatch.setenv("MOONMCP_REPORT_TOKEN", key)
    monkeypatch.setenv("MOONMCP_PEER_ONE", key)
    with report_transport.server(report, 0) as http:
        t = Thread(target=http.serve_forever, daemon=True)
        t.start()
        try:

            def get(headers):
                conn = HTTPConnection("127.0.0.1", http.server_port, timeout=2)
                conn.request("GET", "/metrics", headers=headers)
                res = conn.getresponse()
                assert res.getheader("Cache-Control") == "no-store"
                return res.status, res.read()

            auth = {"Authorization": "Bearer " + key}
            assert get({})[0] == 401
            assert get(dict(auth, Host="other.invalid"))[0] == 403
            assert get(dict(auth, Origin="null"))[0] == 403
            assert get(auth) == (200, insights.prometheus(report).encode())
            digest = hashlib.sha256(report_transport.encode(report)).hexdigest()
            spec = f"ONE={http.server_port},{digest}"
            assert report_transport.federate([spec]) == {"ONE": report}
            with pytest.raises(ValueError, match="quarantined"):
                report_transport.federate([spec.replace(digest, "0" * 64)])
            with pytest.raises(ValueError):
                report_transport.federate([spec, spec])
        finally:
            http.shutdown()
            t.join(3)


def test_audit_record_with_oversize_denial_still_has_reason(tmp_path):
    path = tmp_path / "log"
    event = AuditLog(path=str(path), max_bytes=512).record(
        "scope_check", decision="deny", tool="run_start", target=MARKER * 300
    )
    assert event["reason"] == "scope_denied" and event["oversized"]
    assert MARKER not in path.read_text()


def test_aliased_directory_refused_before_creation(tmp_path, monkeypatch):
    folder = tmp_path / "outside"
    folder.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(folder)
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(alias / "notyet"))
    assert "MOONMCP_STATE_DIR" in validate_config()["invalid"]
    with pytest.raises(ValueError):
        build_context()
    assert not (folder / "notyet").exists()


def test_no_local_paths_or_arbitrary_aliases_in_peer_config(monkeypatch):
    monkeypatch.setenv("MOONMCP_PEER_ONE", "test" * 10)
    for name in ("../path", "ONE=http://example.invalid", "ONE=22", "ONE=00000"):
        with pytest.raises(ValueError):
            report_transport.federate([name + "," + "a" * 64])
