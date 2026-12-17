"""Synthetic loopback services only. Never read a full resource to get a section."""

import json
import os
import secrets
from contextlib import contextmanager
from threading import Thread

import pytest

from moonmcp import insights, journal_access, journal_checks, reader_federation, report_transport
from moonmcp.reader_federation import Federation


@pytest.fixture(autouse=True)
def clear_readers(monkeypatch):
    for k in os.environ.copy():
        if k.startswith("MOONMCP_READER_"):
            monkeypatch.delenv(k)


@contextmanager
def publish(monkeypatch, name, section):
    key = secrets.token_hex(32)
    monkeypatch.setenv("MOONMCP_PEER_" + name, key)
    with monkeypatch.context() as mp:
        mp.setenv("MOONMCP_READER_LOCAL", key)
        if section in journal_checks.NOTE_FIELDS:
            access = journal_access.AgentAccess(note_kind=section)
            data = {"documents": 2, **dict.fromkeys(journal_checks.NOTE_FIELDS[section], 3)}
        else:
            access = journal_access.AgentAccess()
            counts = dict.fromkeys(insights.FIELDS, 0)
            counts.update(calls=3, errors=2, elapsed_ms=29)
            data = {"version": 1, "counts": counts}
        access.command(f"grant LOCAL {section} 60 8")
        pin = reader_federation.pins(data, access)[section]
    with report_transport.server(data, 0, access=access) as server:
        t = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        t.start()
        try:
            yield f"{name}={server.server_port},{pin}", access
        finally:
            server.shutdown()
            t.join(3)


@pytest.mark.parametrize("section", [*journal_checks.SECTIONS, *journal_checks.NOTE_FIELDS])
def test_independent_owners_and_no_cached_success(monkeypatch, section):
    with (
        publish(monkeypatch, "ONE", section) as (first, a),
        publish(monkeypatch, "TWO", section) as (second, b),
    ):
        reader = Federation([first, second], section)
        assert reader.sources()["sources"] == {"ONE": "configured", "TWO": "configured"}
        assert reader.read("PRIVATE") == {"status": "unknown_source"}
        assert len(a.command("events")["events"]) == 1
        view = reader.snapshot()
        assert view["complete"] is True
        assert list(view["sources"]) == ["ONE", "TWO"]
        assert view["sources"]["ONE"]["trust"] == "untrusted"
        assert not any(
            s in json.dumps(view)
            for s in ("snapshot_sha256", os.environ["MOONMCP_PEER_ONE"], "first.md")
        )
        a.command("pause LOCAL")
        assert reader.read("ONE") == {"status": "denied"}
        a.command("resume LOCAL")
        assert reader.read("ONE")["status"] == "ok"
        a.command("revoke LOCAL")
        view = reader.snapshot()
        assert not view["complete"]
        assert view["sources"]["ONE"] == {"status": "denied"}
        assert view["sources"]["TWO"]["status"] == "ok"
        assert b.command("status")["readers"]["LOCAL"]["remaining"] == 6


def test_drift_never_leaks_data_or_disables_healthy_peer(monkeypatch):
    with (
        publish(monkeypatch, "ONE", "wiki") as (one, a),
        publish(monkeypatch, "TWO", "wiki") as (two, _),
    ):
        bad = one.split(",")[0] + "," + "0" * 64
        reader = Federation([bad, two], "wiki")
        for _ in range(2):
            rows = reader.snapshot()["sources"]
            assert rows["ONE"] == {"status": "quarantined"}
            assert rows["TWO"]["result"]["documents"] == 2
        assert a.command("status")["readers"]["LOCAL"]["remaining"] == 7
    assert reader.read("TWO") == {"status": "unavailable"}


def test_mixed_sections_and_duplicate_credentials(monkeypatch):
    with (
        publish(monkeypatch, "ONE", "usage") as (one, a),
        publish(monkeypatch, "TWO", "usage") as (two, _),
    ):
        assert Federation([one], "integrity").read("ONE") == {"status": "denied"}
        assert a.command("status")["readers"]["LOCAL"]["remaining"] == 8
        monkeypatch.setenv("MOONMCP_PEER_ONE", os.environ["MOONMCP_PEER_TWO"])
        with pytest.raises(ValueError):
            Federation([one, two], "usage")


@pytest.mark.parametrize("section", [*journal_checks.SECTIONS, *journal_checks.NOTE_FIELDS])
def test_only_counters_and_closed_statuses(section):
    with pytest.raises(ValueError):
        reader_federation._check_view(
            {"section": section, "result": {"total": 0, "private": "test"}}, section
        )
    with pytest.raises(ValueError):
        reader_federation._check_view({"section": section, "result": {"total": True}}, section)


def test_quarantine_before_call_when_descriptor_changes(monkeypatch):
    with publish(monkeypatch, "ONE", "wiki") as (spec, owner):
        original = report_transport.local_requester

        def factory(*args):
            request = original(*args)

            def altered(method, *a, **kw):
                result = request(method, *a, **kw)
                if method == "tools/list":
                    result["tools"][0]["description"] = "private"
                return result

            return altered

        monkeypatch.setattr(report_transport, "local_requester", factory)
        assert Federation([spec], "wiki").read("ONE") == {"status": "quarantined"}
        assert owner.command("status")["readers"]["LOCAL"]["remaining"] == 8
