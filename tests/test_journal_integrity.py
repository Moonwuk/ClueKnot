"""Offline regression cases for independent review and saved journal identities."""

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from datetime import datetime
from functools import partial

import pytest

from moonmcp import journal_check as audit
from moonmcp.findings import FindingsStore
from moonmcp.flags import FlagStore
from moonmcp.memory import MemoryStore
from moonmcp.report.desk import historical_review, review_record
from moonmcp.report.editorial import finding_view

from .test_agent_workflow_protocol import PROJECT, TARGET, _ok, _session
from .test_editorial_review import FORM, add


def test_new_time_stable_legacy_unknown(tmp_path):
    path = str(tmp_path / "memory.db")
    args = dict(kind="note", title="Edition")
    with closing(MemoryStore(path)) as m:
        mid = m.add(**args)
        created = m.get(mid)["created_at"]
        assert datetime.fromisoformat(created).utcoffset().total_seconds() == 0
    with closing(MemoryStore(path)) as m:
        assert m.add(**args) == mid and len(m.revisions(mid)) == 1
        m.add(**args, body="Changed")
        assert m.get(mid)["created_at"] == created and len(m.revisions(mid)) == 2
        with m._db:
            m._db.execute("UPDATE memory SET created_at=''")
        m.add(**args, body="New text")
        assert m.get(mid)["created_at"] == ""


def test_legacy_projection_keeps_history_but_never_counts_as_curated():
    with closing(FindingsStore()) as store, closing(MemoryStore(findings=store)) as m:
        note = m.add(kind="note", title="Edition", trust="curated")
        fid = add(store)
        mid = m.add(kind="finding", title="Edition", trust="curated", finding=store.get(fid))
        store.set_outcome(fid, "false_positive")
        assert m.search("Edition", trust="curated", limit=1)[0]["id"] == note
        (row,) = m.search("", trust="untrusted")
        assert row["id"] == mid and row["outcome"] == "false_positive"
        assert m.stats()["by_trust"] == {"curated": 1, "untrusted": 1}
        assert m.get(mid)["stored_trust"] == m.revisions(mid)[0]["trust"] == "curated"


def test_history_is_local_unscoped_and_never_approved(tmp_path):
    with closing(FindingsStore(db_path=str(tmp_path / "findings.db"))) as store:
        fid = add(store, run="")
        review = partial(historical_review, store, fid)
        snapshot = review()["snapshot"]
        result = review(action="decide", snapshot=snapshot, form=FORM)
        assert not result["approved"] and not store.get(fid).run_id
        assert review(action="decide", snapshot=review()["snapshot"], form=FORM) == result
        with pytest.raises(ValueError):
            review(action="decide", snapshot=snapshot, form=FORM)
        assert store.report_quality()["reviewed_records"] == 0
        store.set_outcome(fid, "false_positive")
        assert review()["verdict"] == "stale"
        assert len(review(action="history")["reviews"]) == 1
        with pytest.raises(ValueError):
            historical_review(store, add(store, title="Bound"))
        with pytest.raises(ValueError):
            review(action="platform")
    out = subprocess.check_output(
        [sys.executable, "-m", "moonmcp.report.desk", "show", "--historical", "--id", str(fid)],
        env={**os.environ, "MOONMCP_STATE_DIR": str(tmp_path)},
    )
    assert json.loads(out)["verdict"] == "stale"
    assert not (tmp_path / "memory.db").exists()


def mark(flags, project, run="run", **kw):
    return flags.record(
        project,
        TARGET,
        "Page number",
        [{"ref": "fixture://book", "source_group": "book"}],
        run_id=run,
        **kw,
    )["flag"]["id"]


def test_explicit_bind_rejects_ambiguous_projects():
    with closing(FlagStore()) as flags, closing(FindingsStore()) as store:
        desk = partial(review_record, store, flags, PROJECT, "run", add(store))
        with pytest.raises(ValueError):
            desk(action="bind")
        mark(flags, PROJECT)
        with pytest.raises(ValueError):
            desk()
        assert desk(action="bind") == {"project_scope": "bound"}
        assert desk()["snapshot"]
        for p in (PROJECT, "other"):
            mark(flags, p, "ambiguous")
        with pytest.raises(ValueError):
            flags.bind_inferred("ambiguous", PROJECT)
        assert flags.project_scope("ambiguous", PROJECT) == "inferred"


def test_only_cited_revisions_invalidate_approval(tmp_path):
    path = str(tmp_path / "memory.db")
    with (
        closing(FindingsStore()) as store,
        closing(MemoryStore(path)) as m,
        closing(FlagStore(path)) as flags,
    ):
        flags.project_scope("run", PROJECT, bind=True)
        fid = add(store)
        desk = partial(review_record, store, flags, PROJECT, "run", fid)
        note = partial(m.add, kind="note", target=TARGET, run_id="run")
        one = note(title="A")
        two = note(title="B")
        other = note(title="C")
        flag = mark(flags, PROJECT, subject=f"memory:{one}", purpose="evidence")
        for subject in (f"finding:{fid}", f"memory:{two}"):
            flags.link(PROJECT, flag, subject, "marks", "page", purpose="evidence")
        with pytest.raises(ValueError):
            desk(
                action="decide",
                note_ids=[other],
                form=FORM,
                snapshot=desk(note_ids=[other])["snapshot"],
            )
        pin = desk(note_ids=[one])
        assert pin["note_versions"][str(one)][0] == 1
        with pytest.raises(ValueError):
            desk(action="decide", snapshot=pin["snapshot"], form=FORM)
        desk(action="decide", note_ids=[one], form=FORM, snapshot=pin["snapshot"])
        note(title="B", body="Other edit")
        prior = desk()
        assert prior["record"]["review"]["approved"]
        note(title="A", body="Private revision")
        view = finding_view(store, flags, run_id="run", project=PROJECT)
        review = view["findings"][0]["review"]
        assert review["human_status"] == "stale" and not review["approved"]
        assert "Private revision" not in str(view) and "note_versions" not in str(view)
        with pytest.raises(ValueError):
            desk(action="decide", form=FORM, snapshot=prior["snapshot"])
        desk(action="decide", form=FORM, snapshot=desk()["snapshot"])
        assert desk()["record"]["review"]["approved"]
        assert [r["note_versions"][str(one)][0] for r in desk(action="history")["reviews"]] == [
            2,
            1,
        ]
        flags.link(PROJECT, flag, f"memory:{one}", "marks", "Removed", active=False)
        assert "missing_note_version" in desk()["record"]["review"]["blockers"]
        assert not desk()["record"]["review"]["approved"]


def test_dedup_never_turns_a_copy_into_a_read():
    def event(i, status):
        return {"session_id": "one", "call_id": str(i), "outcome": status}

    rows = [event(i, "error" if i < 9 else "no_error") for i in range(39)]
    rows += [event(i, "copy") for i in range(15)] + [event(10, "no_error")]
    assert audit.summarize(rows) == dict(
        saved_before=0,
        returned_after=0,
        matched_after=0,
        rows=55,
        pairs=39,
        copies_with_ids=15,
        additional_full_rows=1,
        missing_ids=0,
        copy_only_pairs=0,
        error_pairs=9,
        no_error_only_pairs=30,
        conflicting_pairs=0,
        unknown_pairs=0,
    )
    rows += [event(10, "error"), {"outcome": "unknown"}, dict(event(1, "copy"), session_id="two")]
    stats = audit.summarize(rows)
    assert stats["conflicting_pairs"] == stats["copy_only_pairs"] == stats["missing_ids"] == 1
    assert stats["pairs"] == 40


async def test_restart_two_clients_and_read_only_checks(tmp_path, monkeypatch):
    a, b = tmp_path / "first", tmp_path / "second"
    async with _session(a) as c:
        note = await _ok(c, "memory_add", title="Edition", kind="note", target=TARGET)
        await _ok(
            c,
            "flag_record",
            project=PROJECT,
            target=TARGET,
            observation="Check page",
            subject=note["subject"],
            purpose="evidence",
            evidence=[dict(ref="fixture://book", source_group="book")],
        )
        item = await _ok(c, "add_finding", title="Page count", target=TARGET, severity="medium")
    for folder, count in [(b, 0), (a, 1)]:
        async with _session(folder) as c:
            assert (
                len(
                    (await _ok(c, "flag_search", project=PROJECT, subject=note["subject"]))["flags"]
                )
                == count
            )
            result = await _ok(c, "list_findings", project=PROJECT)
            assert result["summary"]["total"] == count
            if count:
                assert not result["findings"][0]["flags"]
                assert (await _ok(c, "memory_get", item_id=item["memory_id"]))[
                    "trust"
                ] == "untrusted"

    def snapshot():
        return {p.name: p.read_bytes() for p in a.glob("*.db")}

    before = snapshot()
    first = audit.inspect_state(a)
    assert before == snapshot()
    assert first["location_id"] != audit.inspect_state(b)["location_id"]
    assert first["broken_mirrors"] == first["dangling_marks"] == first["missing_revisions"] == 0
    with closing(sqlite3.connect(a / "memory.db")) as db, db:
        db.execute("DELETE FROM memory")
    bad = audit.inspect_state(a)
    assert bad["check"]["status"] == "failed"
    assert "broken_mirrors" in bad["check"]["reasons"]
    assert bad["broken_mirrors"] == bad["dangling_marks"] == 1
    monkeypatch.setattr(audit.metadata, "version", lambda _: "0.1.0")
    assert audit.runtime(str(a))["versions_match"] is False
    assert str(a) not in str(first)


def test_synthetic_compaction_replay_requires_a_distinct_return_in_same_session():
    save = dict(
        session_id="local",
        call_id="A",
        record="note",
        outcome="no_error",
        observation="saved_before",
    )
    read = dict(save, call_id="B", observation="returned_after")
    rows = [save, dict(read, outcome="copy"), dict(read, session_id="other")]
    assert audit.summarize(rows)["matched_after"] == 0
    rows.extend([read, read])
    assert audit.summarize(rows)["matched_after"] == 1
    assert audit.summarize(rows + [dict(read, outcome="error")])["matched_after"] == 0
    assert audit.summarize([save, dict(read, call_id="A")])["matched_after"] == 0


def test_private_events_cli_never_echoes_content(tmp_path):
    cmd = [sys.executable, "-m", "moonmcp.journal_check", "--events", "--state", str(tmp_path)]
    row = dict(session_id="private-alias", call_id="C", outcome="no_error")
    report = subprocess.run(cmd, input=json.dumps(row), text=True, capture_output=True, check=True)
    data = json.loads(report.stdout)
    assert data["events"]["pairs"] == 1 and data["journals"][0]["error"]
    assert data["journals"][0]["check"]["status"] == "unavailable"
    assert data["events"]["check"]["status"] == "complete"
    assert "private-alias" not in report.stdout and not list(tmp_path.iterdir())
    error = subprocess.run(
        cmd, input=json.dumps(dict(row, text="hidden")), text=True, capture_output=True
    )
    assert error.returncode == 2 and "hidden" not in error.stderr and not error.stdout


def test_upgrade_old_editorial_schema_preserves_original_basis(tmp_path):
    path = str(tmp_path / "findings.db")
    with closing(FlagStore()) as flags:
        flags.project_scope("run", PROJECT, bind=True)
        with closing(FindingsStore(db_path=path)) as store:
            fid = add(store)
            desk = partial(review_record, store, flags, PROJECT, "run", fid)
            desk(action="decide", form=FORM, snapshot=desk()["snapshot"])
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("ALTER TABLE editorial_reviews DROP COLUMN note_versions")
        with closing(FindingsStore(db_path=path)) as store:
            assert review_record(store, flags, PROJECT, "run", fid)["record"]["review"]["approved"]


@pytest.mark.parametrize("rows,status", [
    ([], "empty"),
    ([{"outcome": "no_error"}], "partial"),
    ([{"outcome": "copy", "call_id": "1", "session_id": "local"}], "partial"),
    ([{"outcome": "error", "call_id": "1", "session_id": "local"}], "failed"),
])
def test_local_event_status(rows, status):
    assert audit._event_check(audit.summarize(rows))["status"] == status
