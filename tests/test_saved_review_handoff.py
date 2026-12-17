"""Synthetic notes only. Cross-process continuity is separate from editorial approval."""

import json
import sqlite3
from contextlib import closing
from copy import deepcopy
from functools import partial

import pytest

from moonmcp.findings import FindingsStore
from moonmcp.flags import FlagStore
from moonmcp.journal_check import inspect_state
from moonmcp.journal_handoff import compare, snapshot
from moonmcp.memory import MemoryStore
from moonmcp.report.desk import review_record
from moonmcp.report.mirror import sync_finding

from .test_agent_workflow_protocol import PROJECT, TARGET, _error, _ok, _session
from .test_editorial_review import FORM, add, record


def edition(folder, run):
    path = str(folder / "memory.db")
    with (
        closing(FindingsStore(db_path=str(folder / "findings.db"))) as store,
        closing(MemoryStore(path)) as notes,
        closing(FlagStore(path)) as flags,
    ):
        flags.project_scope(run, PROJECT, bind=True)
        fid = add(store, title="Private draft", run=run)
        mid = notes.add(kind="note", run_id=run, title="Index", body="Private source")
        mark = flags.record(
            PROJECT,
            TARGET,
            "Proofreading",
            [{"ref": "fixture://note", "source_group": "book"}],
            run_id=run,
            subject=f"memory:{mid}",
            purpose="evidence",
        )["flag"]["id"]
        flags.link(PROJECT, mark, f"finding:{fid}", "marks", "page", purpose="evidence")
        desk = partial(review_record, store, flags, PROJECT, run, fid)
        result = desk(
            action="decide", form=FORM, note_ids=[mid], snapshot=desk(note_ids=[mid])["snapshot"]
        )
        assert desk()["record"]["review"]["approved"]
        record(desk, result["review_id"], "submitted")  # Local journal event only.
        return fid, mid


async def test_changed_citation_survives_transfer_and_summary(tmp_path):
    async with _session(tmp_path) as c:
        run = (await _ok(c, "run_start", target=TARGET))["run"]["id"]
    fid, mid = edition(tmp_path, run)
    args = dict(run_id=run, project=PROJECT)
    async with _session(tmp_path) as c:
        prior = await _ok(c, "run_brief", **args, summary_only=True)
        assert prior["report_review"]["approved"] == 1
        cursor = prior["changes"]["cursor"]
    before = snapshot(tmp_path, fid, None)
    with closing(MemoryStore(str(tmp_path / "memory.db"))) as notes:
        notes.add(kind="note", title="Index", body="Unrelated", run_id="other")
        assert compare(before, snapshot(tmp_path, fid, None))["status"] == "matches"
        assert notes.add(kind="note", title="Index", body="Second edition", run_id=run) == mid
    async with _session(tmp_path, MOONMCP_COMPACT="1") as c:
        brief = await _ok(c, "run_brief", **args, summary_only=True, since=cursor)
        assert brief["report_review"]["approved"] == 0
        assert brief["changes"]["status"] == "changed"
        assert brief["changes"]["sections"] == ["analysis"]
        assert brief["report_review"]["stale"] == 1
        assert "Private" not in json.dumps(brief) and "Second edition" not in json.dumps(brief)
        full = await _ok(c, "run_brief", **args, since=brief["changes"]["cursor"])
        assert full["changes"]["status"] == "unchanged"
        item = full["findings"]["findings"][0]
        assert item["review"]["human_status"] == "stale"
        assert item["outcome"] == "true_positive"
        assert item["review"]["platform_status"] == "submitted"
        assert "_note_versions" not in json.dumps(full)
    after = snapshot(tmp_path, fid, None)
    assert compare(before, after)["changed"] == ["citations"]
    assert after["context"]["citations"] == {"current": 0, "changed": 1, "unavailable": 0}
    assert "Second edition" not in json.dumps(after)
    # A later edit must advance the cursor even though the review is already stale.
    with closing(MemoryStore(str(tmp_path / "memory.db"))) as notes:
        notes.add(kind="note", title="Index", body="Third edition", run_id=run)
    async with _session(tmp_path) as c:
        changed = await _ok(
            c, "run_brief", **args, summary_only=True, since=full["changes"]["cursor"]
        )
        assert changed["changes"]["sections"] == ["analysis"]
        assert changed["report_review"]["stale"] == 1
        assert changed["report_review"]["missing_citations"] == 0


async def test_wrong_project_brief_withholds_saved_material(tmp_path):
    async with _session(tmp_path) as c:
        run = (await _ok(c, "run_start", target=TARGET))["run"]["id"]
    edition(tmp_path, run)
    async with _session(tmp_path) as c:
        authorized = await _ok(c, "run_brief", run_id=run, project=PROJECT, summary_only=True)
        for cursor in ("broken", authorized["changes"]["cursor"]):
            await _error(
                c, "run_brief", "invalid_input", run_id=run, project="another", since=cursor
            )
        for summary in (True, False):
            brief = await _ok(c, "run_brief", run_id=run, project="another", summary_only=summary)
            assert brief["report_review"]["project_scope"] == "mismatch"
            assert "Private" not in json.dumps(brief)
            assert brief["status"] == "project_mismatch"
            assert not {"run", "findings", "memory", "artifacts", "auth_context"} & brief.keys()
            if not summary:
                assert all(item["total"] == 0 for item in brief["analysis"].values())
            assert "cursor" not in brief["changes"]
            assert "state" not in brief and TARGET not in json.dumps(brief)


@pytest.mark.parametrize(
    "change",
    [
        "UPDATE memory SET body='different' WHERE id=?",
        "UPDATE memory_revisions SET content='{}' WHERE item_id=?",
        "UPDATE memory_revisions SET accepted=0 WHERE item_id=?",
        "UPDATE memory_revisions SET trust='unknown' WHERE item_id=?",
        "UPDATE memory_revisions SET content_hash='bad' WHERE item_id=?",
    ],
)
def test_bad_citation_cannot_back_a_confirmation(tmp_path, change):
    fid, mid = edition(tmp_path, "edition")
    before = snapshot(tmp_path, fid, None)
    path = str(tmp_path / "memory.db")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(change, (mid,))
    with (
        closing(FindingsStore(db_path=str(tmp_path / "findings.db"))) as store,
        closing(FlagStore(path)) as flags,
    ):
        desk = partial(review_record, store, flags, PROJECT, "edition", fid)
        shown = desk()
        assert not shown["record"]["review"]["approved"]
        assert "missing_note_version" in shown["record"]["review"]["blockers"]
        with pytest.raises(ValueError, match="unavailable citation"):
            desk(action="decide", snapshot=shown["snapshot"], form=FORM)
    diff = compare(before, snapshot(tmp_path, fid, None))
    assert diff["changed"] == ["citations"] and diff["context"]["citations"]["unavailable"] == 1


def test_receipts_without_citation_tracking_require_a_new_baseline(tmp_path):
    fid, mid = edition(tmp_path, "edition")
    now = snapshot(tmp_path, fid, None)
    assert now["context"]["citations"] == {"current": 1, "changed": 0, "unavailable": 0}
    assert compare(now, snapshot(tmp_path, fid, None))["status"] == "matches"
    old = deepcopy(now)
    del old["versions"]["citations"], old["context"]["citations"]
    assert compare(old, now)["changed"] == ["citations"]
    del old["versions"]["finding"]
    with pytest.raises(ValueError, match="invalid receipt"):
        compare(old, now)
    # Retiring an evidence link invalidates the citation without editing the note.
    with closing(sqlite3.connect(tmp_path / "memory.db")) as db, db:
        db.execute("UPDATE flag_marks SET active=0 WHERE subject=?", (f"memory:{mid}",))
    check = compare(now, snapshot(tmp_path, fid, None))
    assert check["changed"] == ["citations"]
    assert check["context"]["citations"]["unavailable"] == 1


@pytest.mark.parametrize("column", ["run_id", "kind"])
def test_mirror_links_alone_cannot_confirm_a_pair(tmp_path, column):
    path = str(tmp_path / "memory.db")
    with (
        closing(FindingsStore(db_path=str(tmp_path / "findings.db"))) as store,
        closing(MemoryStore(path)) as notes,
        closing(FlagStore(path)),
    ):
        finding = store.add(
            target=TARGET, title="Preface", run_id="edition", severity="info", mirror=True
        )
        mid = sync_finding(store, notes, finding)
        assert mid
    assert snapshot(tmp_path, finding.id, mid)["context"]["mirror_pair"] is True
    assert inspect_state(tmp_path)["broken_mirrors"] == 0
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(f"UPDATE memory SET {column}='other' WHERE id=?", (mid,))
    assert snapshot(tmp_path, finding.id, mid)["context"]["mirror_pair"] is False
    assert inspect_state(tmp_path)["broken_mirrors"] == 1


def test_unaccepted_edits_do_not_invalidate_the_cited_edition(tmp_path):
    fid, mid = edition(tmp_path, "edition")
    path = str(tmp_path / "memory.db")
    with (
        closing(FindingsStore(db_path=str(tmp_path / "findings.db"))) as store,
        closing(MemoryStore(path)) as notes,
        closing(FlagStore(path)) as flags,
    ):
        desk = partial(review_record, store, flags, PROJECT, "edition", fid)
        edit = partial(notes.add, kind="note", run_id="edition", title="Index")
        assert edit(body="Reviewed", trust="curated") == mid
        desk(action="decide", form=FORM, snapshot=desk()["snapshot"])
        before = snapshot(tmp_path, fid, None)
        assert edit(body="Not accepted", trust="untrusted") == mid
        assert compare(before, snapshot(tmp_path, fid, None))["status"] == "matches"
        assert desk()["record"]["review"]["approved"]
