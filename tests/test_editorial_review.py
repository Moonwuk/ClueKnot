"""Private assessment of saved, synthetic records with no external submissions."""

import hashlib
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from functools import partial

import pytest
from pydantic import ValidationError

from moonmcp.findings import FindingsStore
from moonmcp.flags import FlagStore
from moonmcp.report.desk import _configure_readers, review_record
from moonmcp.report.editorial import finding_view

from .test_agent_workflow_protocol import PROJECT, TARGET, _error, _ok, _session

FORM = dict(observation="The draft has 12 pages", claim="The index is incomplete",
            counterevidence="The title page has no number", alternative="Different edition",
            limitations="One edition reviewed", manual_check="Read the printed index",
            reviewer="private editor", reason="private comparison", verdict="confirmed")


def add(store, title="Index", severity="info", evidence="page 12", run="run"):
    fid = store.add(target=TARGET, title=title, run_id=run, severity=severity, evidence=evidence).id
    store.set_outcome(fid, "true_positive", actor="writer", reason="read")
    return fid


@pytest.fixture
def journal(tmp_path):
    with (closing(FindingsStore(db_path=str(tmp_path / "findings.db"))) as store,
          closing(FlagStore(str(tmp_path / "memory.db"))) as flags):
        flags.project_scope("run", PROJECT, bind=True)
        yield store, flags, partial(review_record, store, flags, PROJECT, "run", add(store))


def decide(desk, verdict="confirmed", **fields):
    return desk(action="decide", snapshot=desk()["snapshot"],
                form={**FORM, "verdict": verdict, **fields})["review_id"]


def record(desk, rid, status, reference="private ref", **fields):
    return desk(action="platform", review_id=rid, snapshot=desk()["snapshot"],
                form=dict(status=status, reference=reference, **fields))


def test_review_does_not_override_missing_evidence_or_change_original(journal):
    store, flags, desk = journal
    fid = add(store, "Appendix", evidence="   ")
    other = partial(review_record, store, flags, PROJECT, "run", fid)
    with pytest.raises(ValueError, match="blockers"):
        decide(other)
    with pytest.raises(ValidationError):
        decide(other, "rejected", manual_check="  ")
    with pytest.raises(ValidationError):
        decide(other, "duplicate", extraneous="hidden")
    with pytest.raises(ValueError, match="bound"):
        review_record(store, flags, "unrelated", "run", fid)
    with pytest.raises(ValueError, match="bound"):
        review_record(store, flags, PROJECT, "other", fid)
    assert store.report_quality()["confirmed_fraction"] is None
    original = desk()["snapshot"]
    rid = decide(desk, "insufficient")
    assert decide(desk, "insufficient") == rid
    assert desk()["record"]["review"]["report_needs_review"]
    with pytest.raises(ValueError, match="stale snapshot"):
        desk(action="decide", snapshot=original, form=FORM)
    assert not desk()["record"]["review"]["ready"]
    decide(other, "duplicate")
    decide(desk, "rejected")
    assert desk()["record"]["outcome"] == "true_positive"
    assert desk()["record"]["review"]["blockers"] == ["editorial_rejected"]
    stats = store.report_quality("run")
    assert stats["last_verdicts"] == {"duplicate": 1, "rejected": 1}
    assert stats["duplicate_fraction"] == 0.5 and stats["false_discovery_fraction"] == 1
    assert stats["changed_verdicts"] == 1 and stats["reconsidered_after_change"] == 0
    assert store.report_quality("other")["reviewed_records"] == 0


def test_conflict_outside_filter_and_first_page_invalidates_review(journal):
    store, flags, desk = journal
    for i in range(101):
        add(store, f"Chapter {i}", severity="high")
    add(store, run="other")
    decide(desk)
    peer = add(store, " Index. ", severity="low")
    store.set_outcome(peer, "false_positive")
    row, = finding_view(store, flags, severity="info", run_id="run", project=PROJECT)["findings"]
    assert row["review"]["human_status"] == "stale"
    assert row["review"]["blockers"] == ["conflicting_verdicts", "editorial_stale"]
    assert {r["id"] for r in desk()["group"]} == {row["id"], peer}
    assert not any(key.startswith("_") for key in row)
    with pytest.raises(ValueError, match="conflicting"):
        decide(desk)
    decide(desk, conflict_resolution="The other entry refers to an earlier printing")
    assert desk()["record"]["review"]["approved"]
    store.set_outcome(peer, "unknown")
    assert not desk()["record"]["review"]["approved"]
    assert store.report_quality("run")["reconsidered_after_change"] == 1


def test_review_tracks_citation_and_ignores_reminders(journal, tmp_path, monkeypatch):
    _, flags, desk = journal
    vault = tmp_path / "vault"
    vault.mkdir()
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(vault))
    sheet = vault / "Sheet.md"
    sheet.write_bytes(b"Edition 1")
    ref = dict(ref="obsidian/Sheet.md#L1", source_group="edition",
               content_hash=hashlib.sha256(sheet.read_bytes()).hexdigest())
    link = partial(flags.record, PROJECT, TARGET, run_id="run", subject=desk()["record"]["subject"])
    link("Saved version", evidence=[ref], purpose="evidence")
    decide(desk)
    link("Remember", evidence=[ref], purpose="bookmark")
    assert desk()["record"]["review"]["approved"]
    with monkeypatch.context() as env:
        env.setenv("MOONMCP_HIDE_TOOLS", "report_reference, search_knowledge_base")
        _configure_readers(flags)
        assert not flags.references_enabled()
        assert not desk()["record"]["review"]["approved"]
    _configure_readers(flags)
    sheet.write_bytes(b"Edition 2")
    review = desk()["record"]["review"]
    assert review["human_status"] == "stale" and "review_sources" in review["blockers"]
    with pytest.raises(ValueError, match="blockers"):
        decide(desk)
    sheet.write_bytes(b"Edition 1")
    assert desk()["record"]["review"]["approved"]
    link("Unresolved", evidence=[ref], purpose="contradiction")
    with pytest.raises(ValueError, match="blockers"):
        decide(desk, conflict_resolution="Separate edition")


def test_platform_replies_follow_original_submission_and_count_once(journal):
    store, _, desk = journal
    first = decide(desk)
    with pytest.raises(ValueError, match="open submission"):
        record(desk, first, "accepted")
    record(desk, first, "submitted")
    record(desk, first, "submitted")
    assert store.report_quality()["acceptance_fraction"] is None
    with pytest.raises(ValueError, match="open submission"):
        record(desk, first, "accepted", "unrelated")
    second = decide(desk, "rejected")
    with pytest.raises(ValueError, match="current approved"):
        record(desk, second, "submitted")
    record(desk, first, "accepted", severity="low")
    record(desk, first, "accepted", severity="low")
    assert desk()["record"]["review"]["platform_status"] is None
    assert not desk()["record"]["review"]["approved"]
    previous = desk(action="history")["reviews"][-1]
    assert [r["status"] for r in previous["platform"]] == ["submitted", "accepted"]
    with pytest.raises(ValueError, match="open submission"):
        record(desk, first, "rejected")
    third = decide(desk)
    with pytest.raises(ValueError, match="already recorded"):
        record(desk, third, "submitted")
    record(desk, third, "submitted", "other")
    record(desk, third, "duplicate", "other")
    stats = store.report_quality()
    assert stats["acceptance_fraction"] == 0.5 and stats["closed_submissions"] == 2
    assert stats["severity_disagreement_fraction"] == 1 and stats["severity_comparisons"] == 1
    assert stats["additional_reviews"] == 2 and stats["changed_verdicts"] == 1
    assert "private" not in str(stats)
    store.clear()
    assert store.report_quality()["reviewed_records"] == 0
    with store.review_transaction() as db:
        assert not db.execute("SELECT id FROM editorial_platform").fetchall()


def test_single_writer_per_snapshot_and_paged_history(journal):
    _, _, desk = journal
    version = desk()["snapshot"]

    def submit(choice):
        try:
            return desk(action="decide", snapshot=version, form=dict(FORM, verdict=choice))
        except ValueError as exc:
            assert "stale snapshot" in str(exc)
            return None

    with ThreadPoolExecutor(2) as pool:
        assert sum(bool(r) for r in pool.map(submit, ["confirmed", "rejected"])) == 1
    for i in range(11):
        decide(desk, reason=f"Page {i}")
    page = desk(action="history")
    tail = desk(action="history", before_id=page["next_before_id"])
    assert [r["review_id"] for r in page["reviews"] + tail["reviews"]] == list(range(12, 0, -1))
    assert tail["next_before_id"] is None


async def test_human_cli_and_mcp_share_a_versioned_journal(tmp_path):
    async with _session(tmp_path) as c:
        run = (await _ok(c, "run_start", project=PROJECT, target=TARGET))["run"]["id"]
        scope = {"run_id": run, "project": PROJECT}
        prompt = await c.get_prompt("review_saved_report")
        assert "counterevidence" in str(prompt) and "review.approved" in str(prompt)
        draft = await _ok(c, "add_finding", run_id=run, target=TARGET,
                          severity="info", title="Index", evidence="page 12")
        fid = draft["recorded"]["id"]
        await _ok(c, "label_finding", finding_id=fid, outcome="true_positive",
                  actor="writer", reason="read")
        brief = await _ok(c, "run_brief", **scope, summary_only=True)
        assert brief["report_review"]["ready"] == 1 and not brief["report_review"]["approved"]
        await _error(c, "export_findings", "invalid_input", run_id=run, approved_only=True)
        empty = await _ok(c, "export_findings", **scope, approved_only=True, format="summary")
        assert empty["selection"]["withheld"] == 1 and empty["summary"]["total"] == 0

        def cli(action, *args, form=None, fail=False):
            result = subprocess.run(
                [sys.executable, "-m", "moonmcp.report.desk", action, "--project", PROJECT,
                 "--run", run, "--id", str(fid), *args],
                env={**os.environ, "MOONMCP_STATE_DIR": str(tmp_path)}, text=True,
                input=json.dumps(form), capture_output=True, timeout=30)
            if fail:
                assert result.returncode == 2 and "private" not in result.stderr and not result.stdout
                return
            assert result.returncode == 0, result.stderr
            return json.loads(result.stdout)

        snapshot = cli("show")["snapshot"]
        cli("decide", "--snapshot", snapshot, form={"oops": "private text"}, fail=True)
        rid = cli("decide", "--snapshot", snapshot, form=FORM)["review_id"]
        cli("platform", "--review-id", str(rid), "--snapshot", cli("show")["snapshot"],
            form=dict(status="submitted", reference="private ref"))
        after = await _ok(c, "run_brief", **scope, summary_only=True, since=brief["changes"]["cursor"])
        assert after["report_review"]["approved"] == 1 and "findings" in after["changes"]["sections"]
        assert "private" not in str(after)
        for fmt in ("summary", "json", "csv", "sarif"):
            report = await _ok(c, "export_findings", **scope, approved_only=True, format=fmt)
            assert report["selection"]["approved_only"] and report["selection"]["selected"] == 1
            assert "private" not in str(report) and "_basis" not in str(report)
            if fmt == "json":
                review = report["findings"][0]["review"]
                assert review["approved"] and review["human_review_id"] == rid
                assert review["platform_status"] == "submitted"
        metrics = await _ok(c, "metrics", run_id=run)
        assert metrics["report_quality"]["platform"] == {"submitted": 1}
        assert "private" not in str(metrics)
    async with _session(tmp_path) as c:
        rows = await _ok(c, "list_findings", **scope)
        assert rows["findings"][0]["review"]["approved"] and "private" not in str(rows)
        await _ok(c, "label_finding", finding_id=fid, outcome="unknown")
        withheld = await _ok(c, "export_findings", **scope, approved_only=True, format="json")
        assert withheld["selection"]["withheld"] == 1 and withheld["findings"] == []
        assert cli("history")["reviews"][0]["reason"] == FORM["reason"]


async def test_final_filter_cannot_bind_an_unscoped_run_or_borrow_another_project(tmp_path):
    async with _session(tmp_path) as c:
        run = (await _ok(c, "run_start", target=TARGET))["run"]["id"]
        draft = await _ok(c, "add_finding", run_id=run, target=TARGET, title="List",
                          severity="low", evidence="page 8")
        fid = draft["recorded"]["id"]
        await _ok(c, "label_finding", finding_id=fid, outcome="true_positive",
                  actor="writer", reason="read")
        pending = await _ok(c, "export_findings", run_id=run, project="wrong",
                            format="json", approved_only=True)
        assert not pending["findings"] and pending["selection"]["project_scope"] == "unbound"
        ready = await _ok(c, "export_findings", run_id=run, project=PROJECT,
                          format="json", ready_only=True)
        assert ready["selection"]["selected"] == 1
        with (closing(FindingsStore(db_path=str(tmp_path / "findings.db"))) as store,
              closing(FlagStore(str(tmp_path / "memory.db"))) as flags):
            decide(partial(review_record, store, flags, PROJECT, run, fid))
        wrong = await _ok(c, "export_findings", run_id=run, project="wrong",
                          format="json", approved_only=True)
        assert not wrong["findings"] and wrong["selection"]["status"] == "project_mismatch"
        approved = await _ok(c, "export_findings", run_id=run, project=PROJECT,
                             format="json", approved_only=True)
        assert approved["selection"]["selected"] == 1 and approved["selection"]["status"] == "baseline"
