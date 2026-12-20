"""Approval, recovery and privacy of bounded local Markdown batches."""

import json
import os
import subprocess
import sys
import time
from contextlib import closing

import pytest

from moonmcp import note_jobs as jobs


@pytest.fixture
def journal(tmp_path, monkeypatch):
    docs = tmp_path / "synthetic"
    docs.mkdir()
    (docs / "first.md").write_text("# Тема\n- [ ] [[Заметка]]\n", encoding="utf-8")
    (docs / "next.md").write_text("## Title\nThis text is private.\n", encoding="utf-8")
    monkeypatch.delenv("MOONMCP_EXPECTED_LOCATION_ID", raising=False)
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(docs))
    root = tmp_path / "state"
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(root))
    with closing(jobs._open(root)) as db:
        yield db, root, docs


def job(db):
    return jobs.plan(db, "outline", ["first.md", "next.md"], 60)["id"]


def test_pending_and_checkpoints_survive_fresh_processes(journal):
    db, root, _ = journal
    ident = job(db)
    assert jobs.work(db, root)["jobs"][0]["state"] == "pending"
    assert jobs.control(db, "approve", ident)["state"] == "ready"
    if sys.platform != "linux":
        pytest.skip("isolated execution requires Linux")
    one = jobs.work(db, root, once=True)["jobs"][0]
    assert one["check"]["status"] == "partial"
    assert jobs.control(db, "status")["check"]["status"] == "partial"
    assert one["done"] == 1 and one["counts"] == {"headings": 1, "words": 2}
    with closing(jobs._open(root)) as fresh:
        jobs.control(fresh, "pause", ident)
        assert jobs.work(db, root)["jobs"][0]["done"] == 1
        jobs.control(fresh, "resume", ident)
        # Simulate the last committed state of a worker killed before returning a result.
        with fresh:
            jobs._transition(fresh, ident, "running", "started")
        final = jobs.work(fresh, root)
        assert final["jobs"][0]["counts"] == {"headings": 2, "words": 7}
        assert final["jobs"][0]["state"] == "completed"
        assert final["check"]["status"] == final["jobs"][0]["check"]["status"] == "complete"
        events = jobs.control(fresh, "events")
        assert "recovered" in str(events)
        assert "first.md" not in str([events, final])
        assert "private" not in str([events, final])
        assert stat_mode(root / "note-jobs.db") == 0o600
        assert b"This text is private" not in (root / "note-jobs.db").read_bytes()
    with pytest.raises(ValueError):
        jobs.control(db, "resume", ident)


def stat_mode(path):
    return path.stat().st_mode & 0o777


@pytest.mark.skipif(sys.platform != "linux", reason="Linux worker")
def test_both_calculations_require_kernel_denials(journal):
    env = dict(os.environ, PRIVATE_MARKER="not-for-worker")
    assert (
        subprocess.run(
            [sys.executable, "-I", "-S", "-B", str(jobs._WORKER), "self-test"], env=env, timeout=4
        ).returncode
        == 0
    )
    assert jobs._calculate("wiki", b"[[A]] [[B]]\n- [ ] next\n", 3) == {
        "wikilinks": 2,
        "open_tasks": 1,
    }
    with pytest.raises(ValueError):
        jobs._calculate("other", b"abc", 3)


@pytest.mark.parametrize("reason", ["timeout", "unsupported"])
def test_worker_errors_never_fall_back_to_host(journal, monkeypatch, reason):
    db, root, _ = journal
    ident = job(db)
    jobs.control(db, "approve", ident)

    def unavailable(args, **kw):
        assert kw["env"] == {} and kw["close_fds"]
        assert kw["timeout"] <= 3
        assert args == [sys.executable, "-I", "-S", "-B", str(jobs._WORKER), "outline"]
        if reason == "timeout":
            raise subprocess.TimeoutExpired(args, 3)
        return subprocess.CompletedProcess(args, 2, stdout=b'{"words":1,"headings":0}')

    monkeypatch.setattr(subprocess, "run", unavailable)
    outcome = jobs.work(db, root)
    assert outcome["failures"] == 1
    batch = outcome["jobs"][0]
    assert batch["check"]["status"] == "failed"
    assert batch["state"] == "failed" and batch["done"] == 0


def test_emergency_stop_and_pause_invalidate_late_results(journal, monkeypatch):
    db, root, _ = journal
    ident = job(db)
    jobs.control(db, "approve", ident)
    with closing(jobs._open(root)) as owner:
        second = job(owner)

        def paused(*_):
            jobs.control(owner, "pause", ident)
            jobs.control(owner, "resume", ident)
            return {"words": 9, "headings": 2}

        monkeypatch.setattr(jobs, "_calculate", paused)
        jobs.work(db, root, once=True)
        assert jobs.control(db, "status", ident)["done"] == 0

        def halted(*_):
            jobs.control(owner, "stop-all")
            return {"words": 9, "headings": 2}

        monkeypatch.setattr(jobs, "_calculate", halted)
        assert jobs.work(db, root)["halted"]
        for key in (ident, second):
            row = jobs.control(db, "status", key)
            assert row["check"]["status"] == "skipped"
            assert row["state"] == "stopped" and row["done"] == 0
        with pytest.raises(ValueError):
            job(db)
        jobs.control(owner, "unlock")
        with pytest.raises(ValueError):
            jobs.control(db, "approve", second)
        jobs.control(owner, "stop", job(owner))
        assert not jobs.control(owner, "status")["halted"]
        assert [e["action"] for e in jobs.control(db, "events")["events"]].count("discarded") == 2


def test_expiry_runs_through_pause(journal, monkeypatch):
    db, root, _ = journal
    ident = job(db)
    deadline = jobs.control(db, "approve", ident)["deadline"]
    jobs.control(db, "pause", ident)
    monkeypatch.setattr(time, "time", lambda: deadline)
    assert jobs.work(db, root)["jobs"][0]["state"] == "expired"
    with pytest.raises(ValueError):
        jobs.control(db, "resume", ident)


@pytest.mark.parametrize("changed", ["root", "link", "edit"])
def test_changes_require_new_approval(journal, monkeypatch, changed):
    db, root, docs = journal
    ident = job(db)
    jobs.control(db, "approve", ident)
    first = docs / "first.md"
    if changed == "link":
        first.unlink()
        first.symlink_to(docs / "next.md")
    elif changed == "edit":
        first.write_text("changed")
    else:
        monkeypatch.setenv("MOONMCP_NOTES_DIR", str(root))
    monkeypatch.setattr(jobs, "_calculate", lambda *_: pytest.fail("unapproved input"))
    assert jobs.work(db, root)["jobs"][0]["state"] == "failed"
    assert jobs.control(db, "events")["events"][-1]["action"] == "source_changed"


def test_reject_ambiguous_and_oversize_inputs(journal):
    db, _, docs = journal
    (docs / "big.md").write_bytes(b"a" * (jobs.LIMIT + 1))
    (docs / "bin.md").write_bytes(b"\0")
    for names in (["first.md"] * 2, ["../other.md"], ["big.md"], ["bin.md"], [".hidden.md"], []):
        with pytest.raises((ValueError, OSError)):
            jobs.plan(db, "wiki", names, 30)
    for seconds in (0, 3601):
        with pytest.raises(ValueError):
            jobs.plan(db, "wiki", ["first.md"], seconds)
    assert jobs.control(db, "status")["jobs"] == []


def test_no_publication_before_completion(journal, monkeypatch, capsys):
    db, _, _ = journal
    monkeypatch.setattr(sys, "argv", ["moonmcp-notes", "publish", job(db)])
    assert jobs.main() == 2
    assert json.loads(capsys.readouterr().out) == {"error": "invalid_action_or_state"}


def test_status_distinguishes_empty_stopped_and_truncated_jobs(journal):
    db, _, _ = journal
    assert jobs.control(db, "status")["check"]["status"] == "empty"
    first = job(db)
    jobs.control(db, "stop", first)
    assert jobs.control(db, "status")["check"]["status"] == "skipped"
    for _ in range(99):
        jobs.control(db, "stop", job(db))
    assert jobs.control(db, "status")["check"]["status"] == "skipped"
    assert jobs.control(db, "events")["check"]["status"] == "complete"
    job(db)
    result = jobs.control(db, "status")
    assert len(result["jobs"]) == 100
    assert result["check"]["reasons"] == ["limit_reached"]
    events = jobs.control(db, "events")
    assert len(events["events"]) == 200 and events["check"]["status"] == "partial"
