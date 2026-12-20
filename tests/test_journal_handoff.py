"""Offline checks with synthetic editorial data and two isolated stdio processes."""

import json
import os
import subprocess
import sys
from contextlib import closing

import pytest

from moonmcp.config import _default_state_dir
from moonmcp.findings import FindingsStore
from moonmcp.flags import FlagStore
from moonmcp.journal_check import state_info
from moonmcp.journal_handoff import compare, snapshot
from moonmcp.memory import MemoryStore
from moonmcp.report.desk import historical_review

from .test_agent_workflow_protocol import TARGET, _ok, _session
from .test_editorial_review import FORM


@pytest.fixture
def journal(tmp_path, monkeypatch):
    folder = tmp_path / "edition"
    folder.mkdir(mode=0o700)
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(folder))
    monkeypatch.delenv("MOONMCP_EXPECTED_LOCATION_ID", raising=False)
    with closing(FindingsStore(db_path=str(folder / "findings.db"))) as store:
        store.add(target=TARGET, title="Private index", severity="medium")
    with closing(MemoryStore(str(folder / "memory.db"))) as memory:
        memory.add(kind="note", title="Private page")
    FlagStore(str(folder / "memory.db")).close()
    return folder


def test_location_pin_precedes_creation_and_fallback(journal, monkeypatch):
    monkeypatch.setenv("MOONMCP_EXPECTED_LOCATION_ID", state_info(str(journal))["location_id"])
    assert _default_state_dir() == str(journal)
    other = journal.parent / "absent"
    for path in ("", "relative", str(other)):
        monkeypatch.setenv("MOONMCP_STATE_DIR", path)
        with pytest.raises(ValueError):
            _default_state_dir()
    assert not other.exists()
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(journal))
    (journal / "memory.db").unlink()
    with pytest.raises(ValueError):
        _default_state_dir()


async def test_two_processes_same_saved_note_and_wrong_location(journal):
    pin = state_info(str(journal))["location_id"]
    async with _session(journal, MOONMCP_EXPECTED_LOCATION_ID=pin) as first:
        item = await _ok(first, "memory_add", kind="note", title="Chapter", target=TARGET)
    before = snapshot(journal, None, item["id"])
    async with _session(journal, MOONMCP_EXPECTED_LOCATION_ID=pin) as second:
        result = await _ok(second, "memory_get", item_id=item["id"])
        assert "Chapter" in str(result)
    assert compare(before, snapshot(journal, None, item["id"]))["status"] == "matches"
    wrong = journal.parent / "wrong"
    env = dict(os.environ, MOONMCP_EXPECTED_LOCATION_ID=pin, MOONMCP_STATE_DIR=str(wrong))
    proc = subprocess.run(
        [sys.executable, "-m", "moonmcp", "--check"], capture_output=True, env=env, timeout=20
    )
    assert proc.returncode and not wrong.exists()
    assert b"Expected an existing journal" in proc.stderr + proc.stdout


def test_decisions_are_separate_from_archival_review(journal):
    before = snapshot(journal, 1, 1)
    assert "Private" not in str(before) and str(journal) not in str(before)
    assert compare(before, snapshot(journal, None, 1))["status"] == "different_selection"
    with closing(FindingsStore(db_path=str(journal / "findings.db"))) as f:
        f.set_outcome(1, "unknown", actor="Editor", reason="Check index")
        after = snapshot(journal, 1, 1)
        assert compare(before, after)["changed"] == ["finding", "finding_decisions"]
        historical_review(
            f, 1, action="decide", snapshot=historical_review(f, 1)["snapshot"], form=FORM
        )
    assert compare(after, snapshot(journal, 1, 1))["changed"] == ["historical_reviews"]
    assert compare(dict(before, location_id="other"), after) == {"status": "different_location"}


def test_markdown_and_memory_versions(journal, monkeypatch):
    vault = journal.parent / "vault"
    vault.mkdir(mode=0o700)
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(vault))
    page = vault / "Private.md"
    page.write_text("first draft")
    args = (journal, 1, 1, "obsidian/Private.md#L1")
    before = snapshot(*args)
    assert "Private" not in str(before)
    page.write_text("second draft")
    assert compare(before, snapshot(*args))["changed"] == ["markdown"]
    with closing(MemoryStore(str(journal / "memory.db"))) as m:
        m.add(kind="note", title="Private page", body="revision")
    assert compare(before, snapshot(*args))["changed"] == ["markdown", "memory", "revisions"]
    page.unlink()
    with pytest.raises(ValueError):
        snapshot(*args)


def test_cli_roundtrip_and_closed_errors(journal):
    def run(*args, raw=""):
        return subprocess.run(
            [sys.executable, "-m", "moonmcp.journal_handoff", *args],
            input=raw,
            text=True,
            capture_output=True,
            timeout=15,
        )

    receipt = run("--finding-id", "1")
    assert receipt.returncode == 0
    check = run("--finding-id", "1", "--compare", raw=receipt.stdout)
    assert check.returncode == 0 and json.loads(check.stdout)["status"] == "matches"
    assert run("--memory-id", "1", "--compare", raw=receipt.stdout).returncode == 1
    for raw in ["Private", "x" * 8193, "{}", "[]"]:
        failed = run("--finding-id", "1", "--compare", raw=raw)
        assert failed.returncode == 2 and "Private" not in failed.stdout + failed.stderr
    assert run("--memory-id", "100").returncode == 2


def test_restore_record_ids_without_assuming_a_relationship(journal):
    receipt = snapshot(journal, 1, 1)
    assert receipt["context"]["mirror_pair"] is False
    assert receipt["context"]["shared_active_marks"] == 0
    assert receipt["context"]["memory_revision"] == 1
    assert receipt["context"]["has_run"] is False

    def restore():
        return subprocess.run(
            [sys.executable, "-m", "moonmcp.journal_handoff", "--compare"],
            input=json.dumps(receipt),
            text=True,
            capture_output=True,
            timeout=15,
        )

    result = restore()
    assert result.returncode == 0
    assert json.loads(result.stdout)["context"] == receipt["context"]
    receipt["context"]["finding_id"] = True
    assert restore().returncode == 2
