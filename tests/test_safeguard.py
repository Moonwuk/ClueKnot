"""Defensive checks use synthetic local records and no external connections."""

import asyncio
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from moonmcp import note_graph, note_jobs, note_sources, persistence, pipeline, safeguard, sdk
from moonmcp.audit import AuditLog, setup_logging
from moonmcp.config import Settings, load_settings
from moonmcp.context import build_context
from moonmcp.memory import MemoryStore
from moonmcp.outcomes import safe_tool
from moonmcp.programs import Program
from moonmcp.report.privacy import export_copy
from moonmcp.scope import save_persisted_scope

from .test_agent_workflow_protocol import _error, _ok, _session

MARK = "synthetic-private-input"
POSIX = pytest.mark.skipif(os.name != "posix", reason="owner and mode checks require POSIX")


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    for key in os.environ.copy():
        if key.startswith("MOONMCP_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(tmp_path / "live"))


@pytest.fixture
def live(tmp_path):
    root = tmp_path / "live"
    ctx = build_context(Settings(state_dir=str(root)))
    try:
        ctx.memory.add(kind="note", title="First", body=MARK)
        ctx.programs.add(Program(name="demo", note=MARK))
        assert save_persisted_scope(str(root / "scope.json"), [], [])
    finally:
        for store in (ctx.flags, ctx.memory, ctx.runs, ctx.findings):
            store.close()
    with closing(note_jobs._open(root)):
        pass
    return root


def cli(*args, expected=0, module="moonmcp.safeguard"):
    proc = subprocess.run(
        [sys.executable, "-m", module, *map(str, args)], timeout=15, capture_output=True, input=b""
    )
    assert proc.returncode == expected, proc
    assert MARK.encode() not in proc.stdout + proc.stderr
    return json.loads(proc.stdout) if proc.stdout else proc.stderr.decode()


def test_configuration_rejected_before_creation(monkeypatch, tmp_path):
    monkeypatch.setenv("MOONMCP_RATE_LIMIT", MARK)
    assert "MOONMCP_RATE_LIMIT" in cli(module="moonmcp", expected=2)
    result = cli("status", expected=2)
    assert result["configuration"]["invalid"] == ["MOONMCP_RATE_LIMIT"]
    assert not (tmp_path / "live").exists()


async def test_legacy_zero_rate_still_starts_with_default_bound(tmp_path, monkeypatch):
    monkeypatch.setenv("MOONMCP_RATE_LIMIT", "0")
    status = cli("status")
    assert "default_rate_limit_applied" in status["configuration"]["warnings"]
    assert load_settings().rate_limit == Settings.rate_limit > 0
    assert cli("call", "memory_stats", module="moonmcp")["total"] == 0
    async with _session(tmp_path / "live", MOONMCP_RATE_LIMIT="0") as c:
        assert (await _ok(c, "memory_stats"))["total"] == 0
    monkeypatch.setenv("MOONMCP_RATE_LIMIT", "-1")
    assert "MOONMCP_RATE_LIMIT" in cli("status", expected=2)["configuration"]["invalid"]


@POSIX
def test_permissions_and_settings(live, monkeypatch):
    for name in ("programs.json", "scope.json"):
        assert (live / name).stat().st_mode & 0o777 == 0o600
    monkeypatch.setenv("MOONMCP_STRICT_STATE", "1")
    assert cli("status")["ok"]
    live.chmod(0o755)
    assert not cli("status", expected=2)["ok"]
    live.chmod(0o700)
    file = live / "memory.db"
    file.chmod(0o644)
    assert not cli("status", expected=2)["ok"]
    monkeypatch.setenv("MOONMCP_STRICT_STATE", "0")
    assert "journal_file_permissions" in cli("status")["configuration"]["warnings"]
    file.chmod(0o666)
    assert "MOONMCP_STATE_DIR" in cli(module="moonmcp", expected=2)
    assert file.stat().st_mode & 0o777 == 0o666


@POSIX
@pytest.mark.parametrize("name", ["programs.json", "scope.json", "note-jobs.db-wal", "usage.db"])
def test_settings_and_sidecar_links_fail_before_open(tmp_path, name):
    root = tmp_path / "live"
    root.mkdir(mode=0o700)
    (root / name).symlink_to(tmp_path / MARK)
    assert "MOONMCP_STATE_DIR" in cli(module="moonmcp", expected=2)
    assert not (root / "runs.db").exists()


async def test_mcp_client_cannot_assert_review_or_inject_automatic_lessons(tmp_path):
    async with _session(tmp_path) as c:
        await _error(c, "memory_add", "invalid_input", kind="note", title=MARK, trust="curated")
        assert (await _ok(c, "memory_stats"))["total"] == 0
        added = await _ok(c, "memory_lesson", action="add", title=MARK, body="Unreviewed")
        assert added["added"]["trust"] == "untrusted"
        lesson, = (await _ok(c, "memory_lesson"))["lessons"]
        assert lesson["trust"] == "untrusted" and lesson["provenance"] == "inferred"
        assert lesson["source"] == "memory_lesson"
        assert (await _ok(c, "memory_brief", target="notes.invalid"))["lessons"] == []
        assert not (await _ok(c, "memory_search", trust="curated"))["results"]


@pytest.mark.parametrize("origin", ["memory_lesson", "memory_add"])
def test_legacy_trust_is_read_conservatively_without_rewriting_history(origin):
    with closing(MemoryStore()) as store:
        good = store.add(kind="lesson", title="reviewed", trust="curated", source="owner")
        old = store.add(kind="lesson", title="old", trust="curated", source=origin)
        assert store.get(old)["trust"] == "untrusted"
        assert store.revisions(old)[0]["trust"] == "curated"
        assert store.stats()["by_trust"] == {"curated": 1, "untrusted": 1}
        assert [x["id"] for x in store.search("", trust="curated", limit=1)] == [good]
        assert [x["title"] for x in store.brief("notes.invalid")["lessons"]] == ["reviewed"]


def test_private_text_in_exports_and_logging(capsys):
    fake_key = "sk-" + "x" * 25
    original = {"rows": [{"password": MARK, "X-API-Key": [MARK]}], "detail": fake_key}
    copy = export_copy(original)
    assert MARK not in str(copy) and fake_key not in str(copy)
    assert original["rows"][0]["password"] == MARK
    logger = setup_logging("WARNING")
    logger.warning("key %s, Authorization: %s", fake_key, MARK)
    line = capsys.readouterr().err
    assert "[redacted]" in line and MARK not in line and fake_key not in line


async def test_only_schema_derived_typo_hint_can_be_echoed(monkeypatch, capsys):
    from moonmcp import server
    from moonmcp.__main__ import main

    application = sdk.MoonMCPFastMCP("privacy")
    monkeypatch.setattr(server, "mcp", application)
    calls = []

    @application.tool()
    async def record(title: str, password: str = "") -> dict:
        calls.append(True)
        return {}

    for name in ("tilte", "passwrod", MARK, "api_key", "normal", "title"):
        value = [MARK] if name == "title" else MARK
        response = await application.call_tool("record", {name: value})
        wire = response.model_dump(by_alias=True)
        assert wire["isError"] and MARK not in str(wire)
        detail = wire["structuredContent"]["detail"]
        if name == "tilte":
            assert "tilte" in detail and "title" in detail
        else:
            assert name not in detail
        code = await asyncio.to_thread(
            main, ["call", "record", "--json", json.dumps({name: value})])
        assert code == 2
        captured = capsys.readouterr()
        assert MARK not in captured.out + captured.err
        assert json.loads(captured.out)["detail"] == detail
    assert not calls


async def test_redact_exception_details():
    @safe_tool
    async def broken():
        raise ValueError(f"failed, password={MARK}")

    result = await broken()
    assert result["error"] == "invalid_input" and MARK not in str(result)


def test_note_policy_applies_to_the_bytes_read(tmp_path, monkeypatch):
    root = tmp_path / "notes"
    root.mkdir(mode=0o700)
    path = root / "One.md"
    path.write_text("First edition")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(root))
    monkeypatch.setenv("MOONMCP_NOTE_PINS", json.dumps({"One.md": digest}))
    assert pipeline.note_version("obsidian/One.md#L1") == digest
    with closing(note_jobs._open(tmp_path / "live")) as db:
        job = note_jobs.plan(db, "outline", ["One.md"], 30)
        note_jobs.control(db, "approve", job["id"])
        path.write_text(MARK)
        (root / "New.md").write_text(MARK)
        assert pipeline.note_version("obsidian/One.md#L1") is None
        result = json.loads(pipeline.search_knowledge_base("obsidian", MARK, citations=True))
        assert not result["matches"] and result["skipped_files"] == 2
        assert note_jobs.work(db, tmp_path / "live")["failures"] == 1
        with pytest.raises(OSError):
            note_sources.read_note(root, Path("New.md"), 500)
        staging = tmp_path / "staging"
        staging.mkdir()
        with pytest.raises(OSError):
            note_graph._stage(root, staging)
        assert not list(staging.rglob("*.md"))


@pytest.mark.parametrize("policy", ["", "[]", '{"a.md":null}', '{"a.md":"x","a.md":"y"}'])
def test_bad_note_policy_is_closed(monkeypatch, policy):
    monkeypatch.setenv("MOONMCP_NOTE_PINS", policy)
    assert "MOONMCP_NOTE_PINS" in safeguard.status()["configuration"]["invalid"]


@POSIX
def test_round_trip_after_stop_and_no_overwrite(tmp_path, live):
    backup, restored = tmp_path / "backup", tmp_path / "restored"
    (live / "private.txt").write_text(MARK)
    result = cli("backup", backup)
    assert result["files"] == 6 and not (backup / "private.txt").exists()
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in backup.iterdir())
    pin = result["sha256"]
    assert cli("verify", backup, "--sha256", pin) == result
    assert cli("restore", backup, restored, "--sha256", pin) == result
    refused = cli("restore", backup, restored, "--sha256", pin, expected=2)
    assert refused["error"] == "destination_exists" and not refused["ok"]
    assert cli("verify", backup, "--sha256", "0" * 64, expected=2)["error"] == "checkpoint_mismatch"
    for name in ("memory.db", "runs.db", "findings.db", "programs.json", "scope.json", "note-jobs.db"):
        assert (restored / name).read_bytes() == (live / name).read_bytes()
    with closing(MemoryStore(str(restored / "memory.db"))) as store:
        assert store.get(1)["body"] == MARK


@POSIX
@pytest.mark.parametrize("change", ["rewrite", "remove", "append", "alias", "private"])
def test_fail_before_creating_restored_files(tmp_path, live, change):
    backup, dest = tmp_path / "copy", tmp_path / "restore"
    digest = safeguard.copy_journal(live, backup)["sha256"]
    item = backup / "memory.db.snapshot"
    if change == "rewrite":
        item.write_bytes(b"changed")
    elif change == "remove":
        (backup / "scope.json.snapshot").unlink()
    elif change == "append":
        (backup / "extra").write_bytes(b"unexpected")
    elif change == "private":
        item.chmod(0o644)
    else:
        os.link(item, tmp_path / "alias")
    with pytest.raises(ValueError):
        safeguard.copy_journal(backup, dest, restore_pin=digest)
    assert not dest.exists()


@POSIX
def test_cold_copy_rejects_sidecars_and_unfinished_output(tmp_path, live, monkeypatch):
    dest = tmp_path / "copy"
    wal = live / "memory.db-wal"
    wal.touch(mode=0o600)
    assert cli("backup", dest, expected=2)["error"] == "close_journal_writers"
    with pytest.raises(ValueError):
        safeguard.copy_journal(live, dest)
    assert not dest.exists()
    wal.unlink()

    def interrupt(*args):
        raise OSError("test interruption")

    monkeypatch.setattr(safeguard, "_stream", interrupt)
    with pytest.raises(OSError):
        safeguard.copy_journal(live, dest)
    with pytest.raises(ValueError):
        persistence.check_journal_root(str(dest))


@POSIX
def test_frozen_audit_includes_rotated_files(tmp_path, monkeypatch):
    path = tmp_path / "log.jsonl"
    monkeypatch.setenv("MOONMCP_AUDIT_LOG", str(path))
    log = AuditLog(path=str(path), max_bytes=512)
    for i in range(18):
        log.record("record", sequence=i)
    pin = cli("audit-seal")["sha256"]
    assert cli("audit-verify", "--sha256", pin)["segments"] > 1
    (tmp_path / "log.jsonl.1").unlink()
    assert not cli("audit-verify", "--sha256", pin, expected=2)["ok"]


@POSIX
def test_wrong_sqlite_schema_is_not_accepted(tmp_path, live):
    with closing(sqlite3.connect(live / "memory.db")) as db:
        db.execute("ALTER TABLE memory RENAME TO unexpected")
    with pytest.raises(ValueError):
        safeguard.copy_journal(live, tmp_path / "copy")


@POSIX
async def test_conflicting_submission_does_not_inherit_owner_trust(live):
    with closing(MemoryStore(str(live / "memory.db"))) as store:
        mid = store.add(kind="lesson", title="Locked", body="Approved", source="owner", trust="curated")
    async with _session(live, MOONMCP_STRICT_STATE="1") as c:
        collision = await _ok(c, "memory_lesson", action="add", title="Locked", body=MARK)
        assert collision["added"]["trust"] == "untrusted"
        assert collision["added"]["active_trust"] == "curated"
        assert collision["added"]["pending_revisions"] == 1
        collision = await _ok(c, "memory_add", kind="lesson", title="Locked", body=MARK)
        assert collision["trust"] == "untrusted" and collision["active_trust"] == "curated"
        active = await _ok(c, "memory_get", item_id=mid)
        assert active["body"] == "Approved" and active["pending_revisions"] == 2


@POSIX
def test_alias_of_notebook_parent_is_not_a_source(tmp_path, monkeypatch):
    folder = tmp_path / "source" / "notes"
    folder.mkdir(parents=True)
    (tmp_path / "link").symlink_to(folder.parent, target_is_directory=True)
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(tmp_path / "link" / "notes"))
    assert note_sources.configured_root() is None


@POSIX
async def test_restored_bookmark_in_two_fresh_readers(tmp_path, live):
    ctx = build_context(Settings(state_dir=str(live)))
    try:
        shelf = "library.invalid"
        mid = ctx.memory.add(kind="note", title="Atlas", body=MARK, target=shelf)
        ctx.flags.record("books", shelf, "Copy editor bookmark",
                         [{"ref": "fixture://books", "source_group": "library"}],
                         subject=f"memory:{mid}", purpose="bookmark")
    finally:
        for store in (ctx.flags, ctx.memory, ctx.runs, ctx.findings):
            store.close()
    backup, restored = tmp_path / "backup", tmp_path / "restored"
    pin = cli("backup", backup)["sha256"]
    assert cli("verify", backup, "--sha256", pin)["sha256"] == pin
    assert cli("restore", backup, restored, "--sha256", pin)["sha256"] == pin
    for _ in range(2):
        async with _session(restored, MOONMCP_EXPOSE_TOOLS="memory_search") as reader:
            page = await _ok(reader, "memory_search", query="Atlas", kind="note", project="books")
            assert page["exact_title_bookmarks"] == {"status": "single", "item_id": mid, "count": 1}
            assert page["results"][0]["body"] == MARK


def test_unexpected_error_is_private_across_python_mcp_and_cli(monkeypatch, capsys):
    from moonmcp import server
    from moonmcp.__main__ import main

    class PrivateFailure(Exception):
        pass

    app = sdk.MoonMCPFastMCP("fixture")

    @app.tool()
    @safe_tool
    async def broken() -> dict:
        raise PrivateFailure(MARK)

    expected = {"error": "internal_error", "detail": "Tool call failed."}
    assert asyncio.run(broken()) == expected
    response = asyncio.run(app.call_tool("broken", {}))
    wire = response.model_dump(mode="json", by_alias=True)
    assert wire["isError"] and wire["structuredContent"] == expected
    assert json.loads(wire["content"][0]["text"]) == expected
    assert wire["_meta"]["moonmcp.outcome"]["code"] == "internal_error"
    assert wire["_meta"]["moonmcp.result"]["state"] == "failed"

    monkeypatch.setattr(server, "mcp", app)
    assert main(["call", "broken", "--envelope"]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out)["data"] == expected
    for private in (MARK, "PrivateFailure"):
        assert private not in str(wire) + captured.out + captured.err
