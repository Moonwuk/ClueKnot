"""The optional notebook view cannot modify data or publish unverified excerpts."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from moonmcp.flags import FlagStore
from moonmcp.memory import MemoryStore
from moonmcp.note_card import note_card


def citation(path, line=2):
    return dict(ref=f"obsidian/{path.name}#L{line}", source_group="paper",
                content_hash=hashlib.sha256(path.read_bytes()).hexdigest())


@pytest.fixture
def book(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()
    folder = tmp_path / "vault"
    folder.mkdir()
    db = state / "memory.db"
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(state))
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(folder))
    monkeypatch.setenv("MOONMCP_NOTES_PROJECT", "Atlas")
    page = folder / "Издание.md"
    page.write_bytes(b"Proof\r\nSAGE21\r\n")
    mem = MemoryStore(str(db))
    flags = FlagStore(str(db))

    def add(title="Issue", body="SAGE21", kind="note", run_id=""):
        return mem.add(kind=kind, source="memory_add", title=title, body=body,
                       target="book.test", run_id=run_id)

    def mark(mid, *, project="Atlas", purpose="bookmark", evidence=None, label="Read", **kwargs):
        return flags.record(project, "book.test", label, evidence or [citation(page)],
                            subject=f"memory:{mid}", purpose=purpose, **kwargs)["flag"]["id"]

    try:
        yield SimpleNamespace(add=add, mark=mark, page=page, db=db, flags=flags)
    finally:
        flags.close()
        mem.close()


def test_explicit_config_only(tmp_path, monkeypatch):
    monkeypatch.delenv("MOONMCP_NOTES_PROJECT", raising=False)
    assert note_card() == {"status": "not_configured"}
    monkeypatch.setenv("MOONMCP_NOTES_PROJECT", "Atlas")
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(tmp_path))
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(tmp_path / "missing"))
    assert note_card()["status"] == "unavailable"
    assert not (tmp_path / "missing").exists()


@pytest.mark.parametrize("value", [-1, 0, 2**63, True, 1.5, "1"])
def test_invalid_choice(value):
    assert note_card(value)["status"] == "invalid_input"
    assert note_card(before_id=value)["status"] == "invalid_input"
    assert note_card(1, 2)["status"] == "invalid_input"


def test_project_and_scope(book, monkeypatch):
    book.mark(book.add("other"), project="Elsewhere")
    book.mark(book.add("lesson", kind="lesson"))
    book.mark(book.add("run", run_id="r"))
    book.mark(book.add("old"), purpose="legacy")
    book.add("unmarked")
    assert note_card()["status"] == "not_found"
    mid = book.add()
    fid = book.mark(mid, purpose="evidence")
    result = note_card()
    assert result == note_card(mid)
    assert result["status"] == "matched" and not result["needs_review"]
    assert result["item"]["saved_text"] == "SAGE21"
    mark, = result["marks"]
    assert mark["flag_id"] == fid and mark["purpose"] == "evidence"
    assert mark["sources"][0]["excerpt"] == "SAGE21"
    assert result["trust"] == "untrusted"
    monkeypatch.setenv("MOONMCP_NOTES_PROJECT", "Elsewhere")
    assert note_card(mid)["status"] == "not_found"


def test_multiple_candidates_no_implicit_choice(book):
    for i in range(9):
        book.mark(book.add(str(i)), label=f"Issue {i}")
    first = note_card()
    assert first["status"] == "choose" and len(first["items"]) == 8
    assert "SAGE21" not in str(first)
    last = note_card(before_id=first["next_before_id"])
    assert last["status"] == "choose" and last["next_before_id"] is None
    assert len(last["items"]) == 1
    assert note_card(last["items"][0]["id"])["item"]["title"] == "0"


def test_moved_line_deleted_restored_no_stale_text(book):
    book.mark(book.add())
    previous = book.page.read_bytes()
    book.page.write_bytes(b"Inserted\n" + previous)
    changed = note_card()
    assert changed["reasons"] == ["changed"] and changed["needs_review"]
    assert "SAGE21" not in str(changed) and "excerpt" not in str(changed)
    book.page.unlink()
    assert note_card()["reasons"] == ["unavailable"]
    book.page.write_bytes(previous)
    assert note_card()["status"] == "matched"


def test_substitution_via_symlink_is_unavailable(book):
    book.mark(book.add())
    second = book.page.parent / "Original.md"
    book.page.rename(second)
    book.page.symlink_to(second)
    assert note_card()["reasons"] == ["unavailable"]


def test_revised_text_is_not_bound_by_a_mark(book):
    mid = book.add()
    book.mark(mid)
    assert book.add(body="Changed private text") == mid
    card = note_card()
    assert card["item"]["revision"] == 2 and card["reasons"] == ["revision_unbound"]
    assert "private" not in str(card) and "SAGE21" not in str(card)


def test_different_sources_and_retired_link(book):
    mid = book.add()
    book.mark(mid)
    fid = book.mark(mid, purpose="contradiction", label="Disputed")
    assert note_card()["reasons"] == ["contradiction"]
    book.flags.link("Atlas", fid, f"memory:{mid}", "marks", "Closed", active=False)
    assert note_card()["status"] == "matched"


def test_latest_review_keeps_original_dependency(book):
    fid = book.mark(book.add())
    sheet = book.page.parent / "Sheet.md"
    sheet.write_text("Sheet\nReviewed")
    book.flags.update("Atlas", fid, "reviewed", "Verified", [citation(sheet)])
    assert [s["stage"] for s in note_card()["marks"][0]["sources"]] == ["original", "review"]
    sheet.write_text("Sheet\nChanged")
    assert note_card()["reasons"] == ["changed"]
    book.page.unlink()
    assert note_card()["reasons"] == ["changed", "unavailable"]


def test_expired_mark(book):
    book.mark(book.add(), observed_at="2020-01-01T00:00:00Z", expires_at="2020-02-01T00:00:00Z")
    assert note_card()["reasons"] == ["stale"]


def test_clip_or_budget_never_appears_complete(book):
    mid = book.add(body="x" * 401)
    book.mark(mid)
    assert note_card()["reasons"] == ["note_limit"]
    for i in range(4):
        book.mark(mid, label=f"Check {i}")
    assert "mark_limit" in note_card()["reasons"]


def test_missing_hash_and_unsupported_source(book):
    book.mark(book.add(), evidence=[dict(ref="obsidian/Издание.md#L1", source_group="draft"),
                                    dict(ref="fixture://ignored", source_group="draft")])
    result = note_card()
    assert result["reasons"] == ["unsupported", "unversioned"]
    assert "fixture:" not in str(result)


def test_source_budget(book):
    book.page.write_text("line\n" * 9)
    book.mark(book.add(), evidence=[citation(book.page, i) for i in range(1, 10)])
    card = note_card()
    assert len(card["marks"][0]["sources"]) == 8
    assert "source_limit" in card["reasons"]
    assert "excerpt" not in str(card)


async def test_cli_and_single_read_only_mcp(book):
    book.mark(book.add())
    before = book.db.read_bytes()
    cmd = ["-m", "moonmcp.note_card"]
    cli = subprocess.check_output([sys.executable, *cmd, "--read"], text=True)
    env = {k: os.environ[k] for k in ("MOONMCP_STATE_DIR", "MOONMCP_NOTES_DIR", "MOONMCP_NOTES_PROJECT")}
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    cfg = StdioServerParameters(command=sys.executable, args=cmd, env=env)
    async with stdio_client(cfg) as streams, ClientSession(*streams) as client:
        await client.initialize()
        assert [x.name for x in (await client.list_tools()).tools] == ["note_card"]
        reply = await client.call_tool("note_card", {})
        assert reply.structuredContent == json.loads(cli) == note_card()
    assert book.db.read_bytes() == before


@pytest.mark.parametrize("size", [400, 401, 2000])
def test_embedded_nul_preserves_unicode_and_limit(book, size):
    body = "Approved\0" + "📚" * (size - 9)
    mid = book.add(title="A\0B" + "я" * 150, body=body)
    book.mark(mid)
    card = note_card(mid)
    if size == 400:
        assert card["status"] == "matched"
        assert card["item"]["saved_text"] == body
    else:
        assert card["status"] == "review" and card["reasons"] == ["note_limit"]
        assert "saved_text" not in card["item"]
        assert "excerpt" not in card["marks"][0]["sources"][0]
    assert card["item"]["title"] == "A\0B" + "я" * 97


def test_embedded_nul_in_title_on_selection_page(book):
    book.mark(book.add(title="one"), label="first")
    book.mark(book.add(title="A\0B" + "📚" * 150), label="second")
    page = note_card()
    assert page["status"] == "choose"
    assert page["items"][0]["title"] == "A\0B" + "📚" * 97
