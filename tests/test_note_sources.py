"""Offline document integrity across Markdown search, profiles and saved decisions."""

import hashlib
import json

import pytest

from moonmcp import note_sources, pipeline, toolspec
from moonmcp.report import references

from .test_agent_workflow_protocol import PROJECT, TARGET, _error, _ok, _session


def test_separate_vault_and_writeups_roots(tmp_path, monkeypatch):
    docs = tmp_path / "kb" / "writeups"
    docs.mkdir(parents=True)
    (docs / "Page.md").write_text("Edition 1")
    monkeypatch.setenv("HERMES_PIPELINE_KB", str(docs.parent))
    monkeypatch.delenv("MOONMCP_NOTES_DIR", raising=False)
    assert pipeline.note_version("obsidian/Page.md#L1") is None
    vault = tmp_path / "notes"
    vault.mkdir()
    raw = "Edition 2\r\nПример\r\n".encode()
    (vault / "Page.md").write_bytes(raw)
    (vault / "Ignore.txt").write_text("Edition private")
    (vault / ".obsidian").mkdir()
    (vault / ".obsidian" / "Hidden.md").write_text("Edition private")
    (vault / "Link.md").symlink_to(docs / "Page.md")
    (vault / "External").symlink_to(docs, target_is_directory=True)
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(vault))
    result = json.loads(pipeline.search_knowledge_base("obsidian", "Edition", citations=True))
    hit, = result["matches"]
    assert hit["text"] == "Edition 2" and hit["ref"] == "obsidian/Page.md#L1"
    assert result["skipped_files"] == 1 and str(tmp_path) not in str(result)
    assert pipeline.note_version(hit["ref"]) == hit["file_sha256"] == hashlib.sha256(raw).hexdigest()
    assert pipeline.note_version("writeups/Page.md#L1") == hashlib.sha256(b"Edition 1").hexdigest()
    assert pipeline.note_version("obsidian/Page.md#L3") is None
    assert pipeline.note_version("obsidian/External/Page.md#L1") is None
    assert pipeline.note_version("obsidian/Link.md#L1") is None
    for root in ("relative", str(vault / "External"), str(tmp_path / "absent")):
        monkeypatch.setenv("MOONMCP_NOTES_DIR", root)
        assert pipeline.note_version(hit["ref"]) is None


@pytest.mark.parametrize("ref", [
    "obsidian/../draft.md#L1", "obsidian//draft.md#L1", "obsidian/a/./draft.md#L1",
    "obsidian/a//draft.md#L1", "obsidian/C:/draft.md#L1", r"obsidian/a\draft.md#L1",
    "writeups/.git/draft.md#L1", "writeups/%2e%2e/test.md#L1", "obsidian/template.txt#L1",
    "writeups/a.md#L-1", "writeups/a.md#L0", "writeups/a.md#L1#L2", "obsidian/test.md",
    "obsidian/.hidden.md#L1", "obsidian/NUL.md#L1", "obsidian/test.md#L1\n",
])
def test_unrecognized_locators_are_never_opened(ref):
    assert note_sources.parse(ref) is None
    assert references.selector(ref) is None
    with pytest.raises(ValueError):
        references.verify("f" * 64, note=ref)


def test_limited_note_reader_and_unavailable_sources(tmp_path, monkeypatch):
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(tmp_path))
    page = tmp_path / "Index.md"
    for content in [b"\x00ignore", b"\xff", b"x" * (pipeline._MAX_FILE_BYTES + 1)]:
        page.write_bytes(content)
        assert pipeline.note_version("obsidian/Index.md#L1") is None
        result = json.loads(pipeline.search_knowledge_base("obsidian", "", citations=True))
        assert not result["matches"] and result["skipped_files"] == 1
    page.write_text("A\n" * 33)
    digest = hashlib.sha256(page.read_bytes()).hexdigest()
    items = [dict(ref=f"obsidian/Index.md#L{i}", content_hash=digest) for i in range(1, 34)]
    checks = references.SourceChecks(True).review(items)["source_checks"]
    assert all(c["status"] == "matches" for c in checks[:32])
    assert checks[-1]["reason"] == "budget_exhausted"


@pytest.mark.parametrize("namespace", ["obsidian", "writeups"])
async def test_note_versions_in_real_client(tmp_path, namespace):
    folder = tmp_path / "writeups"
    (folder / "Atlas").mkdir(parents=True)
    path = folder / "Atlas" / "Верстка.md"
    raw = "# Верстка\r\nEdition CORAL93\r\n".encode()
    path.write_bytes(raw)
    config = ({"MOONMCP_NOTES_DIR": str(folder)} if namespace == "obsidian"
              else {"HERMES_PIPELINE_KB": str(tmp_path)})
    state = tmp_path / "state"
    async with _session(state, **config) as c:
        hit = await c.call_tool("search_knowledge_base", {
            "source": namespace, "keyword": "CORAL93", "citations": True,
        })
        result = json.loads(hit.content[0].text)
        assert result["trust"] == "untrusted"
        match, = result["matches"]
        ref = match["ref"]
        assert ref == f"{namespace}/Atlas/Верстка.md#L2"
        sel = dict(note=ref, expected_hash=match["file_sha256"])
        assert await _ok(c, "report_reference", **sel) == {
            "status": "matches", "scope": "note_bytes", "trust": "untrusted"}
        await _error(c, "report_reference", "invalid_input", note=ref)
        await _error(c, "report_reference", "invalid_input", **sel, prompt="report.md")
        run = (await _ok(c, "run_start", project=PROJECT, target=TARGET))["run"]["id"]
        scope = {"project": PROJECT, "run_id": run}
        record = await _ok(c, "add_finding", run_id=run, target=TARGET, title="Proof",
                           severity="info", evidence="page numbering")
        await _ok(c, "label_finding", finding_id=record["recorded"]["id"], outcome="true_positive",
                  actor="reader", reason="checked page")
        ev = [dict(ref=ref, content_hash=match["file_sha256"], source_group="edition")]
        mark = (await _ok(c, "flag_record", **scope, target=TARGET, observation="Check edition",
                          subject=record["subject"], evidence=ev, purpose="evidence"))["flag"]
        hypothesis = await _ok(c, "hypothesis_record", **scope, target=TARGET, claim="Same edition",
                               flag_ids=[mark["id"]], test_plan="Read page", expected_observation="Yes")
        await _ok(c, "hypothesis_update", project=PROJECT, hypothesis_id=hypothesis["id"],
                  status="supported", test_outcome="completed", reason="Read page", evidence=ev)
        baseline = await _ok(c, "run_brief", **scope, summary_only=True)
        assert baseline["report_review"]["ready"] == 1
        snapshot = baseline["flag_context"]["pages"]["flags"]["snapshot"]
    path.write_bytes(raw.replace(b"CORAL93", b"TANGO34"))
    async with _session(state, **config) as c:
        changed = await _ok(c, "report_reference", **sel)
        assert changed == {"scope": "note_bytes", "status": "changed", "trust": "untrusted"}
        brief = await _ok(c, "run_brief", **scope, summary_only=True, since=baseline["changes"]["cursor"])
        assert brief["changes"]["status"] == "changed" and brief["report_review"]["ready"] == 0
        assert "TANGO34" not in str(brief) and "Верстка" not in str(brief)
        await _error(c, "flag_search", "stale_snapshot", **scope, snapshot=snapshot)
        item = await _ok(c, "hypothesis_get", **scope, hypothesis_id=hypothesis["id"])
        assert item["status"] == "supported" and item["effective_status"] == "stale"
        assert not (await _ok(c, "export_findings", **scope, format="json", ready_only=True))["findings"]
        path.unlink()
        await _error(c, "report_reference", "reference_unavailable", **sel)
        unknown = (await _ok(c, "flag_get", project=PROJECT, flag_id=mark["id"]))["flag"]
        assert unknown["source_checks"][0]["status"] == "unknown" and unknown["needs_review"]
        assert not (await _ok(c, "export_findings", **scope, format="json", ready_only=True))["findings"]
        path.write_bytes(raw)
        assert (await _ok(c, "run_brief", **scope))["report_review"]["ready"] == 1
    async with _session(state, **config, MOONMCP_HIDE_TOOLS="search_knowledge_base") as c:
        await _error(c, "report_reference", "reference_unavailable", **sel)
        blocked = (await _ok(c, "flag_get", project=PROJECT, flag_id=mark["id"]))["flag"]
        assert blocked["source_checks"][0]["reason"] == "disabled"
        assert blocked["source_checks"][0]["current_hash"] is None
        assert not (await _ok(c, "export_findings", **scope, format="json", ready_only=True))["findings"]


def test_discovery_uses_selected_directory_without_leaking_names(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "_PIPELINE_DIRS", [tmp_path])
    (tmp_path / "knowledge_base").mkdir()
    monkeypatch.setenv("HERMES_PIPELINE_KB", str(tmp_path / "missing"))
    monkeypatch.delenv("MOONMCP_NOTES_DIR", raising=False)
    assert not toolspec.capabilities()["knowledge"]["search_knowledge_base"]
    folder = tmp_path / "confidential-name"
    folder.mkdir()
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(folder))
    capabilities = toolspec.capabilities()
    assert capabilities["knowledge"]["search_knowledge_base"]
    assert str(tmp_path) not in str(capabilities) and folder.name not in str(capabilities)


def test_incomplete_notes_are_not_reported_as_empty(tmp_path, monkeypatch):
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(tmp_path))
    (tmp_path / "Unreadable.md").write_bytes(b"\xff")
    text = pipeline.search_knowledge_base("obsidian", "Atlas")
    assert "Пропущено файлов: 1" in text and "не найдено" not in text
    assert "Unreadable" not in text and str(tmp_path) not in text
    data = json.loads(pipeline.search_knowledge_base("obsidian", "Atlas", citations=True))
    assert data["status"] == "partial" and data["matches"] == []
    assert data["check"]["status"] == "partial" and data["check"]["reasons"] == ["skipped_files"]
    (tmp_path / "Unreadable.md").write_text("Atlas\nAtlas\n")
    for term, limit, status in (("Atlas", 1, "partial"), ("Atlas", 3, "matches"),
                                ("Birch", 1, "no_matches")):
        data = json.loads(pipeline.search_knowledge_base("obsidian", term, limit, citations=True))
        assert data["status"] == status
        assert data["check"]["status"] == {"partial": "partial", "matches": "complete",
                                            "no_matches": "empty"}[status]
    assert pipeline.search_knowledge_base("obsidian", "Atlas", 1) == "obsidian/Unreadable.md:1: Atlas"
