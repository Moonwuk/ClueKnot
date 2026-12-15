"""Editorial references use synthetic, local data and have no implicit execution path."""

import hashlib
import json
import sqlite3
import subprocess
import sys

import pytest

from moonmcp import pipeline
from moonmcp.report import references

from .test_agent_workflow_protocol import _error, _ok, _session


@pytest.fixture
def local_root(monkeypatch, tmp_path):
    monkeypatch.delenv("HERMES_PIPELINE_KB", raising=False)
    monkeypatch.setattr(pipeline, "_PIPELINE_DIRS", [tmp_path])
    return tmp_path / "knowledge_base"


def test_discovery_is_bounded_and_an_explicit_root_never_falls_back(local_root, monkeypatch):
    assert references.lookup()["report_prompts"] == []
    assert references.lookup(prompt="report.md")["error"] == "missing_dependency"
    assert references.lookup(cve_id="CVE-2099-0001")["error"] == "missing_dependency"
    folder = local_root.parent / "prompts"
    folder.mkdir()
    assert references.lookup(prompt="report.md")["error"] == "not_found"
    (folder / "report.md").write_text("Draft", encoding="utf-8")
    (folder / "private.md").write_text("Hidden", encoding="utf-8")
    assert references.lookup()["report_prompts"] == ["report.md"]
    assert references.lookup(prompt="report.md")["text"] == "Draft"
    for i in range(60):
        (folder / f"report-{i}.txt").touch()
    listing = references.lookup()
    assert listing["truncated"] and len(listing["report_prompts"]) == 50
    monkeypatch.setenv("HERMES_PIPELINE_KB", str(local_root / "missing"))
    assert not references.lookup()["prompt_directory"]


def test_references_reject_non_editorial_files_and_incompatible_sources(local_root):
    prompts = local_root / "prompts"
    prompts.mkdir(parents=True)
    (local_root / "private.md").write_text("Private", encoding="utf-8")
    (prompts / "report-link.md").symlink_to(local_root / "private.md")
    assert not references.lookup()["report_prompts"]
    assert references.lookup(prompt="report-link.md")["error"] == "not_found"
    for bad in ("../private.md", "/report.txt", "report/other.md", "report.py", "other.txt"):
        with pytest.raises(ValueError):
            references.lookup(prompt=bad)
    (prompts / "report.md").write_bytes(b"a" * 16385)
    with pytest.raises(ValueError):
        references.lookup(prompt="report.md")
    (prompts / "report.md").write_bytes(b"\xff")
    bad_file = references.lookup(prompt="report.md")
    assert bad_file["error"] == "reference_unavailable" and str(local_root) not in str(bad_file)
    (local_root / "nuclei_index.sqlite3").write_bytes(b"not an index")
    assert references.lookup(cve_id="CVE-2099-0001")["error"] == "reference_unavailable"
    with pytest.raises(ValueError):
        references.lookup(cve_id="CVE-2099-*")


def test_explicit_report_root_is_exclusive_and_handles_unicode(monkeypatch, local_root):
    root = local_root.parent / "Моя база #1"
    (root / "prompts").mkdir(parents=True)
    (root / "prompts" / "report-ru.md").write_text("Версия", encoding="utf-8")
    local_root.mkdir()
    (local_root / "nuclei_index.sqlite3").touch()
    monkeypatch.setenv("HERMES_PIPELINE_KB", str(root))
    assert references.lookup(prompt="report-ru.md")["text"] == "Версия"
    assert not references.lookup()["cve_index"]
    db = sqlite3.connect(root / "nuclei_index.sqlite3")
    db.execute("CREATE TABLE templates(id TEXT, severity TEXT)")
    db.executemany("INSERT INTO templates VALUES ('CVE-2099-0001',?)", [("medium",), ("low",)])
    db.commit()
    db.close()
    assert references.lookup(cve_id="CVE-2099-0001")["severity"] == "unknown"


def test_diagnostics_distinguish_empty_broken_and_incomplete_sources(local_root):
    assert references.diagnose()["index"] == "absent"
    folder = local_root / "prompts"
    folder.mkdir(parents=True)
    index = local_root / "nuclei_index.sqlite3"
    index.write_bytes(b"not an index")
    assert references.diagnose()["index"] == "unavailable"
    assert references.diagnose()["prompts"] == "no_matches"
    index.unlink()
    db = sqlite3.connect(index)
    db.execute("CREATE TABLE templates(id TEXT)")
    assert references.diagnose()["index"] == "unavailable"
    db.execute("ALTER TABLE templates ADD COLUMN severity TEXT")
    db.close()
    (folder / "report-private.md").write_bytes(b"\xff")
    (folder / "report.txt").write_bytes(b" ")
    assert references.diagnose()["prompts"] == "unavailable"
    (folder / "отчет.md").write_text("private", encoding="utf-8")
    assert references.diagnose() == {"index": "empty", "prompts": "partial",
                                     "checked": 3, "readable": 1, "truncated": False}
    for number in range(60):
        (folder / f"report-{number}.md").write_text("valid", encoding="utf-8")
    results = references.diagnose()
    assert results["checked"] == 50 and results["truncated"] is True
    assert "private" not in str(results)


def test_check_entry_point_has_no_reference_names_or_content(tmp_path, monkeypatch):
    root = tmp_path / "private-kb"
    folder = root / "prompts"
    folder.mkdir(parents=True)
    (folder / "report-confidential.md").write_text("private fixture", encoding="utf-8")
    monkeypatch.setenv("HERMES_PIPELINE_KB", str(root))
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(tmp_path / "state"))
    process = subprocess.run([sys.executable, "-m", "moonmcp", "--check"], capture_output=True,
                             text=True, timeout=30, check=True)
    assert json.loads(process.stdout)["report_references"] == {
        "index": "absent", "prompts": "readable", "checked": 1, "readable": 1, "truncated": False}
    for private in ("private-kb", "report-confidential", "private fixture"):
        assert private not in process.stdout + process.stderr


async def test_mcp_auto_discovers_references_without_injecting_them_into_prompts(tmp_path):
    kb = tmp_path / "hermes_pipeline" / "knowledge_base"
    folder = kb / "prompts"
    folder.mkdir(parents=True)
    template = "Заголовок\nДата\n{formatting_only}"
    (folder / "отчёт.md").write_text(template, encoding="utf-8")
    index = kb / "nuclei_index.sqlite3"
    db = sqlite3.connect(index)
    db.execute("CREATE TABLE templates (id TEXT, severity TEXT, body TEXT)")
    db.execute("INSERT INTO templates VALUES ('CVE-2099-0001','LOW','private text')")
    db.commit()
    db.close()
    original = index.read_bytes()
    config = dict(HOME=str(tmp_path), USERPROFILE=str(tmp_path), HERMES_PIPELINE_KB="",
                  MOONMCP_PROFILE="knowledge")
    async with _session(tmp_path / "state", **config) as client:
        brief = await _ok(client, "server_status")
        sources = brief["capabilities"]["report_references"]
        assert sources == {"prompt_directory": True, "cve_index": True}
        assert await _ok(client, "report_reference", diagnose=True) == {
            "index": "compatible_schema", "prompts": "readable",
            "checked": 1, "readable": 1, "truncated": False}
        await _error(client, "report_reference", "invalid_input", diagnose=True, prompt="отчёт.md")
        listing = await _ok(client, "report_reference")
        assert listing["report_prompts"] == ["отчёт.md"]
        assert str(tmp_path) not in json.dumps(listing) and "formatting_only" not in str(listing)
        note = await _ok(client, "report_reference", prompt=listing["report_prompts"][0])
        assert note["text"] == template and note["trust"] == "untrusted"
        assert note["content_hash"] == hashlib.sha256((folder / "отчёт.md").read_bytes()).hexdigest()
        prompt = await client.get_prompt("review_saved_report")
        assert "report_reference" in prompt.messages[0].content.text
        assert "formatting_only" not in str(prompt)
        data = await _ok(client, "report_reference", cve_id="cve-2099-0001")
        assert data["id"] == "CVE-2099-0001" and data["severity"] == "low"
        assert data["trust"] == "untrusted" and "private text" not in str(data)
        await _error(client, "report_reference", "not_found", cve_id="CVE-2099-0002")
        await _error(client, "report_reference", "invalid_input", prompt="../report.md")
    assert original == index.read_bytes()


async def test_hidden_reference_reader_cannot_be_bypassed_by_prompt(tmp_path):
    folder = tmp_path / "prompts"
    folder.mkdir()
    (folder / "report.md").write_text("Private editorial note", encoding="utf-8")
    async with _session(tmp_path / "state", HERMES_PIPELINE_KB=str(tmp_path),
                        MOONMCP_HIDE_TOOLS="report_reference") as client:
        await _error(client, "report_reference", prompt="report.md")
        prompt = await client.get_prompt("review_saved_report")
        assert "Private editorial note" not in str(prompt)


async def test_status_only_comparison_and_missing_sources(tmp_path):
    folder = tmp_path / "prompts"
    folder.mkdir()
    template = folder / "report-private.md"
    template.write_bytes(b"Private draft")
    with sqlite3.connect(tmp_path / "nuclei_index.sqlite3") as db:
        db.execute("CREATE TABLE templates (id TEXT, severity TEXT, body TEXT)")
        db.execute("INSERT INTO templates VALUES ('CVE-2099-0001','LOW','secret')")
    db.close()
    async with _session(tmp_path / "state", HERMES_PIPELINE_KB=str(tmp_path)) as client:
        for selector, scope in [({"prompt": template.name}, "prompt_bytes"),
                                ({"cve_id": "CVE-2099-0001"}, "cve_id_severity")]:
            original = await _ok(client, "report_reference", **selector)
            args = dict(**selector, expected_hash=original["content_hash"].upper())
            assert await _ok(client, "report_reference", **args) == {
                "status": "matches", "scope": scope, "trust": "untrusted"}
            if "prompt" in selector:
                template.write_bytes(b"Private revision")
            else:
                with sqlite3.connect(tmp_path / "nuclei_index.sqlite3") as db:
                    db.execute("UPDATE templates SET severity='high'")
                db.close()
            assert await _ok(client, "report_reference", **args) == {
                "status": "changed", "scope": scope, "trust": "untrusted"}
            await _error(client, "report_reference", "invalid_input", **args, diagnose=True)
        template.unlink()
        await _error(client, "report_reference", "not_found", prompt=template.name, expected_hash="f" * 64)
        await _error(client, "report_reference", "invalid_input", expected_hash="z" * 64, prompt=template.name)
        await _error(client, "report_reference", "invalid_input", expected_hash="a" * 64)
