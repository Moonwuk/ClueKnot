"""Static repository checks on small synthetic packages."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import code_map, import_map

ROOT = Path(__file__).resolve().parents[1]


def fixture():
    return {
        "moonmcp/__init__.py": b"",
        "moonmcp/ui/__init__.py": b"from .leaf import Title as Title",
        "moonmcp/ui/leaf.py": b"class Title: pass",
        "moonmcp/app.py": b"from .ui import leaf\nfrom .ui.leaf import Title",
    }


def test_edges_resolve_names_deduplicate_and_separate_type_guards():
    files = fixture()
    files["moonmcp/ui/leaf.py"] = b"""
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from .. import app
if not typing.TYPE_CHECKING:
    import moonmcp
else:
    import moonmcp.app
def __local():
    from . import leaf
"""
    data = import_map.report(files)
    assert data["edges"] == {"direct": 2, "nested": 1, "typing": 1, "runtime": 3, "all": 4}
    assert data["type_only"] == [("moonmcp.ui.leaf", "moonmcp.app")]
    assert data["groups"] == {"direct": [], "runtime": [], "all": [["moonmcp.app", "moonmcp.ui.leaf"]]}


def test_new_cycles_fail_including_when_a_nested_import_becomes_eager():
    before = fixture()
    nested = {**before, "moonmcp/ui/leaf.py": b"def local():\n    from .. import app"}
    direct = {**before, "moonmcp/ui/leaf.py": b"from .. import app"}
    assert import_map.report(before, before)["delta"]["runtime"]["new_cycle_edges"] == []
    change = import_map.report(nested, before)["delta"]
    assert change["runtime"]["new_cycle_edges"] and not change["direct"]["new_cycle_edges"]
    change = import_map.report(direct, nested)["delta"]
    assert change["direct"]["new_cycle_edges"] and not change["runtime"]["new_cycle_edges"]
    change = import_map.report(before, direct)["delta"]
    assert change["runtime"]["removed"] == [("moonmcp.ui.leaf", "moonmcp.app")]
    assert not change["direct"]["new_cycle_edges"]


def test_alternate_references_are_review_evidence_only():
    files = {
        **fixture(),
        "pyproject.toml": b'[project.scripts]\nentry = "moonmcp.app:main"',
        "moonmcp/__main__.py": b"from pathlib import Path\nPath(__file__).with_name('_worker.py')",
        "moonmcp/_worker.py": b"raise RuntimeError('never import me')",
        "moonmcp/unused.py": b"",
        "moonmcp/documented.py": b"__all__ = ['demo']",
        "moonmcp/notes.py": b"@app.resource('example')\ndef note(): pass",
        "moonmcp/py.typed": b"",
        "docs/guide.md": b"moonmcp/documented.py",
        "docs/CODE_INVENTORY.md": b"moonmcp/unused.py",
        "tests/test_file.py": b"import moonmcp.documented",
        "scripts/read.py": b"from moonmcp import notes",
    }
    data = import_map.report(files, fixture())
    refs = {row["module"]: row for row in data["no_package_imports"]}
    assert refs["moonmcp.app"]["references"] == ["console script"]
    assert refs["moonmcp._worker"]["references"] == ["path in moonmcp/__main__.py"]
    assert refs["moonmcp.__main__"]["references"] == ["module entry"]
    assert refs["moonmcp.notes"]["references"] == ["registration decorator", "script"]
    assert refs["moonmcp.documented"]["references"] == ["documentation", "public exports", "test"]
    assert refs["moonmcp.unused"]["references"] == []
    assert data["new_files_for_review"] == ["moonmcp.documented", "moonmcp.unused"]
    assert data["package_data"] == ["moonmcp/py.typed"]


def test_current_note_worker_is_referenced_by_path():
    files = import_map.checkout()
    rows = import_map.review(files, import_map.dependencies(files))
    worker, = [r for r in rows if r["module"] == "moonmcp._note_worker"]
    assert "path in moonmcp/note_jobs.py" in worker["references"]
    assert worker["status"] == "referenced"


def test_rejects_non_commit_argument():
    with pytest.raises(ValueError, match="SHA"):
        import_map.baseline("--help")


def test_compare_reads_base_blobs_and_returns_failure_on_new_cycle(tmp_path, monkeypatch, capsys):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path).decode().strip()

    git("init", "--quiet")
    for path, content in fixture().items():
        file = tmp_path / path
        file.parent.mkdir(exist_ok=True, parents=True)
        file.write_bytes(content)
    git("add", "moonmcp")
    git("-c", "user.name=Local", "-c", "user.email=local@example.test", "commit", "-qm", "base")
    sha = git("rev-parse", "HEAD")
    monkeypatch.setattr(import_map, "ROOT", tmp_path)
    monkeypatch.setattr(sys, "argv", ["import_map.py", "--base", sha])
    assert import_map.main() == 0
    capsys.readouterr()
    leaf = tmp_path / "moonmcp/ui/leaf.py"
    leaf.write_text("from .. import app", encoding="utf-8")
    assert import_map.main() == 1
    assert json.loads(capsys.readouterr().out)["delta"]["runtime"]["new_cycle_edges"]
    assert leaf.read_text(encoding="utf-8") == "from .. import app"


def test_roadmap_verifier_detects_broken_links_and_symbols(tmp_path, monkeypatch):
    docs = tmp_path / "docs"
    docs.mkdir()
    roadmap = docs / "ARCHITECTURE_V3_ROADMAP.md"
    roadmap.write_text("[Missing](absent.md) [`moved`](../example.py) [alias][unknown]", encoding="utf-8")
    for attr in ("DESIGN", "MAP"):
        other = tmp_path / attr
        other.write_text("", encoding="utf-8")
        monkeypatch.setattr(code_map, attr, other)
    for name in ("SECURITY.md", "docs/SECURITY_ROADMAP.md", "docs/THREAT_MODEL.md",
                 "docs/SECURITY_INVARIANTS.md"):
        (tmp_path / name).write_text("", encoding="utf-8")
    (tmp_path / "example.py").write_text("def example(): pass", encoding="utf-8")
    monkeypatch.setattr(code_map, "ROOT", tmp_path)
    monkeypatch.setattr(code_map, "ROADMAP", roadmap)
    monkeypatch.setattr(code_map, "script_targets", lambda: {})
    problems = code_map.verify_references([Path("example.py")])
    for fragment in ("absent.md", "`moved`", "undefined reference unknown"):
        assert any(fragment in problem for problem in problems)


def test_review_reader_does_not_depend_on_the_store_even_for_type_checking():
    files = {path: (ROOT / path).read_bytes() for path in (
        "moonmcp/findings.py", "moonmcp/report/editorial.py",
    )}
    edges = import_map.dependencies(files)
    assert ("moonmcp.report.editorial", "moonmcp.findings") not in edges["all"]
