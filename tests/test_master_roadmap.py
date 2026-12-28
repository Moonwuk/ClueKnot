"""Offline guardrails for the human-reviewed project register."""

import json
import subprocess
import sys

import pytest

from scripts import master_roadmap as roadmap


def test_repository_roadmap_is_current():
    result = subprocess.run(
        [sys.executable, "-I", "scripts/master_roadmap.py", "--check"],
        cwd=roadmap.ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert "исторические ID" in result.stdout
    # The catalog is only useful if contributors can find and check it.
    for path in ("README.md", "README.ru.md", "docs/ROADMAP.md", "roadmaps/README.md"):
        assert "MASTER_ROADMAP.md)" in (roadmap.ROOT / path).read_text(encoding="utf-8")
    ci = (roadmap.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "scripts/master_roadmap.py --check" in ci
    assert '--base "$BASE_SHA"' in ci


@pytest.fixture
def record():
    return dict(
        id="P15-01",
        title="Example",
        status="verify",
        code="source.py",
        source="plan.md",
        test="tests/test_ui.py::test_state",
        limit="Local fixture",
        accept="Read back a note",
        legacy=["01:P1"],
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"id": "P14"},
        {"status": "almost"},
        {"title": "one|two"},
        {"source": " "},
        {"limit": None},
        {"legacy": ["01:P1", "01:P1"]},
        {"legacy": "01:P1"},
        {"typo": "value"},
    ],
)
def test_bad_row_rejected(record, changes):
    with pytest.raises(ValueError):
        roadmap.cards(json.dumps([dict(record, **changes)]))


def test_duplicate_ids_keys_and_missing_criteria_are_errors(record):
    with pytest.raises(ValueError, match="duplicate ID"):
        roadmap.cards(json.dumps([record, record]))
    with pytest.raises(ValueError, match="duplicate JSON key"):
        roadmap.cards('[{"id": "P15-01", "id": "P15-02"}]')
    del record["accept"]
    with pytest.raises(ValueError, match="accept"):
        roadmap.cards(json.dumps([record]))


def test_archive_keeps_repeated_rows_and_separate_layers(tmp_path):
    (tmp_path / "roadmaps").mkdir()
    paths = ["roadmaps/01-a.md", "roadmaps/02-b.md"]
    (tmp_path / paths[0]).write_text("# A\n| P1 | one |\n| `P1` | two |\n", encoding="utf-8")
    (tmp_path / paths[1]).write_text("| P1 | other |\n", encoding="utf-8")
    assert roadmap.archive(tmp_path, set(paths)) == {
        "01:P1": [paths[0] + "#L2", paths[0] + "#L3"],
        "02:P1": [paths[1] + "#L1"],
    }


@pytest.fixture
def project(tmp_path, record, monkeypatch):
    monkeypatch.setattr(roadmap, "SECTIONS", {"P15": "Local"})
    (tmp_path / "tests").mkdir()
    files = {
        "plan.md": "# Plan",
        "source.py": "raise AssertionError()",
        "tests/test_ui.py": "raise AssertionError()\nasync def test_state(): pass\n",
        "roadmaps/01-a.md": "| P1 | row |",
    }
    (tmp_path / "roadmaps").mkdir()
    for path, text in files.items():
        (tmp_path / path).write_text(text, encoding="utf-8")
    tasks = roadmap.cards(json.dumps([record]))
    history = roadmap.archive(tmp_path, set(files))
    return tmp_path, set(files), tasks, history


def test_anchor_without_importing_and_changed_definition(project):
    root, tracked, tasks, history = project
    assert roadmap.validate(*project) == {"P15-01": "tests/test_ui.py#L2"}
    page = roadmap.render(tasks, history, roadmap.validate(*project), {})
    assert "Нужна проверка" in page and "Осталось 1" in page
    assert "roadmaps/01-a.md#L1" in page and "(#p15-01)" in page
    (root / "tests/test_ui.py").write_text("def test_renamed(): pass\n", encoding="utf-8")
    with pytest.raises(ValueError, match="test not found"):
        roadmap.validate(*project)


@pytest.mark.parametrize(
    "field,value",
    [
        ("code", "not_tracked.py"),
        ("source", "../plan.md"),
        ("test", "source.py::test_state"),
        ("legacy", ["01:P2"]),
    ],
)
def test_invalid_references(project, field, value):
    root, _, tasks, _ = project
    (root / "not_tracked.py").touch()
    tasks["P15-01"][field] = value
    with pytest.raises(ValueError, match="P15-01"):
        roadmap.validate(*project)


def test_check_never_repairs_drift_and_generator_is_stable(project, monkeypatch):
    root, tracked, tasks, _ = project
    monkeypatch.setattr(roadmap, "ROOT", root)
    monkeypatch.setattr(roadmap, "REVIEW", "plan.md")
    monkeypatch.setattr(roadmap, "DATA", "data.json")
    (root / roadmap.DATA).write_text(json.dumps(list(tasks.values())), encoding="utf-8")
    monkeypatch.setattr(roadmap, "git", lambda *args: "\0".join(sorted(tracked)))
    path = root / roadmap.OUT
    monkeypatch.setattr(sys, "argv", ["roadmap", "--check"])
    assert roadmap.main() == 1 and not path.exists()
    monkeypatch.setattr(sys, "argv", ["roadmap"])
    assert roadmap.main() == 0
    before = path.read_bytes()
    assert roadmap.main() == 0 and path.read_bytes() == before
    monkeypatch.setattr(sys, "argv", ["roadmap", "--check"])
    assert roadmap.main() == 0
    path.write_text("changed", encoding="utf-8")
    assert roadmap.main() == 1 and path.read_bytes() == b"changed"


def test_base_comparison_reports_scope_and_changes(monkeypatch, record):
    before = [dict(record, id=f"P15-0{n}") for n in range(1, 5)]
    after = [
        dict(before[0], status="done"),
        dict(before[1], limit="other"),
        before[2],
        dict(record, id="P15-05"),
    ]

    def git(cmd, *args):
        return {"ls-tree": roadmap.DATA, "show": json.dumps(before), "diff": "source.py\0"}[cmd]

    monkeypatch.setattr(roadmap, "git", git)
    tasks = roadmap.cards(json.dumps(after))
    report = roadmap.comparison("a" * 40, tasks)
    for n, change in enumerate(
        [
            "Нужна проверка → Готово",
            "изменена карточка",
            "изменился связанный файл",
            "удалено",
            "добавлено",
        ],
        1,
    ):
        assert f"P15-0{n} · {change}" in report
    with pytest.raises(ValueError, match="full commit SHA"):
        roadmap.comparison("HEAD", tasks)


def test_dated_references_do_not_copy_status_or_confuse_phases():
    history = {"12:MS20": [], "12:MS21": [], "12:MS22": [], "01:P1": [], "02:P1": [], "01:S1": []}
    text = "| MS20–MS22 | open |\n| 01 S1 | done |\n| P1. Project | MS20 |"
    assert roadmap.dated_references(text, history) == {
        "12:MS20": 1,
        "12:MS21": 1,
        "12:MS22": 1,
        "01:S1": 2,
    }
    assert roadmap.dated_references("| 01 P1, 02 P1 | done |", history) == {"01:P1": 1, "02:P1": 1}
    with pytest.raises(ValueError, match="ambiguous"):
        roadmap.dated_references("| MS20, P1 | done |", history)


def test_card_ids_cannot_collide_as_html_anchors(record):
    rows = [dict(record, id=k) for k in ("V3-P2a", "V3-P2A")]
    with pytest.raises(ValueError, match="duplicate ID"):
        roadmap.cards(json.dumps(rows))
