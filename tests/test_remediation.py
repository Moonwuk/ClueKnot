"""Offline checks for the public remediation document API."""

from pathlib import Path

import pytest

from moonmcp.report import autofix


def _write_sheet(directory: Path, text: str, *, lowercase: bool = False) -> None:
    directory.mkdir()
    name = "Authentication_Cheat_Sheet.md"
    (directory / (name.lower() if lowercase else name)).write_text(
        "## Prevention\n" + text, encoding="utf-8"
    )


@pytest.mark.parametrize("lowercase", [False, True])
def test_reference_comes_from_selected_directory(tmp_path, monkeypatch, lowercase):
    default = tmp_path / "default"
    selected = tmp_path / "selected"
    _write_sheet(default, "Default marker", lowercase=lowercase)
    _write_sheet(selected, "Локальный справочник", lowercase=lowercase)
    monkeypatch.setattr(autofix, "_CHEATSHEET_DIR", default)
    record = {"type": "auth"}
    local = autofix.RemediationGenerator(str(selected)).generate_remediation(record)
    assert "Локальный справочник" in local
    assert "Default marker" not in local
    assert "Default marker" in autofix.RemediationGenerator().generate_remediation(record)


def test_absent_directory_uses_only_builtin_guidance(tmp_path, monkeypatch):
    default = tmp_path / "default"
    _write_sheet(default, "Default marker")
    monkeypatch.setattr(autofix, "_CHEATSHEET_DIR", default)
    generator = autofix.RemediationGenerator(str(tmp_path / "missing"))
    known = generator.generate_remediation({"type": "auth"})
    other = generator.generate_remediation({"type": "unlisted"})
    assert "Authentication" in known
    assert "General Security Principles" in other
    for document in (known, other):
        assert "Default marker" not in document
        assert "OWASP Cheat Sheet References" not in document
    assert "Suggested patch" in generator.generate_patch({"type": "unlisted"}, "value = 1")
