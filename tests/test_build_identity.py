import json
import os
from pathlib import Path

import pytest

from moonmcp import __version__, build_identity, diagnostics
from moonmcp.__main__ import main


def test_doctor_tracks_two_identical_version_checkouts(tmp_path, capsys, monkeypatch):
    earlier = tmp_path / "MoonMcp-old" / "moonmcp"
    earlier.mkdir(parents=True)
    (earlier / "__init__.py").write_text(f'__version__ = "{__version__}"\n')
    monkeypatch.chdir(tmp_path)
    history = tmp_path / "versions.json"
    initial_id = build_identity.fingerprint(earlier)
    assert initial_id
    argv = ["doctor", "--checkout", str(earlier.parent), "--running-fingerprint", initial_id,
            "--history", str(history), "--record"]
    assert main(argv) == 0
    report = json.loads(capsys.readouterr().out)
    old, = [c for c in report["other_checkouts"] if Path(c["path"]) == earlier.resolve()]
    assert old["version"] == __version__
    assert old["fingerprint"] != report["disk_fingerprint"]
    assert report["restart_required"] is True
    assert len(report["history"]) == 1
    assert main(argv) == 0
    assert len(json.loads(capsys.readouterr().out)["history"]) == 1
    monkeypatch.setitem(build_identity.STARTED_BUILD, "fingerprint", initial_id)
    assert main(argv) == 0
    report = json.loads(capsys.readouterr().out)
    assert len(report["history"]) == 2
    assert report["previous"]["identity"]["fingerprint"] != initial_id
    assert report["changes"]["migration"] == "unverified"


def test_file_fingerprint_changes_with_source(tmp_path):
    source = tmp_path / "__init__.py"
    source.write_text("answer = 1")
    original = build_identity.fingerprint(tmp_path)
    assert original
    (tmp_path / "source.pyc").write_bytes(b"cache")
    assert build_identity.fingerprint(tmp_path) == original
    source.write_text("answer = 2")
    assert build_identity.fingerprint(tmp_path) != original


def test_clueknot_and_legacy_versions(capsys):
    for cli, label in ((diagnostics.main, "ClueKnot"), (main, "MoonMCP")):
        with pytest.raises(SystemExit) as result:
            cli(["--version"])
        assert result.value.code == 0
        assert capsys.readouterr().out.strip() == f"{label} {__version__}"


def test_clueknot_only_offers_diagnostics(tmp_path, monkeypatch, capsys):
    state = tmp_path / "not-created"
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(state))
    assert diagnostics.main([]) == 0
    help_text = capsys.readouterr().out
    assert "doctor" in help_text and "validate-config" in help_text
    for args in (["doctor", "--record"], ["call"], ["tools"]):
        with pytest.raises(SystemExit) as result:
            diagnostics.main(args)
        assert result.value.code == 2
    assert not state.exists()


def test_diagnostics_share_existing_config(tmp_path, monkeypatch, capsys):
    for name in list(os.environ):
        if name.startswith("MOONMCP_"):
            monkeypatch.delenv(name)
    state = tmp_path / "new"
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(state))
    monkeypatch.setenv("MOONMCP_PROFILE", "passive")
    for expected in (0, 2):
        if expected:
            monkeypatch.setenv("MOONMCP_EXPECTED_LOCATION_ID", "missing")
        assert diagnostics.main(["validate-config"]) == expected
        report = json.loads(capsys.readouterr().out)
        assert main(["validate-config"]) == expected
        assert json.loads(capsys.readouterr().out) == report
        assert report["ok"] is (expected == 0)
        assert not state.exists()


def test_clueknot_reads_existing_history_and_both_checkout_names(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(tmp_path / "journal"))
    for name in ("MoonMcp-old", "ClueKnot"):
        package = tmp_path / name / "moonmcp"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text('__version__ = "0.1.0"\n')
    history = tmp_path / "history.json"
    args = ["doctor", "--history", str(history)]
    assert main([*args, "--record"]) == 0
    first = json.loads(capsys.readouterr().out)
    saved = history.read_bytes()
    assert diagnostics.main(args) == 0
    second = json.loads(capsys.readouterr().out)
    assert first["history"] == second["history"]
    assert first["state"] == second["state"]
    assert {Path(item["path"]).parent.name for item in second["other_checkouts"]} == {
        "MoonMcp-old", "ClueKnot",
    }
    assert history.read_bytes() == saved
    assert not (tmp_path / "journal").exists()


def test_legacy_default_journal_path(tmp_path, monkeypatch):
    from moonmcp.config import _default_state_dir

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("MOONMCP_STATE_DIR", raising=False)
    monkeypatch.delenv("MOONMCP_EXPECTED_LOCATION_ID", raising=False)
    original = tmp_path / ".hermes" / "moonmcp_state"
    original.mkdir(parents=True, mode=0o700)
    assert Path(_default_state_dir()) == original
    assert Path(os.environ["MOONMCP_STATE_DIR"]) == original
    assert list(original.iterdir()) == []
