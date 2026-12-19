import json
from pathlib import Path

from moonmcp import __version__, build_identity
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
