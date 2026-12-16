"""Offline-only checks using synthetic source files, without an installed Strix."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from moonmcp import installation_audit

SOURCE = b"raise RuntimeError('private-content')\n"
REFERENCE = hashlib.sha256(SOURCE).hexdigest()
MARKER = b"# >>> moonmcp strix proxy patch >>>\n"


@pytest.fixture
def copies(tmp_path):
    module = tmp_path / "private-module.py"
    backup = tmp_path / "private-backup"
    for path in (module, backup):
        path.write_bytes(SOURCE)
    return module, backup


def cli(code, *args):
    env = dict(os.environ, STRIX_BB_VALUE="private-value", LLM_API_KEY="private-key")
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "moonmcp.installation_audit", *args],
        capture_output=True,
        text=True,
        timeout=15,
        env=env,
    )
    assert proc.returncode == code
    assert proc.stderr == ""
    assert "private" not in proc.stdout and REFERENCE not in proc.stdout
    return json.loads(proc.stdout)


def test_matching_files_need_an_independent_reference(copies):
    module, backup = copies
    report = cli(2, module, "--backup", backup)
    assert report["same_bytes"] is True
    assert report["status"] == "unverified"
    assert report["files"]["module"] == {"legacy_marker": False, "matches_reference": None}
    result = cli(0, module, "--reference-sha256", REFERENCE.upper(), "--backup", backup)
    assert result["status"] == "matches_reference"
    assert all(f["matches_reference"] for f in result["files"].values())


def test_unrequested_backup_not_read_and_relative_path_supported(copies, monkeypatch):
    module, backup = copies
    monkeypatch.chdir(module.parent)
    backup.write_bytes(b"")
    result = installation_audit.audit(Path(module.name), None, REFERENCE)
    assert result["same_bytes"] is None
    assert set(result["files"]) == {"module"}
    assert result["status"] == "matches_reference"


@pytest.mark.parametrize("changed", [0, 1])
def test_review_differences_without_overwriting_either_copy(copies, changed):
    copies[changed].write_bytes(b"# private update\n")
    folder = copies[0].parent

    def snapshot():
        return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in folder.iterdir()}

    before = snapshot()
    report = cli(1, copies[0], "--backup", copies[1], "--reference-sha256", REFERENCE)
    assert report["same_bytes"] is False
    assert report["status"] == "review_required"
    assert report["files"]["module"]["matches_reference"] is (changed != 0)
    assert report["files"]["backup"]["matches_reference"] is (changed != 1)
    assert installation_audit.audit(*copies, None)["status"] == "review_required"
    assert snapshot() == before


def test_even_a_partial_marker_requires_review(copies):
    module, _ = copies
    module.write_bytes(MARKER + SOURCE)
    checksum = hashlib.sha256(module.read_bytes()).hexdigest()
    result = cli(1, module, "--reference-sha256", checksum)
    assert result["files"]["module"] == {"legacy_marker": True, "matches_reference": True}


@pytest.mark.parametrize(
    "content",
    [b"", b"   ", b"\x00", b"x" * (4 * 1024 * 1024 + 1)],
    ids=["empty", "blank", "nul", "too_large"],
)
def test_invalid_backup_produces_no_partial_verdict(copies, content):
    module, backup = copies
    backup.write_bytes(content)
    assert cli(2, module, "--reference-sha256", REFERENCE, "--backup", backup) == {
        "status": "invalid_or_unreadable_input"
    }


def test_invalid_arguments_and_missing_files_are_redacted(copies):
    module, backup = copies
    for args in (
        (module, "--private-input"),
        (module, "--reference-sha256", "private-hash"),
        (module, "--backup", backup, "--backup", backup),
        (module, "--reference-sha256", REFERENCE, "--reference-sha256", REFERENCE),
        (module.with_name("private-missing"),),
        (module.parent,),
    ):
        assert cli(2, *args) == {"status": "invalid_or_unreadable_input"}


def test_file_and_parent_links_rejected(copies):
    module, backup = copies
    folder = module.parent
    alias = folder / "private-link"
    alias.symlink_to(folder, target_is_directory=True)
    backup.unlink()
    backup.symlink_to(module)
    for path in (alias / module.name, backup):
        assert cli(2, path) == {"status": "invalid_or_unreadable_input"}


def test_no_execution_or_implicit_configuration_reads(copies):
    # Keep the audit hook out of the parent process and other tests.
    source = """
import os
import sys
from pathlib import Path
from moonmcp import installation_audit

module = Path(sys.argv[1])

def guard(event, args):
    if event == "open":
        if isinstance(args[0], int):
            assert os.path.samestat(os.fstat(args[0]), module.stat())
        else:
            assert args[0] in module.parts or args[0] == str(module)
        assert not args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC)
    elif event in ("exec", "subprocess.Popen", "os.exec", "socket.__new__"):
        raise AssertionError(event)

sys.addaudithook(guard)
assert installation_audit.audit(module, None, None)["status"] == "unverified"
"""
    subprocess.run([sys.executable, "-B", "-c", source, copies[0]], check=True, timeout=15)
