"""Local installation inventory and opt-in upgrade history."""

from __future__ import annotations

import ast
import json
import os
import shutil
import stat
import subprocess
import sys
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path

from . import persistence
from .build_identity import PACKAGE, REVISION, STARTED_BUILD, checkout, fingerprint, git
from .journal_check import runtime

_LIMIT = 40
_DATA_MODULES = (
    "moonmcp/memory", "moonmcp/findings", "moonmcp/runs", "moonmcp/persistence",
    "moonmcp/note_jobs", "moonmcp/context", "moonmcp/journal", "moonmcp/flags",
    "moonmcp/programs", "moonmcp/scope", "moonmcp/usage", "moonmcp/report",
)


def _source_version(package: Path) -> str | None:
    for name in ("_version.py", "__init__.py"):
        path = package / name
        try:
            if path.stat().st_size > 65536:
                continue
            tree = ast.parse(path.read_bytes())
        except (OSError, ValueError, SyntaxError):
            continue
        for line in tree.body:
            if (isinstance(line, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "__version__" for t in line.targets)
                and isinstance(line.value, ast.Constant) and isinstance(line.value.value, str)):
                return line.value.value
    return None


def _copies(extra: list[Path]) -> list[dict]:
    home = Path.home()
    roots = [PACKAGE.parent, *extra[:_LIMIT]]
    for parent in (Path.cwd(), home, home / "Desktop", home / "Desktop" / "hermes_pipeline",
                   home / "hermes_pipeline"):
        roots.append(parent)
        try:
            roots.extend(sorted(
                p for p in parent.iterdir() if p.name.lower().startswith(("moonmcp", "clueknot"))
            )[:_LIMIT])
        except OSError:
            continue
    seen = {PACKAGE}
    copies = []
    for root in roots:
        try:
            package = (root / "moonmcp").resolve()
        except (OSError, RuntimeError):
            continue
        if package in seen or not (package / "__init__.py").is_file():
            continue
        seen.add(package)
        copies.append({"path": str(package), "version": _source_version(package),
                       "fingerprint": fingerprint(package), **checkout(package.parent)})
        if len(copies) >= _LIMIT:
            break
    return copies


def _history(path: Path, current: dict, record: bool) -> tuple[list[dict], dict | None]:
    path = path.absolute()
    persistence.check_directory_path(str(path.parent))
    persistence.check_owner(path.parent.lstat(), private=True)
    with (persistence.path_lock(path) if record else nullcontext()):
        try:
            info = path.lstat()
        except FileNotFoundError:
            entries = []
        else:
            persistence.check_owner(info, private=True)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 256000:
                raise ValueError("Invalid history file")
            entries = json.loads(path.read_bytes())
            if not isinstance(entries, list) or not all(isinstance(item, dict) for item in entries):
                raise ValueError("Invalid history records")
        previous = next((item for item in reversed(entries)
                         if item.get("identity") != current["identity"]), None)
        if record and (not entries or entries[-1].get("identity") != current["identity"]):
            current = {**current, "observed_at": datetime.now(timezone.utc).isoformat()}
            entries = [*entries[-(_LIMIT - 1):], current]
            persistence.atomic_write(str(path), json.dumps(entries, indent=2).encode())
        return entries[-_LIMIT:], previous


def _changes(previous: dict | None) -> dict:
    report = {"files": None, "data_code_changed": None, "migration": "unverified"}
    if previous is None:
        return report
    identity = previous.get("identity")
    if not isinstance(identity, dict):
        return report
    older, newer = identity.get("commit"), STARTED_BUILD["commit"]
    if (identity.get("dirty") is not False or STARTED_BUILD["dirty"] is not False
        or not isinstance(older, str) or not REVISION.fullmatch(older)
        or not isinstance(newer, str) or not REVISION.fullmatch(newer)
        or older == newer or not checkout()["head"]):
        return report
    try:
        paths = git(PACKAGE.parent, "diff", "--name-only", "--no-ext-diff", older, newer, "--").splitlines()
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return report
    return {**report, "files": paths, "data_code_changed": any(p.startswith(_DATA_MODULES) for p in paths)}


def run(args) -> int:
    result = {
        **runtime(os.environ.get("MOONMCP_STATE_DIR", "")),
        "python_executable": sys.executable,
        "launcher_on_path": shutil.which("moonmcp"),
        "clueknot_on_path": shutil.which("clueknot"),
        "launchers": list(dict.fromkeys(
            launcher for directory in os.get_exec_path()
            if directory and (launcher := shutil.which("moonmcp", path=directory))
        )),
        "package_directory": str(PACKAGE),
        "other_checkouts": _copies(args.checkout),
        "disk_fingerprint": fingerprint(PACKAGE),
    }
    observed = result["disk_fingerprint"]
    running = args.running_fingerprint
    result["restart_required"] = None if not running or not observed else observed != running
    if args.history:
        try:
            entries, previous = _history(args.history, {
                "identity": STARTED_BUILD, "package": str(PACKAGE),
                "package_version": result["package_version"],
            }, args.record)
        except (OSError, ValueError, RecursionError):
            print("Cannot read or record the version history in the selected file.", file=sys.stderr)
            return 2
        result.update(history=entries, previous=previous, changes=_changes(previous))
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0
