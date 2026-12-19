"""Identify installed code without exposing paths over MCP."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path

from . import __version__

PACKAGE = Path(__file__).resolve().parent
REVISION = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
# Distribution builds replace these values in an isolated source tree.
BUILD_COMMIT: str | None = None
BUILD_CHANNEL = "source"


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-c",
         "core.untrackedCache=false", *args],
        cwd=root,
        env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
        timeout=4, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        text=True,
    ).strip()


def checkout(root: Path = PACKAGE.parent) -> dict:
    unknown = {"head": None, "dirty": None}
    if not (root / ".git").exists():
        return unknown
    try:
        head = git(root, "rev-parse", "--verify", "HEAD")
        dirty = bool(git(root, "status", "--porcelain", "--ignore-submodules=all"))
        if REVISION.fullmatch(head) and head == git(root, "rev-parse", "--verify", "HEAD"):
            return {"head": head, "dirty": dirty}
    except (OSError, UnicodeError, subprocess.SubprocessError):
        pass
    return unknown


def fingerprint(package: Path) -> str | None:
    """Distinguish source exports, old copies and local edits without relying on Git."""
    digest = hashlib.sha256()
    try:
        files = sorted(
            p for p in package.rglob("*")
            if p.suffix in {".py", ".json", ".toml", ".md", ".txt", ".yaml", ".yml"}
            and p.is_file()
        )
        if package / "__init__.py" not in files:
            return None
        for path in files:
            name = path.relative_to(package).as_posix().encode()
            digest.update(len(name).to_bytes(4, "big") + name)
            with path.open("rb") as stream:
                file_digest = hashlib.sha256()
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    file_digest.update(block)
            digest.update(file_digest.digest())
    except OSError:
        return None
    return digest.hexdigest()


def identify() -> dict:
    source = checkout()
    return {
        "version": __version__,
        "commit": BUILD_COMMIT or source["head"],
        "channel": BUILD_CHANNEL if BUILD_COMMIT else ("checkout" if source["head"] else "local"),
        "dirty": False if BUILD_COMMIT else source["dirty"],
        "fingerprint": fingerprint(PACKAGE),
    }


# Captured when diagnostics are loaded. Updating an editable checkout later
# must not make an already running process claim to be the new build.
STARTED_BUILD = identify()
