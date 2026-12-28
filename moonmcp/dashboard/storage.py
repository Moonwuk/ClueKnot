"""Fixed-path token totals and opt-in cold backups. Browser paths are never used."""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import stat
from datetime import date, datetime, timezone
from pathlib import Path

from .. import persistence, safeguard
from .. import usage as counters
from . import health

MAX_BYTES = 2 * 1024 * 1024
ARCHIVE = re.compile(r"copy-[0-9]{8}-[0-9]{6}-[0-9a-f]{8}")


def distinct_keys(pairs: list[tuple]) -> dict:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError
    return data


def usage(path: Path | None) -> dict:
    """One aggregate per UTC day. No messages, user identity or provider keys."""
    if path is None:
        return {"coverage": "unavailable", "reason": "unset", "rows": []}
    try:
        persistence.check_directory_path(str(path.parent))
        info = path.lstat()
        persistence.check_owner(info)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_size > MAX_BYTES
            or not path.is_absolute()
        ):
            raise ValueError
        with os.fdopen(
            os.open(
                path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            ),
            "rb",
        ) as stream:
            raw = stream.read(MAX_BYTES + 1)
            if not os.path.samestat(info, os.fstat(stream.fileno())) or len(raw) != info.st_size:
                raise ValueError
        rows = json.loads(raw.decode("utf-8"), object_pairs_hook=distinct_keys)
        if not isinstance(rows, list) or len(rows) > 4000:
            raise ValueError
        days: set[str] = set()
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"day", "input", "output"}:
                raise ValueError
            day = row["day"]
            if day in days or day != date.fromisoformat(day).isoformat():
                raise ValueError
            if any(
                type(row[k]) is not int or not 0 <= row[k] <= 10**12 for k in ("input", "output")
            ):
                raise ValueError
            days.add(day)
        return {
            "coverage": "complete" if rows else "empty",
            "rows": sorted(rows, key=lambda r: r["day"]),
        }
    except (OSError, ValueError, RecursionError, TypeError, OverflowError):
        return {"coverage": "unavailable", "reason": "invalid", "rows": []}


def usage_counts(root: Path) -> dict:
    """Daily totals are a different population from imported trace events."""
    try:
        if not (root / "usage.db").is_file():
            return {"status": "unavailable", "rows": []}
        rows = counters.totals(root)
        for row in rows:
            if (
                not all(
                    type(row[k]) is int and 0 <= row[k] < 2**53
                    for k in ("calls", "errors", "elapsed_ms")
                )
                or row["calls"] < row["errors"]
            ):
                raise ValueError
        return {"status": "available" if rows else "empty", "rows": rows}
    except (ValueError, TypeError, OverflowError, OSError, sqlite3.Error):
        return {"status": "unavailable", "rows": []}


class Archives:
    """Each backup covers one entire journal. Restores never replace live files."""

    def __init__(self, root: Path, folder: Path | None):
        self.root = root
        self.folder = folder

    def _checked_dir(self) -> Path:
        folder = self.folder
        if folder is None or os.name != "posix" or not folder.is_absolute():
            raise ValueError
        if ".." in folder.parts or ".." in self.root.parts or not self.root.is_absolute():
            raise ValueError
        if folder.is_relative_to(self.root) or self.root.is_relative_to(folder):
            raise ValueError
        persistence.check_directory_path(str(folder))
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError
        persistence.check_owner(info, private=True)
        return folder

    def inventory(self) -> dict:
        if self.folder is None:
            return {"status": "disabled", "copies": []}
        try:
            files = [
                p.name
                for p in self._checked_dir().iterdir()
                if ARCHIVE.fullmatch(p.name)
                and not p.is_symlink()
                and p.is_dir()
                and not os.path.lexists(p / ".moonmcp-incomplete")
            ]
            return {
                "status": "ready",
                "copies": sorted(files, reverse=True)[:100],
                "total": len(files),
            }
        except (ValueError, OSError):
            return {"status": "unavailable", "copies": []}

    def action(self, operation: str, data: dict) -> dict:
        folder = self._checked_dir()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(4)
        if operation == "backup" and set(data) == {"closed"} and data["closed"] is True:
            name = "copy-" + stamp
            return {"name": name, **safeguard.copy_journal(self.root, folder / name)}
        if set(data) != {"copy", "pin"} or not ARCHIVE.fullmatch(data["copy"]):
            raise ValueError
        if not re.fullmatch("[0-9a-f]{64}", data["pin"]):
            raise ValueError
        source = folder / data["copy"]
        if operation == "verify":
            return safeguard.verify(source, data["pin"])
        if operation != "restore":
            raise ValueError
        name = "restored-" + stamp
        result = safeguard.copy_journal(source, folder / name, restore_pin=data["pin"])
        return {"name": name, **result, "readback": health.diagnose(folder / name, restored=True)}
