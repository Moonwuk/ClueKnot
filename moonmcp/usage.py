"""Opt-in local daily MCP counters. Never accept request or response bodies."""

from __future__ import annotations

import logging
import os
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from .persistence import check_journal_root
from .registry import JOURNAL_POLICIES, POLICIES

# Historical counters remain visible when an operator disables optional tools.
_RECORDED_NAMES = set(POLICIES) | {item.name for item in JOURNAL_POLICIES} | {"other"}


def record(tool: str, ok: bool, started: float, *, directory: Path | None = None) -> None:
    """Use a bound journal when supplied, with no fallback if its checks fail."""
    if os.getenv("MOONMCP_USAGE") != "1":
        return
    root = str(directory) if directory is not None else os.getenv("MOONMCP_STATE_DIR", "")
    if not os.path.isabs(root):
        return
    try:
        from .journal_check import check_location

        check_location(root)
        check_journal_root(root)
        path = Path(root) / "usage.db"
        if not path.exists():
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(fd)
        day = datetime.now(timezone.utc).date().isoformat()
        ms = max(0, round((time.monotonic() - started) * 1000))
        with closing(sqlite3.connect(path, timeout=0.15)) as db, db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("""CREATE TABLE IF NOT EXISTS usage(
                day TEXT, tool TEXT, calls INTEGER, errors INTEGER, elapsed_ms INTEGER,
                PRIMARY KEY(day,tool))""")
            db.execute(
                """INSERT INTO usage VALUES(?,?,1,?,?)
                ON CONFLICT(day,tool) DO UPDATE SET calls=calls+1, errors=errors+excluded.errors,
                elapsed_ms=elapsed_ms+excluded.elapsed_ms""",
                (day, tool if tool in POLICIES else "other", int(not ok), ms),
            )
    except (OSError, sqlite3.Error, ValueError):
        logging.getLogger("moonmcp").warning("Local usage counter unavailable")


def totals(root: Path) -> list[dict]:
    check_journal_root(str(root))
    path = root / "usage.db"
    if not path.exists():
        return []
    with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        rows = db.execute("""SELECT tool, SUM(calls), SUM(errors), SUM(elapsed_ms)
                            FROM usage GROUP BY tool ORDER BY SUM(calls) DESC,tool""")
        return [
            dict(tool=tool, calls=calls, errors=errors, elapsed_ms=ms)
            for tool, calls, errors, ms in rows
            if tool in _RECORDED_NAMES
        ]
