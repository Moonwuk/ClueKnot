"""Owner-only, fixed SQLite checks and cursor pages of closed metadata."""

from __future__ import annotations

import re
import sqlite3
import time
from pathlib import Path

from ..journal_check import check_location, journal_reader
from .ledger import ref, stamp, status

PAGE = 200
# Never read text columns for the index, including names and bookmark IDs.
_INDEX = {
    "notes": (
        "M",
        """id,created_at,CASE WHEN finding_id IS NOT NULL OR source IN
            ('memory_add','memory_lesson') THEN 'untrusted' ELSE trust END FROM mem.memory""",
    ),
    "entities": ("E", "id,created_at,trust FROM mem.entities"),
    "records": ("R", "id,created_at,outcome FROM main.findings"),
    "marks": ("B", "rowid,created_at,status FROM mem.observation_flags"),
}


def _deadline(db: sqlite3.Connection) -> None:
    end = time.monotonic() + 4
    db.set_progress_handler(lambda: int(time.monotonic() > end), 2000)


def diagnose(root: Path, *, restored: bool = False) -> dict:
    """A restored copy is a fresh server-created directory, never a request path."""
    if not restored:
        check_location(str(root))
    results: dict[str, dict] = {}
    try:
        with journal_reader(root, preserve_idle=True) as db:
            _deadline(db)
            for schema, name in (("main", "findings"), ("mem", "memory")):
                ok = db.execute(f"PRAGMA {schema}.quick_check(1)").fetchone() == ("ok",)
                count = db.execute(f"PRAGMA {schema}.page_count").fetchone()[0]
                size = db.execute(f"PRAGMA {schema}.page_size").fetchone()[0]
                results[name] = {"ok": ok, "bytes": count * size}
            counts = {
                k: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                for k, table in (
                    ("records", "main.findings"),
                    ("notes", "mem.memory"),
                    ("entities", "mem.entities"),
                    ("marks", "mem.observation_flags"),
                    ("relations", "mem.relations"),
                )
            }
    except (ValueError, OSError, sqlite3.Error, TypeError, OverflowError):
        return {"ok": False, "status": "unavailable"}
    ok = all(r["ok"] for r in results.values())
    return {"ok": ok, "status": "checked", "files": results, "counts": counts}


def page(root: Path, data: dict) -> dict:
    if set(data) != {"section", "before"}:
        raise ValueError
    section, cursor = data["section"], data["before"]
    if not isinstance(section, str) or section not in _INDEX or not isinstance(cursor, str):
        raise ValueError
    if cursor and (
        not re.fullmatch(r"-?[0-9]{1,19}", cursor) or not -(2**63) <= int(cursor) < 2**63
    ):
        raise ValueError
    check_location(str(root))
    prefix, fields = _INDEX[section]
    where = " WHERE rowid < ?" if cursor else ""
    args = (int(cursor), PAGE + 1) if cursor else (PAGE + 1,)
    with journal_reader(root, preserve_idle=True) as db:
        _deadline(db)
        rows = db.execute(
            f"SELECT rowid,{fields}{where} ORDER BY rowid DESC LIMIT ?", args
        ).fetchall()
    return {
        "section": section,
        "rows": [[ref(prefix, i), stamp(at), status(value)] for _, i, at, value in rows[:PAGE]],
        "next": str(rows[PAGE - 1][0]) if len(rows) > PAGE else "",
    }
