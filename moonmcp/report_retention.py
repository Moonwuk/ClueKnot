"""Owner-operated retention for generated reports and daily usage buckets only."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .journal_check import check_location
from .persistence import check_journal_root

EXTENSIONS = {"json": "json", "html": "html", "prometheus": "prom", "otlp": "otlp", "junit": "xml"}


def folder(root: Path) -> Path:
    check_location(str(root))
    check_journal_root(str(root))
    dest = root / "journal-reports"
    if dest.is_symlink() or (dest.exists() and (not dest.is_dir() or dest.stat().st_mode & 0o077)):
        raise ValueError("unsafe report location")
    return dest


def save(root: Path, kind: str, data: str) -> str:
    dest = folder(root)
    dest.mkdir(exist_ok=True, mode=0o700)
    path = dest / ("snapshot-" + uuid.uuid4().hex + "." + EXTENSIONS[kind])
    with os.fdopen(
        os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w", encoding="utf-8"
    ) as out:
        out.write(data)
    return path.name


def expire(root: Path, days: int, confirm: str | None = None) -> dict:
    if not 1 <= days <= 3650 or not root.is_absolute():
        raise ValueError("invalid expiry")
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    dest = folder(root)
    files = []
    for path in sorted(dest.iterdir()) if dest.exists() else []:
        if not re.fullmatch(r"snapshot-[0-9a-f]{32}\.(json|html|prom|otlp|xml)", path.name):
            continue
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("unexpected report alias")
        if st.st_mtime < cutoff.timestamp():
            files.append((path.name, st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size))
    counters = root / "usage.db"
    db_uri = (
        counters.as_uri() + ("?mode=ro" if confirm is None else "?mode=rw")
        if counters.exists()
        else ":memory:"
    )
    with closing(sqlite3.connect(db_uri, uri=True)) as db, db:
        db.execute("PRAGMA trusted_schema=OFF")
        rows = []
        if db_uri != ":memory:":
            db.execute("BEGIN" if confirm is None else "BEGIN IMMEDIATE")
            rows = db.execute(
                "SELECT * FROM usage WHERE day < ? ORDER BY day,tool", (cutoff.date().isoformat(),)
            ).fetchall()
        basis = [str(root), cutoff.isoformat(), files, rows]
        digest = hashlib.sha256(json.dumps(basis).encode()).hexdigest()
        if confirm is not None:
            if not hmac.compare_digest(confirm.encode(), digest.encode()):
                raise ValueError("expired retention plan")
            for name, *_ in files:
                (dest / name).unlink()
            if rows:
                db.execute("DELETE FROM usage WHERE day < ?", (cutoff.date().isoformat(),))
        return {
            "reports": len(files),
            "usage_rows": len(rows),
            "before": cutoff.date().isoformat(),
            "applied": confirm is not None,
            "plan": digest,
        }
