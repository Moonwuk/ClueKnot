"""Operator-owned batches over explicitly selected Markdown files only."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import stat
import subprocess
import sys
import time
import uuid
from contextlib import closing, contextmanager
from pathlib import Path

from . import check_status, note_sources, persistence
from .journal_check import check_location
from .journal_checks import NOTE_FIELDS as FIELDS

LIMIT = 262144
_MAX_BATCH = 64
_WORKER = Path(__file__).with_name("_note_worker.py").resolve()


def _calculate(kind: str, data: bytes, timeout: float) -> dict:
    if kind not in FIELDS or len(data) > LIMIT or timeout <= 0:
        raise ValueError("invalid input")
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-B", str(_WORKER), kind],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={},
        cwd=os.path.abspath(os.sep),
        close_fds=True,
        timeout=min(timeout, 3.0),
    )
    if proc.returncode or len(proc.stdout) > 256:
        raise ValueError("isolated worker failed")
    result = json.loads(proc.stdout)
    if (
        type(result) is not dict
        or set(result) != set(FIELDS[kind])
        or any(type(n) is not int or not 0 <= n <= LIMIT for n in result.values())
    ):
        raise ValueError("invalid counters")
    return result


def _source() -> Path:
    folder = note_sources.configured_root()
    if folder is None:
        raise ValueError("explicit note root required")
    persistence.check_directory_path(str(folder))
    return folder.resolve(strict=True)


def _read(folder: Path, name: str) -> tuple[bytes, str]:
    if not note_sources.valid_name(name) or (folder / name).lstat().st_nlink != 1:
        raise ValueError("invalid note")
    raw, _ = note_sources.read_note(folder, Path(name), LIMIT)
    if b"\0" in raw:
        raise ValueError("binary note")
    raw.decode("utf-8")
    return raw, hashlib.sha256(raw).hexdigest()


def _open(root: Path) -> sqlite3.Connection:
    if not root.is_absolute():
        raise ValueError("explicit state directory required")
    check_location(str(root))
    persistence.check_directory_path(str(root))
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    persistence.check_journal_root(str(root))
    file = root / "note-jobs.db"
    with persistence.path_lock(file):
        for suffix in ("", "-journal", "-wal", "-shm"):
            try:
                info = (root / (file.name + suffix)).lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077:
                raise ValueError("private database required")
        if not file.exists():
            os.close(os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        db = sqlite3.connect(file, timeout=3)
        db.row_factory = sqlite3.Row
        db.executescript("""
            PRAGMA trusted_schema=OFF;
            CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, kind TEXT, state TEXT, manifest TEXT, seconds INTEGER,
                deadline REAL, done INTEGER DEFAULT 0, totals TEXT, revision INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY, at INTEGER, id TEXT, action TEXT
            );
            CREATE TABLE IF NOT EXISTS control (singleton INTEGER PRIMARY KEY, halted INTEGER);
            INSERT OR IGNORE INTO control VALUES(1,0);
        """)
        return db


def _event(db, action, job=None):
    db.execute("INSERT INTO events(at,id,action) VALUES(?,?,?)", (int(time.time()), job, action))


def _transition(db, job, state, action):
    db.execute("UPDATE jobs SET state=?,revision=revision+1 WHERE id=?", (state, job))
    _event(db, action, job)


@contextmanager
def _transaction(db):
    with db:
        db.execute("BEGIN IMMEDIATE")
        for row in db.execute(
            "SELECT id FROM jobs WHERE state IN ('ready','running','paused') AND deadline<=?",
            (time.time(),),
        ).fetchall():
            _transition(db, row["id"], "expired", "expired")
        yield bool(db.execute("SELECT halted FROM control").fetchone()[0])


def _public(row):
    total = len(json.loads(row["manifest"])["files"])
    return {
        "id": row["id"],
        "kind": row["kind"],
        "state": row["state"],
        "documents": total,
        "check": check_status.note_batch(row["state"], row["done"], total),
        "done": row["done"],
        "seconds": row["seconds"],
        "deadline": row["deadline"],
        "counts": json.loads(row["totals"]),
    }


def plan(db, kind: str, files: list[str], seconds: int) -> dict:
    if (
        kind not in FIELDS
        or not 1 <= seconds <= 3600
        or not 1 <= len(files) <= _MAX_BATCH
        or len(set(files)) != len(files)
    ):
        raise ValueError("invalid batch")
    folder = _source()
    manifest = {"root": str(folder), "files": [(n, _read(folder, n)[1]) for n in files]}
    job = uuid.uuid4().hex
    with _transaction(db) as halted:
        if halted:
            raise ValueError("halted")
        db.execute(
            "INSERT INTO jobs(id,kind,state,manifest,seconds,totals) VALUES(?,?,'pending',?,?,?)",
            (job, kind, json.dumps(manifest), seconds, json.dumps(dict.fromkeys(FIELDS[kind], 0))),
        )
        _event(db, "planned", job)
        return _public(db.execute("SELECT * FROM jobs WHERE id=?", (job,)).fetchone())


def control(db, action: str, job: str | None = None) -> dict:
    with _transaction(db) as halted:
        if action == "events":
            events = db.execute("SELECT * FROM events ORDER BY seq DESC LIMIT 201").fetchall()
            return {
                "events": [dict(row) for row in reversed(events[:200])],
                "check": check_status.window(len(events), limited=len(events) > 200),
            }
        if action in ("stop-all", "unlock"):
            halted = action == "stop-all"
            db.execute("UPDATE control SET halted=?", (halted,))
            if halted:
                for row in db.execute(
                    "SELECT id FROM jobs WHERE state IN ('pending','ready','paused','running')"
                ).fetchall():
                    _transition(db, row["id"], "stopped", "emergency_stop")
            _event(db, action)
            return {"halted": halted}
        if action == "status" and not job:
            jobs = db.execute("SELECT * FROM jobs ORDER BY rowid DESC LIMIT 101").fetchall()
            visible = [_public(row) for row in jobs[:100]]
            return {
                "halted": halted,
                "jobs": visible,
                "check": check_status.batches(visible, limited=len(jobs) > 100),
            }
        row = db.execute("SELECT * FROM jobs WHERE id=?", (job,)).fetchone()
        if not row:
            raise ValueError("unknown job")
        if action == "status":
            return _public(row)
        allowed = {
            "approve": (("pending",), "ready"),
            "pause": (("ready", "running"), "paused"),
            "resume": (("paused",), "ready"),
            "stop": (("pending", "ready", "running", "paused"), "stopped"),
        }
        if halted or action not in allowed or row["state"] not in allowed[action][0]:
            raise ValueError("transition not allowed")
        if action == "approve":
            db.execute("UPDATE jobs SET deadline=? WHERE id=?", (time.time() + row["seconds"], job))
        _transition(db, job, allowed[action][1], action)
        return _public(db.execute("SELECT * FROM jobs WHERE id=?", (job,)).fetchone())


def _step(db) -> bool:
    with _transaction(db) as halted:
        if halted:
            return False
        row = db.execute("SELECT * FROM jobs WHERE state='ready' ORDER BY rowid LIMIT 1").fetchone()
        if not row:
            return False
        job = row["id"]
        _transition(db, job, "running", "started")

    # Read a single pinned note outside the transaction so the owner can pause or stop.
    manifest = json.loads(row["manifest"])
    name, expected = manifest["files"][row["done"]]
    result = None
    failure = "source_changed"
    try:
        folder = _source()
        if str(folder) == manifest["root"]:
            raw, actual = _read(folder, name)
            if actual == expected:
                failure = "worker_unavailable"
                result = _calculate(row["kind"], raw, row["deadline"] - time.time())
    except subprocess.TimeoutExpired:
        failure = "worker_timeout"
    except (ValueError, OSError, RuntimeError):
        pass
    with _transaction(db):
        changed = db.execute("SELECT revision FROM jobs WHERE id=?", (job,)).fetchone()
        if changed[0] != row["revision"] + 1:
            # Even pause followed immediately by resume invalidates in-flight output.
            _event(db, "discarded", job)
        elif result is None:
            _transition(db, job, "failed", failure)
        else:
            totals = json.loads(row["totals"])
            for key, n in result.items():
                totals[key] += n
            db.execute("UPDATE jobs SET done=done+1,totals=? WHERE id=?", (json.dumps(totals), job))
            done = row["done"] + 1 == len(manifest["files"])
            _transition(
                db, job, "completed" if done else "ready", "completed" if done else "checkpoint"
            )
    return True


def work(db, root: Path, once: bool = False) -> dict:
    with persistence.path_lock(root / "note-worker"):
        since = db.execute("SELECT coalesce(max(seq), 0) FROM events").fetchone()[0]
        # A previous owner of this exclusive lock exited without a checkpoint.
        with _transaction(db):
            for row in db.execute("SELECT id FROM jobs WHERE state='running'").fetchall():
                _transition(db, row["id"], "ready", "recovered")
        while _step(db):
            if once:
                break
        result = control(db, "status")
        result["failures"] = db.execute(
            """SELECT count(*) FROM events WHERE seq > ?
               AND action IN ('expired','worker_timeout','worker_unavailable','source_changed')""",
            (since,),
        ).fetchone()[0]
        return result


def main() -> int:
    from .owner_config import run_configured

    return run_configured(_main)


def _main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    batch = actions.add_parser("plan", help="pin Markdown files in MOONMCP_NOTES_DIR")
    batch.add_argument("kind", choices=list(FIELDS))
    batch.add_argument("files", nargs="+")
    batch.add_argument("--seconds", type=int, default=300)
    for command in ("approve", "pause", "resume", "stop"):
        actions.add_parser(command).add_argument("job")
    actions.add_parser("status").add_argument("job", nargs="?")
    for command in ("stop-all", "unlock", "events"):
        actions.add_parser(command)
    actions.add_parser("work").add_argument("--once", action="store_true")
    publish = actions.add_parser("publish", help="serve counts for a completed batch locally")
    publish.add_argument("job")
    args = parser.parse_args()
    root = Path(os.getenv("MOONMCP_STATE_DIR", ""))
    try:
        with closing(_open(root)) as db:
            if args.action == "plan":
                result = plan(db, args.kind, args.files, args.seconds)
            elif args.action == "work":
                result = work(db, root, args.once)
            elif args.action == "publish":
                result = control(db, "status", args.job)
                if result["state"] != "completed":
                    raise ValueError("unfinished batch")
            else:
                result = control(db, args.action, getattr(args, "job", None))
        if args.action == "publish":
            from .reader_federation import publish_counts

            publish_counts(result["kind"], {"documents": result["documents"], **result["counts"]})
            return 0
        print(json.dumps(result))
        if args.action == "work" and (result["halted"] or result["failures"]):
            return 2
        return 0
    except (ValueError, OSError, RuntimeError, sqlite3.Error):
        print('{"error":"invalid_action_or_state"}')
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
