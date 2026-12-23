"""Local diagnostics for existing journals and anonymized client event exports."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from collections.abc import Iterator
from contextlib import closing, contextmanager
from importlib import metadata
from pathlib import Path
from typing import Any

from . import __version__, check_status
from .build_identity import STARTED_BUILD
from .build_identity import checkout as checkout


def state_info(path: str) -> dict:
    if not path or path == ":memory:":
        return {"persistent": False, "location_id": None}
    location = os.path.normcase(os.path.realpath(path))
    return {
        "persistent": True,
        "location_id": hashlib.sha256(os.fsencode(location)).hexdigest()[:24],
    }


def runtime(path: str) -> dict:
    """Compare code and distribution versions without revealing installation paths."""
    try:
        version = metadata.version("moonmcp")
    except metadata.PackageNotFoundError:
        version = None
    return {
        "code_version": __version__,
        "build": STARTED_BUILD.copy(),
        "package_version": version,
        "versions_match": None if version is None else version == __version__,
        "state": state_info(path),
    }


def check_location(path: str) -> None:
    """Optional operator pin. Never fall back to another state directory."""
    expected = os.getenv("MOONMCP_EXPECTED_LOCATION_ID")
    if expected is None:
        return
    folder = Path(path)
    if (
        not folder.is_absolute()
        or state_info(path)["location_id"] != expected
        or folder.is_symlink()
        or any(
            p.is_symlink() or not p.is_file()
            for p in (folder / "findings.db", folder / "memory.db")
        )
    ):
        raise ValueError("Expected an existing journal at the configured location")


def _idle_database(path: Path) -> tuple[int, ...] | None:
    """Identify a quiescent file without opening a SQLite connection."""
    info = path.lstat()
    if any(os.path.lexists(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")):
        return None
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def journal_reader(folder: Path, *, preserve_idle: bool = False) -> Iterator[sqlite3.Connection]:
    """Never initialize stores or replay pending writes."""
    from .persistence import check_journal_root

    check_journal_root(str(folder))
    files = [folder / name for name in ("findings.db", "memory.db")]
    if (
        not folder.is_absolute()
        or folder.is_symlink()
        or any(p.is_symlink() or not p.is_file() for p in files)
    ):
        raise ValueError("unavailable journal")
    # Even a read-only WAL connection can leave -wal/-shm files behind, preventing
    # a subsequent cold copy. Only skip WAL handling for an idle file. Discard
    # the projection if a writer appears or replaces that file during the read.
    idle = {p: _idle_database(p) for p in files} if preserve_idle else {}

    def uri(path: Path) -> str:
        suffix = "&immutable=1" if idle.get(path) is not None else ""
        return path.as_uri() + "?mode=ro" + suffix

    with closing(sqlite3.connect(uri(files[0]), uri=True, timeout=1)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("ATTACH DATABASE ? AS mem", (uri(files[1]),))
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")

        yield db
    for path, identity in idle.items():
        if identity is not None and _idle_database(path) != identity:
            raise ValueError("journal changed during snapshot")


def inspect_state(folder: Path) -> dict:
    """Cross-check two existing databases."""
    with journal_reader(folder) as db:

        def count(sql: str) -> int:
            return int(db.execute(sql).fetchone()[0])

        report = {
            **state_info(str(folder)),
            "standalone_findings": count("SELECT count(*) FROM main.findings WHERE run_id=''"),
            "undated_memory": count("SELECT count(*) FROM mem.memory WHERE created_at=''"),
            "pending_mirrors": count(
                "SELECT count(*) FROM main.finding_mirrors WHERE memory_id IS NULL"
            ),
            "broken_mirrors": count("""SELECT count(*) FROM main.finding_mirrors f
                LEFT JOIN main.findings x ON x.id=f.finding_id
                LEFT JOIN mem.memory m ON m.id=f.memory_id
                WHERE f.memory_id IS NOT NULL AND (x.id IS NULL OR m.finding_id IS NOT f.finding_id
                    OR m.run_id IS NOT x.run_id OR m.kind IS NOT 'finding')"""),
            "unpaired_projections": count("""SELECT count(*) FROM mem.memory m
                LEFT JOIN main.finding_mirrors f ON f.finding_id=m.finding_id
                WHERE m.finding_id IS NOT NULL AND f.memory_id IS NOT m.id"""),
            "missing_revisions": count("""SELECT count(*) FROM mem.memory m
                LEFT JOIN mem.memory_revisions r ON r.item_type='memory' AND r.item_id=m.id
                    AND r.revision=m.revision AND r.accepted=1 WHERE r.id IS NULL"""),
            "dangling_marks": count("""SELECT count(*) FROM mem.flag_marks a
                LEFT JOIN mem.observation_flags b ON b.id=a.flag_id
                LEFT JOIN mem.memory m ON m.id=CAST(substr(a.subject,8) AS INTEGER)
                    AND a.subject='memory:'||m.id
                LEFT JOIN main.findings f ON f.id=CAST(substr(a.subject,9) AS INTEGER)
                    AND a.subject='finding:'||f.id
                WHERE a.active=1 AND (b.id IS NULL OR
                    (a.subject LIKE 'memory:%' AND (m.id IS NULL OR m.run_id IS NOT b.run_id)) OR
                    (a.subject LIKE 'finding:%' AND (f.id IS NULL OR f.run_id IS NOT b.run_id)))"""),
        }

        errors = [name for name in ("broken_mirrors", "unpaired_projections",
                                   "missing_revisions", "dangling_marks") if report[name]]
        if report["pending_mirrors"]:
            report["check"] = check_status.check("partial", "pending_mirrors", *errors,
                                                 result="failed" if errors else "unknown")
        elif errors:
            report["check"] = check_status.check("complete", *errors, result="failed")
        elif count("""SELECT EXISTS(SELECT 1 FROM mem.memory) OR EXISTS(SELECT 1 FROM main.findings)
                      OR EXISTS(SELECT 1 FROM mem.observation_flags)"""):
            report["check"] = check_status.check("complete", result="passed")
        else:
            report["check"] = check_status.check("empty", "no_records")
        return report


def summarize(rows: list[dict]) -> dict:
    """Count session/call pairs. Copies are never evidence of a fresh read."""
    calls: dict[tuple[str, str], set[str]] = {}
    observations: dict[tuple[str, str], set[tuple[str, str]]] = {}
    copies = missing = repeats = 0
    for row in rows:
        key = (row.get("session_id"), row.get("call_id"))
        observation = row.get("observation")
        record = row.get("record")
        if "observation" in row or "record" in row:
            if (
                observation not in ("saved_before", "returned_after")
                or not isinstance(record, str)
                or not record.strip()
            ):
                raise ValueError("invalid observation")
        outcome = row.get("outcome")
        if outcome not in ("error", "no_error", "copy", "unknown"):
            raise ValueError("invalid outcome")
        if not all(isinstance(s, str) and s.strip() for s in key):
            missing += 1
            continue
        pair = (str(key[0]), str(key[1]))
        seen = calls.setdefault(pair, set())
        if outcome == "copy":
            copies += 1
            continue
        repeats += bool(seen)
        seen.add(outcome)
        if observation and outcome == "no_error" and isinstance(record, str):
            observations.setdefault(pair, set()).add((observation, record))
    saved: set[tuple[str, str]] = set()
    returned: set[tuple[str, str]] = set()
    for pair, events in observations.items():
        # Ambiguous duplicates and errors cannot establish new reads.
        if calls[pair] != {"no_error"} or len({e[0] for e in events}) != 1:
            continue
        for action, alias in events:
            (saved if action == "saved_before" else returned).add((pair[0], alias))
    return {
        "saved_before": len(saved),
        "returned_after": len(returned),
        "matched_after": len(saved & returned),
        "rows": len(rows),
        "pairs": len(calls),
        "missing_ids": missing,
        "copies_with_ids": copies,
        "additional_full_rows": repeats,
        "copy_only_pairs": sum(not s for s in calls.values()),
        "error_pairs": sum("error" in s for s in calls.values()),
        "no_error_only_pairs": sum(s == {"no_error"} for s in calls.values()),
        "conflicting_pairs": sum({"error", "no_error"} <= s for s in calls.values()),
        "unknown_pairs": sum("unknown" in s for s in calls.values()),
    }


def _event_check(stats: dict) -> dict:
    if not stats["rows"]:
        return check_status.check("empty", "no_rows")
    gaps = [name for name in ("missing_ids", "copy_only_pairs", "conflicting_pairs",
                              "unknown_pairs") if stats[name]]
    if stats["error_pairs"]:
        return check_status.check("partial" if gaps else "complete", "error_pairs", *gaps,
                                  result="failed")
    # An event fragment cannot prove the success of the original session.
    return check_status.check("partial" if gaps else "complete", *gaps)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--state", action="append", type=Path, help="Absolute journal folder, repeatable"
    )
    parser.add_argument("--events", action="store_true", help="Read normalized JSONL on stdin")
    args = parser.parse_args()
    result: dict[str, Any] = {
        "runtime": runtime(os.getenv("MOONMCP_STATE_DIR", "")),
        "checkout": checkout(),
    }
    if args.state:
        journals = []
        for path in args.state:
            try:
                journals.append(inspect_state(path))
            except (OSError, ValueError, sqlite3.Error):
                journals.append({"error": "unavailable_or_incompatible",
                                 "check": check_status.check("unavailable", "unavailable_or_incompatible")})
        result["journals"] = journals
        if len(journals) > 1:
            ids = {j.get("location_id") for j in journals}
            result["same_location"] = None if None in ids else len(ids) == 1
    if args.events:
        try:
            raw = sys.stdin.buffer.read(4_194_305)
            if len(raw) > 4_194_304:
                raise ValueError
            rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
            if any(
                not isinstance(row, dict)
                or set(row) - {"session_id", "call_id", "outcome", "observation", "record"}
                for row in rows
            ):
                raise ValueError
            result["events"] = summarize(rows)
            result["events"]["check"] = _event_check(result["events"])
        except (ValueError, RecursionError):
            parser.error("expected normalized JSONL up to 4 MiB")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    from .owner_config import run_configured

    raise SystemExit(run_configured(main))
