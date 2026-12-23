"""Compare selected saved record versions offline, without exporting their contents."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from pathlib import Path

from .journal_check import check_location, journal_reader, state_info
from .report.citations import note_version as resolve_note_version


def digest(rows) -> str:
    h = hashlib.sha256()
    for row in rows:
        h.update(json.dumps(row, separators=(",", ":"), allow_nan=False).encode() + b"\n")
    return h.hexdigest()


def _capture_citations(db: sqlite3.Connection, finding: int, parts: dict, context: dict) -> None:
    """Track only the latest bound review's dependencies, even without --memory-id."""
    row = db.execute(
        """SELECT r.project, f.run_id, r.note_versions FROM main.editorial_reviews r
        JOIN main.findings f ON f.id=r.finding_id
        JOIN mem.run_projects p ON p.run_id=f.run_id AND p.project=r.project
        WHERE f.id=? ORDER BY r.id DESC LIMIT 1""",
        (finding,),
    ).fetchone()
    if row is None:
        return
    project, run_id, raw = row
    if not isinstance(raw, str):
        raise ValueError("invalid citation list")
    saved = json.loads(raw)
    if not isinstance(saved, dict) or len(saved) > 32:
        raise ValueError("invalid citation list")
    if not saved:
        return
    counts = {"current": 0, "changed": 0, "unavailable": 0}
    versions = []
    for key in sorted(saved):
        if not key.isascii() or not key.isdecimal() or not 0 < int(key) < 2**63 or str(int(key)) != key:
            raise ValueError("invalid citation ID")
        version = resolve_note_version(db, project, run_id, finding, int(key), attached=True)
        versions.append((key, version))
        if version is None:
            counts["unavailable"] += 1
        elif version == saved[key]:
            counts["current"] += 1
        else:
            counts["changed"] += 1
    parts["citations"] = digest(versions)
    context["citations"] = counts


def snapshot(folder: Path, finding: int | None, memory: int | None, note: str = "") -> dict:
    if finding is None and memory is None:
        raise ValueError("select at least one saved record")
    if any(type(n) is not int or not 0 < n < 2**63 for n in (finding, memory) if n is not None):
        raise ValueError("invalid record ID")
    check_location(str(folder))
    parts: dict[str, str] = {}
    context: dict = {"finding_id": finding, "memory_id": memory, "counts": {}}
    with journal_reader(folder) as db:

        def capture(key: str, sql: str, value: int | str, *, required=False):
            rows = db.execute(sql, (value,))
            if required:
                row = rows.fetchone()
                if row is None:
                    raise ValueError("missing record")
                parts[key] = digest([row])
            else:
                context["counts"][key] = 0

                def counted():
                    for row in rows:
                        context["counts"][key] += 1
                        yield row

                parts[key] = digest(counted())

        def marks(subject: str):
            capture(
                subject.split(":")[0] + "_marks",
                """
                SELECT a.*,f.status,f.updated_at,f.fingerprint FROM mem.flag_marks a
                LEFT JOIN mem.observation_flags f ON f.id=a.flag_id
                WHERE a.subject=? ORDER BY a.flag_id""",
                subject,
            )

        if finding is not None:
            capture("finding", "SELECT * FROM main.findings WHERE id=?", finding, required=True)
            context["has_run"] = bool(
                db.execute("SELECT run_id FROM main.findings WHERE id=?", (finding,)).fetchone()[0]
            )
            marks(f"finding:{finding}")
            if context["has_run"]:
                _capture_citations(db, finding, parts, context)
            for table in ("finding_decisions", "editorial_reviews", "historical_reviews"):
                capture(
                    table, f"SELECT * FROM main.{table} WHERE finding_id=? ORDER BY id", finding
                )
            capture(
                "platform",
                """SELECT p.* FROM main.editorial_platform p
                JOIN main.editorial_reviews r ON p.review_id=r.id
                WHERE r.finding_id=? ORDER BY p.id""",
                finding,
            )
            capture("mirror", "SELECT * FROM main.finding_mirrors WHERE finding_id=?", finding)
        if memory is not None:
            capture("memory", "SELECT * FROM mem.memory WHERE id=?", memory, required=True)
            capture(
                "revisions",
                """SELECT * FROM mem.memory_revisions
                WHERE item_type='memory' AND item_id=? ORDER BY id""",
                memory,
            )
            marks(f"memory:{memory}")
            revision = db.execute(
                "SELECT revision FROM mem.memory WHERE id=?", (memory,)
            ).fetchone()[0]
            if type(revision) is not int:
                raise ValueError("invalid revision")
            context["memory_revision"] = revision
            if finding is not None:
                context["mirror_pair"] = bool(
                    db.execute(
                        """SELECT 1 FROM main.finding_mirrors m
                        JOIN main.findings f ON f.id=m.finding_id
                        JOIN mem.memory n ON n.id=m.memory_id AND n.finding_id=f.id
                        WHERE m.finding_id=? AND m.memory_id=? AND n.run_id=f.run_id
                            AND n.kind='finding'""",
                        (finding, memory),
                    ).fetchone()
                )
                context["shared_active_marks"] = db.execute(
                    """
                    SELECT count(*) FROM mem.flag_marks a JOIN mem.flag_marks b USING(flag_id)
                    JOIN mem.observation_flags f ON f.id=a.flag_id
                    WHERE a.active=1 AND b.active=1 AND a.subject=? AND b.subject=?""",
                    (f"memory:{memory}", f"finding:{finding}"),
                ).fetchone()[0]
    if note:
        from .pipeline import note_version

        version = note_version(note) if note.startswith("obsidian/") else None
        if not version:
            raise ValueError("unavailable note")
        parts["markdown"] = version
    return {
        "format": 1,
        "location_id": state_info(str(folder))["location_id"],
        "selection": digest([(finding, memory, note)]),
        "versions": parts,
        "context": context,
    }


def compare(previous: dict, current: dict) -> dict:
    if (
        not isinstance(previous, dict)
        or previous.keys() != current.keys()
        or previous["format"] != 1
    ):
        raise ValueError("invalid receipt")
    if previous["location_id"] != current["location_id"]:
        return {"status": "different_location"}
    if previous["selection"] != current["selection"]:
        return {"status": "different_selection"}
    prior = previous["versions"]
    latest = current["versions"]
    # A v1 receipt predating citation tracking cannot establish a match for cited notes.
    if not isinstance(prior, dict) or (prior.keys() ^ latest.keys()) - {"citations"}:
        raise ValueError("invalid receipt")
    changed = sorted(k for k in prior.keys() | latest.keys()
                     if k not in prior or k not in latest or prior[k] != latest[k])
    if not changed and previous["context"] != current["context"]:
        raise ValueError("inconsistent receipt")
    return {
        "status": "changed" if changed else "matches",
        "changed": changed,
        "context": current["context"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--finding-id", type=int)
    parser.add_argument("--memory-id", type=int)
    parser.add_argument("--note", default="", help="Exact Obsidian reference")
    parser.add_argument(
        "--compare", action="store_true", help="Read previous JSON receipt on stdin"
    )
    args = parser.parse_args()
    try:
        folder = Path(os.getenv("MOONMCP_STATE_DIR", "").strip())
        previous = {}
        if args.compare:
            raw = sys.stdin.buffer.read(8193)
            if len(raw) > 8192:
                raise ValueError
            previous = json.loads(raw)
            if not isinstance(previous, dict) or not isinstance(previous.get("context"), dict):
                raise ValueError
            if previous.get("location_id") != state_info(str(folder))["location_id"]:
                print(json.dumps({"status": "different_location"}))
                return 1
            if args.finding_id is None and args.memory_id is None:
                args.finding_id = previous["context"].get("finding_id")
                args.memory_id = previous["context"].get("memory_id")
        result = snapshot(folder, args.finding_id, args.memory_id, args.note)
        if args.compare:
            result = compare(previous, result)
    except (ValueError, RecursionError, sqlite3.Error, OSError):
        print(json.dumps({"status": "unavailable_or_invalid"}))
        return 2
    print(json.dumps(result, indent=2))
    return int(args.compare and result["status"] != "matches")


if __name__ == "__main__":
    from .owner_config import run_configured

    raise SystemExit(run_configured(main))
