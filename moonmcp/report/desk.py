"""Local editorial review of saved reports. No remote actions or MCP approval tool."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from contextlib import closing
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError

from ..catalog import select_profile
from ..findings import FindingsStore
from ..flags import FlagStore
from ..journal_check import check_location
from .editorial import Decision, Platform, decide, finding_view, history, record_platform
from .privacy import export_copy
from .review import fingerprint


def _positive_id(value: int) -> bool:
    return type(value) is int and 0 < value < 2**63


def _configure_readers(flags: FlagStore) -> None:
    """Respect the server's environment restrictions on local sources."""
    def entries(name: str) -> list[str]:
        return os.getenv(name, "").replace("\n", ",").replace(" ", ",").split(",")

    readers = select_profile({"report_reference", "search_knowledge_base"},
                             profile=os.getenv("MOONMCP_PROFILE"),
                             expose=entries("MOONMCP_EXPOSE_TOOLS"),
                             hide=entries("MOONMCP_HIDE_TOOLS"))
    flags.references_enabled = lambda: "report_reference" in readers
    flags.notes_enabled = lambda: "search_knowledge_base" in readers


def historical_review(store: FindingsStore, finding_id: int, *, action: str = "show",
                      snapshot: str = "", form: dict | None = None,
                      before_id: int | None = None) -> dict:
    """An archival opinion cannot approve an export or assert run ownership."""
    if action not in {"show", "history", "decide"} or not _positive_id(finding_id):
        raise ValueError("invalid historical review action")
    if before_id is not None and (action != "history" or not _positive_id(before_id)):
        raise ValueError("invalid history cursor")
    with store.review_transaction(write=action == "decide") as db:
        item = store.get(finding_id)
        if not item or item.run_id:
            raise ValueError("historical review requires a record without a run")
        rows = db.execute("""SELECT id,recorded_at,basis,notes FROM historical_reviews
            WHERE finding_id=? AND id<? ORDER BY id DESC LIMIT 11""",
            (finding_id, before_id or 2**63 - 1)).fetchall()
        if action == "history":
            return {"historical": True, "reviews": [
                dict(review_id=r[0], recorded_at=r[1], basis=r[2], **json.loads(r[3]))
                for r in rows[:10]], "next_before_id": rows[9][0] if len(rows) > 10 else None}
        decision_id = db.execute("SELECT MAX(id) FROM finding_decisions WHERE finding_id=?",
                                 (finding_id,)).fetchone()[0]
        basis = fingerprint(["historical-v1", asdict(item), decision_id])
        version = fingerprint([basis, rows[0][0] if rows else None])
        if action == "show":
            verdict = "pending"
            if rows:
                verdict = json.loads(rows[0][3])["verdict"] if rows[0][2] == basis else "stale"
            return {"historical": True, "approved": False, "snapshot": version, "verdict": verdict,
                    "record": export_copy(asdict(item)), "trust": "untrusted"}
        if snapshot != version:
            raise ValueError("stale snapshot, read the record again")
        decision = Decision.model_validate(form)
        notes = decision.model_dump_json()
        if rows and (rows[0][2], rows[0][3]) == (basis, notes):
            rid = rows[0][0]
        else:
            rid = db.execute("""INSERT INTO historical_reviews(finding_id,basis,notes,recorded_at)
                              VALUES(?,?,?,?)""",
                             (finding_id, basis, notes, datetime.now(timezone.utc).isoformat())).lastrowid
        return {"historical": True, "review_id": rid, "verdict": decision.verdict, "approved": False}


def review_record(store: FindingsStore, flags: FlagStore, project: str, run_id: str,
                  finding_id: int, *, action: str = "show", snapshot: str = "",
                  form: dict | None = None, review_id: int | None = None,
                  before_id: int | None = None, note_ids: list[int] | None = None) -> dict:
    """Check the selected version again under the findings write lock."""
    project = project.strip()
    if not project or not run_id.strip() or not _positive_id(finding_id):
        raise ValueError("project, run and positive finding ID required")
    if before_id is not None and (not _positive_id(before_id) or action != "history"):
        raise ValueError("invalid history cursor")
    if (action == "platform") != (review_id is not None):
        raise ValueError("provide a review ID for platform events only")
    if note_ids is not None and (action not in {"show", "decide"} or len(note_ids) > 32
                                 or not all(_positive_id(i) for i in note_ids)):
        raise ValueError("use up to 32 note IDs with show or decide")
    if action == "bind" and note_ids is None:
        item = store.get(finding_id)
        if not item or item.run_id != run_id:
            raise ValueError("record unavailable for this run")
        flags.bind_inferred(run_id, project)
        return {"project_scope": "bound"}
    if action not in {"show", "history", "decide", "platform"}:
        raise ValueError("unknown review action")
    item = store.get(finding_id)
    if not item or item.run_id != run_id or flags.project_scope(run_id, project) != "bound":
        raise ValueError("record unavailable for this bound project and run")
    if action == "history":
        with store.review_transaction() as db:
            return history(db, project, finding_id, before_id)
    writing = action in {"decide", "platform"}
    with flags.source_view(project, run_id), store.review_transaction(write=writing) as db:
        data = finding_view(store, flags, run_id=run_id, project=project, local=True,
                            citations={finding_id: note_ids} if note_ids is not None else None)
        row = next((r for r in data["findings"] if r["id"] == finding_id), None)
        if row is None:
            raise ValueError("record unavailable")
        if action == "show":
            peers = [{"id": other["id"], "outcome": other["outcome"]}
                     for other in data["findings"] if other["_group"] == row["_group"]]
            return {"snapshot": row["_snapshot"], "group": peers, "note_versions": row["_note_versions"],
                    "record": export_copy({k: v for k, v in row.items() if not k.startswith("_")}),
                    "trust": "untrusted"}
        if snapshot != row["_snapshot"]:
            raise ValueError("stale snapshot, read the record again")
        if action == "decide":
            if any(value is None for value in row["_note_versions"].values()):
                raise ValueError("unavailable citation, inspect the selected notes")
            decision = Decision.model_validate(form)
            rid = decide(db, project, row, decision)
            return {"review_id": rid, "verdict": decision.verdict}
        if review_id is None or not _positive_id(review_id):
            raise ValueError("invalid review ID")
        event = Platform.model_validate(form)
        record_platform(db, project, row, review_id, event)
        return {"review_id": review_id, "status": event.status}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["show", "decide", "history", "platform", "bind"])
    parser.add_argument("--project", default="")
    parser.add_argument("--run", default="")
    parser.add_argument("--historical", action="store_true", help="Standalone records only")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--note-id", type=int, action="append", help="Cite a marked note (repeatable)")
    group.add_argument("--clear-notes", action="store_true", help="Explicitly remove all citations")
    parser.add_argument("--id", type=int, required=True, help="Local finding ID")
    parser.add_argument("--before-id", type=int, help="Next history cursor")
    parser.add_argument("--review-id", type=int, help="Review associated with a platform event")
    parser.add_argument("--snapshot", default="", help="Current version from show, required for writes")
    args = parser.parse_args()
    notes = [] if args.clear_notes else args.note_id
    if args.historical and (args.run or args.project or args.review_id is not None or notes is not None):
        parser.error("historical records have no run, project, citations or platform events")
    state = Path(os.getenv("MOONMCP_STATE_DIR", ""))
    try:
        check_location(str(state))
    except ValueError as exc:
        parser.error(str(exc))
    paths = [state / n for n in ("findings.db", "memory.db")]
    if args.historical:
        paths = paths[:1]
    if not state.is_absolute() or any(p.is_symlink() or not p.is_file() for p in paths):
        parser.error("set MOONMCP_STATE_DIR to the existing journal directory")
    form = None
    if args.action in {"decide", "platform"}:
        if not args.snapshot:
            parser.error("read the record with show and supply --snapshot")
        try:
            raw = sys.stdin.read(100_001)
            if len(raw) > 100_000:
                parser.error("form too large")
            form = json.loads(raw)
        except (ValueError, RecursionError):
            parser.error("expected a single JSON form on stdin")
    try:
        with closing(FindingsStore(db_path=str(paths[0]))) as store:
            if args.historical:
                result = historical_review(store, args.id, action=args.action, snapshot=args.snapshot,
                                           form=form, before_id=args.before_id)
            else:
                with closing(FlagStore(str(paths[1]))) as flags:
                    _configure_readers(flags)
                    result = review_record(store, flags, args.project, args.run, args.id,
                                           action=args.action, snapshot=args.snapshot, form=form,
                                           review_id=args.review_id, before_id=args.before_id, note_ids=notes)
    except ValidationError:
        # Never echo reviewer text, even when validation fails.
        parser.error("invalid review fields, see docs/REPORT_REVIEW.md")
    except (OSError, sqlite3.Error):
        parser.error("journal unavailable")
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
