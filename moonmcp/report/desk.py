"""Local editorial review of saved reports. No remote actions or MCP approval tool."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from pydantic import ValidationError

from ..catalog import select_profile
from ..findings import FindingsStore
from ..flags import FlagStore
from .editorial import Decision, Platform, decide, finding_view, history, record_platform
from .privacy import export_copy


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


def review_record(store: FindingsStore, flags: FlagStore, project: str, run_id: str,
                  finding_id: int, *, action: str = "show", snapshot: str = "",
                  form: dict | None = None, review_id: int | None = None,
                  before_id: int | None = None) -> dict:
    """Check the selected version again under the findings write lock."""
    project = project.strip()
    if not project or not run_id.strip() or not _positive_id(finding_id):
        raise ValueError("project, run and positive finding ID required")
    if before_id is not None and (not _positive_id(before_id) or action != "history"):
        raise ValueError("invalid history cursor")
    if (action == "platform") != (review_id is not None):
        raise ValueError("provide a review ID for platform events only")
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
        data = finding_view(store, flags, run_id=run_id, project=project, local=True)
        row = next((r for r in data["findings"] if r["id"] == finding_id), None)
        if row is None:
            raise ValueError("record unavailable")
        if action == "show":
            peers = [{"id": other["id"], "outcome": other["outcome"]}
                     for other in data["findings"] if other["_group"] == row["_group"]]
            return {"snapshot": row["_snapshot"], "group": peers,
                    "record": export_copy({k: v for k, v in row.items() if not k.startswith("_")}),
                    "trust": "untrusted"}
        if snapshot != row["_snapshot"]:
            raise ValueError("stale snapshot, read the record again")
        if action == "decide":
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
    parser.add_argument("action", choices=["show", "decide", "history", "platform"])
    parser.add_argument("--project", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--id", type=int, required=True, help="Local finding ID")
    parser.add_argument("--before-id", type=int, help="Next history cursor")
    parser.add_argument("--review-id", type=int, help="Review associated with a platform event")
    parser.add_argument("--snapshot", default="", help="Current version from show, required for writes")
    args = parser.parse_args()
    state = Path(os.getenv("MOONMCP_STATE_DIR", ""))
    paths = [state / n for n in ("findings.db", "memory.db")]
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
        with closing(FindingsStore(db_path=str(paths[0]))) as store, closing(FlagStore(str(paths[1]))) as flags:
            _configure_readers(flags)
            result = review_record(store, flags, args.project, args.run, args.id,
                                   action=args.action, snapshot=args.snapshot, form=form,
                                   review_id=args.review_id, before_id=args.before_id)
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
