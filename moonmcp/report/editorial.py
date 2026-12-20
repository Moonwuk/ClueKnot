"""Private, local report reviews. Only status fields cross the MCP boundary."""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Annotated, Literal, Protocol

from pydantic import BaseModel, ConfigDict, StringConstraints

from .review import assess, fingerprint

if TYPE_CHECKING:
    from ..flags import FlagStore

Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]


class ReviewReader(Protocol):
    """The local review projection needs only a read-only snapshot of record metadata."""

    def review_view(self, target: str | None, severity: str | None, run_id: str | None,
                    *, project: str = "") -> dict: ...


class Decision(BaseModel):
    """The reviewer records considerations separately from the original evidence."""

    model_config = ConfigDict(extra="forbid", strict=True)
    observation: Text
    claim: Text
    counterevidence: Text
    alternative: Text
    limitations: Text
    manual_check: Text
    reviewer: Name
    reason: Text
    verdict: Literal["confirmed", "rejected", "duplicate", "insufficient"]
    conflict_resolution: Text | None = None


class Platform(BaseModel):
    """An operator's transcription of a submission or the platform's response."""

    model_config = ConfigDict(extra="forbid", strict=True)
    status: Literal["submitted", "accepted", "rejected", "duplicate"]
    reference: Name
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None


def install(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS editorial_reviews (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
        project TEXT NOT NULL, basis TEXT NOT NULL, verdict TEXT NOT NULL,
        notes TEXT NOT NULL, recorded_at TEXT NOT NULL)""")
    db.execute("""CREATE INDEX IF NOT EXISTS editorial_by_record
                  ON editorial_reviews(project, finding_id, id)""")
    if "note_versions" not in {r[1] for r in db.execute("PRAGMA table_info(editorial_reviews)")}:
        db.execute("ALTER TABLE editorial_reviews ADD COLUMN note_versions TEXT NOT NULL DEFAULT '{}'")
    db.execute("""CREATE TABLE IF NOT EXISTS historical_reviews (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
        basis TEXT NOT NULL, notes TEXT NOT NULL, recorded_at TEXT NOT NULL)""")
    db.execute("CREATE INDEX IF NOT EXISTS history_by_record ON historical_reviews(finding_id,id)")
    db.execute("""CREATE TABLE IF NOT EXISTS editorial_platform (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        review_id INTEGER NOT NULL REFERENCES editorial_reviews(id) ON DELETE CASCADE,
        status TEXT NOT NULL, reference TEXT NOT NULL, severity TEXT, recorded_at TEXT NOT NULL,
        UNIQUE(review_id,status))""")
    db.execute("""CREATE INDEX IF NOT EXISTS platform_by_review
                  ON editorial_platform(review_id, id)""")


def metadata(db: sqlite3.Connection, project: str, run_id: str) -> dict[int, dict]:
    """Read the latest assessment for each row and its corresponding platform status."""
    rows = db.execute("""
        SELECT r.finding_id, r.id, r.verdict, r.basis, p.status, r.note_versions
        FROM editorial_reviews r LEFT JOIN editorial_platform p ON
            p.id=(SELECT MAX(id) FROM editorial_platform WHERE review_id=r.id)
        WHERE r.id IN (
            SELECT MAX(e.id) FROM editorial_reviews e JOIN findings f ON f.id=e.finding_id
            WHERE e.project=? AND f.run_id=? GROUP BY e.finding_id)""", (project, run_id))
    return {r[0]: dict(id=r[1], verdict=r[2], basis=r[3], platform=r[4], note_versions=json.loads(r[5])) for r in rows}


def assess_editorial(row: dict, project: str, *, local: bool = False) -> None:
    """Bind the reviewer decision to one record, duplicate group and dependent flags."""
    review = row["review"]
    group = row.pop("_group", None)
    saved = row.pop("_editorial", None)
    if review["project_scope"] != "bound":
        saved = None
    versions = row.pop("_note_versions", {})
    if any(v is None for v in versions.values()):
        review["blockers"].append("missing_note_version")
        review["report_needs_review"] = True
    basis = ""
    if saved or local:
        flags = [f for f in row.get("flags", []) if f.get("purpose") != "bookmark"]
        basis = fingerprint([
            "editorial-v1", project, row["run_id"], row["id"], row["target"], row["type"],
            row["source"], row["created_at"], row["title"], row["detail"], row["evidence"],
            row["severity"], row["outcome"], review["decision_id"], group,
            sorted(flags, key=lambda f: f["id"]), review.get("other_project_dependency", False),
        ])
        claims = [row.get(k, "") for k in ("cwe", "confidence", "confidence_reason", "source_tool")]
        if any(claims):
            basis = fingerprint([basis, claims])
        if versions:
            basis = fingerprint([basis, versions])
    status = "pending"
    if saved:
        status = saved["verdict"] if saved["basis"] == basis else "stale"
    conflict = review.get("conflicting_verdicts") and status != "confirmed"
    if conflict:
        review["blockers"].append("conflicting_verdicts")
    if conflict or status in {"stale", "insufficient"}:
        review["report_needs_review"] = True
    if status not in {"pending", "confirmed"}:
        review["blockers"].append("editorial_" + status)
    review["ready"] = not review["blockers"]
    review["approved"] = review["ready"] and status == "confirmed"
    review["human_status"] = status
    review["human_review_id"] = saved["id"] if saved else None
    review["platform_status"] = saved["platform"] if saved else None
    if local:
        row["_note_versions"] = versions
        row["_group"] = group
        row["_basis"] = basis
        row["_snapshot"] = fingerprint([basis, saved])


def decide(db: sqlite3.Connection, project: str, row: dict, decision: Decision) -> int:
    review = row["review"]
    if decision.verdict == "confirmed":
        allowed = {"conflicting_verdicts", "editorial_stale", "editorial_rejected",
                   "editorial_duplicate", "editorial_insufficient"}
        if set(review["blockers"]) - allowed:
            raise ValueError("unresolved report blockers")
        if review.get("conflicting_verdicts") and not decision.conflict_resolution:
            raise ValueError("explain the conflicting verdicts before confirming")
    notes = decision.model_dump_json()
    current_id = review["human_review_id"]
    if current_id and review["human_status"] != "stale":
        prior = db.execute("SELECT notes FROM editorial_reviews WHERE id=?", (current_id,)).fetchone()
        if prior and prior[0] == notes:
            return current_id
    inserted = db.execute("""
        INSERT INTO editorial_reviews(finding_id, project, basis, verdict, notes, recorded_at, note_versions)
        VALUES(?,?,?,?,?,?,?)""", (row["id"], project, row["_basis"], decision.verdict,
                               notes, datetime.now(timezone.utc).isoformat(), json.dumps(row["_note_versions"])))
    assert inserted.lastrowid is not None
    return inserted.lastrowid


def record_platform(db: sqlite3.Connection, project: str, row: dict,
                    review_id: int, event: Platform) -> None:
    """Responses may arrive after the initial report has already been reconsidered."""
    prior = db.execute("""
        SELECT p.status,p.reference,p.severity FROM editorial_platform p
        JOIN editorial_reviews r ON p.review_id=r.id WHERE r.id=? AND r.project=?
        AND r.finding_id=? ORDER BY p.id DESC LIMIT 1""",
        (review_id, project, row["id"])).fetchone()
    if prior and tuple(prior) == (event.status, event.reference, event.severity):
        return
    if event.status == "submitted":
        if (prior or event.severity or not row["review"]["approved"]
                or row["review"]["human_review_id"] != review_id):
            raise ValueError("submission requires the current approved review")
        if db.execute("""SELECT 1 FROM editorial_platform p JOIN editorial_reviews r ON r.id=p.review_id
                          WHERE p.status='submitted' AND p.reference=? AND r.project=? LIMIT 1""",
                      (event.reference, project)).fetchone():
            raise ValueError("submission reference already recorded in this project")
    elif not prior or prior[0] != "submitted" or prior[1] != event.reference:
        raise ValueError("response needs a matching open submission")
    db.execute("""INSERT INTO editorial_platform(review_id,status,reference,severity,recorded_at)
        VALUES(?,?,?,?,?)""", (review_id, event.status, event.reference, event.severity,
                               datetime.now(timezone.utc).isoformat()))


def history(db: sqlite3.Connection, project: str, finding_id: int, before_id: int | None) -> dict:
    entries = db.execute("""SELECT id,recorded_at,notes,basis,note_versions FROM editorial_reviews
        WHERE project=? AND finding_id=? AND id<? ORDER BY id DESC LIMIT 11""",
        (project, finding_id, before_id or 2**63 - 1)).fetchall()
    result = []
    for rid, when, notes, basis, versions in entries[:10]:
        events = db.execute("""SELECT recorded_at,status,reference,severity FROM editorial_platform
            WHERE review_id=? ORDER BY id""", (rid,))
        result.append(dict(review_id=rid, recorded_at=when, basis=basis, note_versions=json.loads(versions), **json.loads(notes),
                           platform=[dict(e) for e in events]))
    return {"reviews": result, "next_before_id": entries[9][0] if len(entries) > 10 else None}


def _fraction(n: int, total: int) -> float | None:
    return round(n / total, 4) if total else None


def quality(db: sqlite3.Connection, run_id: str | None) -> dict:
    """Report-level counts. Each closed submission counts once even after a new review."""
    rows = db.execute("""
        SELECT r.finding_id,r.verdict,r.basis,p.status,p.severity,f.severity
        FROM editorial_reviews r JOIN findings f ON f.id=r.finding_id
        LEFT JOIN editorial_platform p ON p.id=(
            SELECT MAX(id) FROM editorial_platform WHERE review_id=r.id)
        WHERE (? IS NULL OR f.run_id=?) ORDER BY r.id""", (run_id, run_id))
    latest: dict[int, str] = {}
    bases: dict[int, str] = {}
    changed: set[int] = set()
    changed_verdicts: set[int] = set()
    outcomes: Counter[str] = Counter()
    compared = disagreed = rereviews = 0
    for fid, verdict, basis, status, level, original in rows:
        if fid in latest:
            rereviews += 1
            if latest[fid] != verdict:
                changed_verdicts.add(fid)
            if basis != bases[fid]:
                changed.add(fid)
        latest[fid], bases[fid] = verdict, basis
        if status:
            outcomes[status] += 1
        if level and status == "accepted":
            compared += 1
            disagreed += int(level != original)
    counts = Counter(latest.values())
    conclusive = counts["confirmed"] + counts["rejected"]
    closed = sum(outcomes.values()) - outcomes["submitted"]
    return {
        "reviewed_records": len(latest), "last_verdicts": dict(counts),
        "confirmed_fraction": _fraction(counts["confirmed"], conclusive),
        "false_discovery_fraction": _fraction(counts["rejected"], conclusive),
        "duplicate_fraction": _fraction(counts["duplicate"], len(latest)),
        "additional_reviews": rereviews, "reconsidered_after_change": len(changed),
        "changed_verdicts": len(changed_verdicts),
        "platform": dict(outcomes), "closed_submissions": closed,
        "acceptance_fraction": _fraction(outcomes["accepted"], closed),
        "severity_comparisons": compared, "severity_disagreements": disagreed,
        "severity_disagreement_fraction": _fraction(disagreed, compared),
    }


def finding_view(store: ReviewReader, flags: FlagStore, target: str | None = None,
                 severity: str | None = None, *, run_id: str | None = None,
                 project: str = "", local: bool = False,
                 citations: dict[int, list[int]] | None = None,
                 citation_versions: dict[int, dict] | None = None) -> dict:
    """Apply identical report checks to the MCP projection and human review form."""
    project = project.strip()
    data = store.review_view(target, severity, run_id, project=project)
    with flags.source_view(project, run_id or ""):
        scope = flags.project_scope(run_id or "", project)
        flags.annotate(project, "finding", data["findings"], run_id=run_id or "")
        for row in data["findings"]:
            row["review"]["project_scope"] = scope
            assess(row, scoped=scope != "required")
            saved = row.get("_editorial") or {}
            ids = [int(k) for k in saved.get("note_versions", {})]
            if local and citations and row["id"] in citations:
                ids = citations[row["id"]]
            if ids:
                row["_note_versions"] = {
                    str(mid): flags.note_version(project, run_id or "", row["id"], mid)
                    for mid in sorted(set(ids))}
                # Derive the brief cursor from this same read. Keep internal versions out of exports.
                if citation_versions is not None:
                    citation_versions[row["id"]] = row["_note_versions"]
            assess_editorial(row, project, local=local)
    return data
