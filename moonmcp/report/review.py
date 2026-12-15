"""Editorial checks for a selected report. These never change the recorded decision."""

from __future__ import annotations

import hashlib
import json


def assess(row: dict, *, scoped: bool) -> None:
    review = row["review"]
    flags = [f for f in row.get("flags", []) if f.get("purpose") != "bookmark"]
    contradiction = any(f.get("purpose") == "contradiction" for f in flags)
    review["has_evidence"] = bool(row["evidence"].strip())
    review["needs_review"] = contradiction or any(
        flag["effective_status"] in {"stale", "refuted"} or flag.get("needs_review")
        for flag in flags)
    review["report_needs_review"] = review["needs_review"] or any(
        flag.get("report_needs_review") for flag in flags)
    criteria = {
        "scope_required": scoped,
        "project_mismatch": review.get("project_scope") != "mismatch",
        "other_project_dependency": not review.get("other_project_dependency"),
        "unresolved_contradiction": not contradiction,
        "decision_required": row["outcome"] == "true_positive" and review["decision_id"] is not None,
        "missing_evidence": review["has_evidence"],
        "missing_actor": review["has_actor"],
        "missing_reason": review["has_reason"],
        "review_sources": not review["report_needs_review"],
    }
    review["blockers"] = [key for key, ok in criteria.items() if not ok]
    review["ready"] = not review["blockers"]


def coverage_summary(coverage: dict) -> dict:
    counts = coverage["counts"]
    gaps = {key: counts.get(key, 0) for key in ("open", "in_progress", "blocked")}
    return {"status": "unknown" if not coverage["total"] else
            "partial" if any(gaps.values()) else "complete", **gaps}


def fingerprint(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
