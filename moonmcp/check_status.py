"""Coverage of local data, independent of successful delivery of an MCP response."""

from __future__ import annotations

from typing import Literal

Coverage = Literal["complete", "partial", "empty", "unavailable"]
Result = Literal["passed", "failed", "unknown"]


def check(coverage: Coverage, *reasons: str, result: Result = "unknown") -> dict:
    """A read can be exhaustive without proving that the subject passed."""
    if result == "passed" and coverage != "complete":
        raise ValueError("a pass requires complete coverage")
    return {
        "status": "failed" if result == "failed" else coverage,
        "coverage": coverage,
        "result": result,
        "reasons": list(reasons),
    }


def skipped(reason: str) -> dict:
    return {**check("partial", reason), "status": "skipped"}


def failed(reason: str, *other_reasons: str, coverage: Coverage = "unavailable") -> dict:
    """The check itself failed, so it cannot establish a subject verdict."""
    return {**check(coverage, reason, *other_reasons), "status": "failed"}


def window(count: int, *, limited: bool, degraded: bool = False, skipped_files: int = 0) -> dict:
    reasons = []
    if limited:
        reasons.append("limit_reached")
    if degraded:
        reasons.append("fallback_after_error")
    if skipped_files:
        reasons.append("skipped_files")
    if reasons:
        return check("partial", *reasons)
    return check("complete" if count else "empty")


def note_batch(state: str, done: int, total: int) -> dict:
    if type(done) is not int or total <= 0 or not 0 <= done <= total:
        return failed("inconsistent_progress")
    if state == "completed":
        if done == total:
            return check("complete")
        return failed("inconsistent_progress")
    if done == total or state not in (
        "pending", "ready", "paused", "running", "expired", "stopped", "failed"
    ):
        return failed("inconsistent_progress")
    if state == "failed":
        return failed("worker_failed", coverage="partial" if done else "unavailable")
    if state in ("expired", "stopped") and not done:
        return skipped(state)
    return check("partial", state)


def batches(jobs: list[dict], *, limited: bool) -> dict:
    statuses = {job["check"]["status"] for job in jobs}
    if "failed" in statuses:
        gaps = ["limit_reached"] if limited else []
        return failed("batch_failed", *gaps, coverage="partial")
    if limited or not jobs:
        return window(len(jobs), limited=limited)
    if statuses == {"complete"}:
        return check("complete")
    if statuses == {"skipped"}:
        return skipped("batches_skipped")
    return check("partial", "unfinished_batches")
