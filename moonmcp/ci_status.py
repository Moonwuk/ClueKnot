"""Evaluate one local, untrusted ClueKnot CI snapshot. No GitHub access or execution."""

from __future__ import annotations

import json
from collections import Counter

from .check_status import check, failed, skipped

MAX_BYTES = 65536
# A sender cannot make a missing job optional by dropping it from the input.
POLICY = "clueknot-ci/v1"
EXPECTED = frozenset(
    {
        "test (3.10)",
        "test (3.11)",
        "test (3.12)",
        "sdk2",
        "browser",
        "research",
        "smoke (mcp==1.30.0)",
        "smoke (mcp>=2.3,<3)",
    }
)
_FAILURE = {"failure", "timed_out", "startup_failure"}
_PENDING = {"queued", "pending", "requested", "waiting", "in_progress"}
_OTHER = {"cancelled", "neutral", "action_required", "stale", "skipped"}
_STATES = _FAILURE | _PENDING | _OTHER | {"success"}


def _unique(pairs: list[tuple[str, object]]) -> dict:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("duplicate key")
    return data


def _evaluate(data: object) -> dict:
    if not isinstance(data, dict) or set(data) != {"fetch", "next_page", "jobs"}:
        raise ValueError
    fetch, more, rows = data["fetch"], data["next_page"], data["jobs"]
    if type(more) is not bool or not isinstance(rows, list) or len(rows) > 256:
        raise ValueError
    if fetch != "ok":
        if rows or more:
            raise ValueError
        if fetch in ("timeout", "unavailable"):
            return check("unavailable", fetch)
        if fetch == "skipped":
            return skipped("not_run")
        if fetch == "error":
            return failed("fetch_error")
        raise ValueError
    if not rows and not more:
        return check("empty", "no_rows")

    names: Counter[str] = Counter()
    states: Counter[str] = Counter()
    known_failure = False
    for row in rows:
        if not isinstance(row, list) or len(row) != 2:
            raise ValueError
        name, state = row
        if (
            not isinstance(name, str)
            or not name.strip()
            or len(name) > 128
            or not isinstance(state, str)
            or state not in _STATES
        ):
            raise ValueError
        names[name] += 1
        states[state] += 1
        if name in EXPECTED and state in _FAILURE:
            known_failure = True

    reasons = []
    if more:
        reasons.append("more_pages")
    if EXPECTED - names.keys():
        reasons.append("missing_job")
    if names.keys() - EXPECTED:
        reasons.append("unexpected_job")
    if any(n > 1 for n in names.values()):
        reasons.append("duplicate_job")
    if states.keys() & _PENDING:
        reasons.append("unfinished")
    reasons.extend(sorted(states.keys() & _OTHER))
    if known_failure:
        decision = check(
            "partial" if reasons else "complete", "job_failed", *reasons, result="failed"
        )
    elif not reasons:
        # Positive evidence for each expected job is the only path to a pass.
        if states["success"] != len(EXPECTED):
            raise ValueError
        decision = check("complete", result="passed")
    elif reasons == ["skipped"] and states["skipped"] == len(EXPECTED):
        decision = skipped("skipped")
    else:
        decision = check("partial", *reasons)
    return {
        **decision,
        "rows": len(rows),
        "unique_expected": len(EXPECTED & names.keys()),
        "counts": dict(sorted(states.items())),
    }


def evaluate(raw: str | bytes) -> dict:
    """Same bounded, duplicate-rejecting parser for stdin and saved records."""
    meta = {"policy": POLICY, "source": "local_snapshot", "expected": len(EXPECTED)}
    try:
        if len(raw) > MAX_BYTES:
            raise ValueError
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        if len(text.encode("utf-8")) > MAX_BYTES:
            raise ValueError
        decision = _evaluate(json.loads(text, object_pairs_hook=_unique))
    except (ValueError, RecursionError):
        decision = failed("invalid_snapshot")
    return {**meta, **decision}
