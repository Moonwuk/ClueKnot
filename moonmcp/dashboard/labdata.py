"""Fixed neutral CI examples for the installed dashboard, independent of a checkout."""

from __future__ import annotations

import hashlib
import json

from .. import ci_status

_JOBS = (
    "sdk2",
    "research",
    "smoke (mcp==1.30.0)",
    "test (3.10)",
    "smoke (mcp>=2.3,<3)",
    "browser",
    "test (3.11)",
    "test (3.12)",
)


def dataset() -> dict:
    """Reconstruct tests/fixtures/clueknot_ci.json in order, without running CI."""
    cases: list[dict] = []

    def add(
        jobs: list,
        coverage: str = "partial",
        result: str = "unknown",
        *,
        fetch: str = "ok",
        more: bool = False,
    ) -> None:
        cases.append(
            {
                "id": len(cases) + 1,
                "input": {"fetch": fetch, "next_page": more, "jobs": jobs},
                "gold": {"coverage": coverage, "result": result},
            }
        )

    # Expected answers are fixed independently of the current CI classifier.
    pending = [[name, "in_progress"] for name in _JOBS]
    done = [[name, "success"] for name in _JOBS]
    for completed in (
        [],
        [2, 4],
        [0, 1, 2, 4],
        [0, 1, 2, 4, 5],
        [0, 1, 2, 4, 5, 7],
        [0, 1, 2, 3, 4, 5, 7],
    ):
        add([done[i] if i in completed else pending[i] for i in range(len(_JOBS))])
    add(done, "complete", "passed")
    add([], "empty")
    add([], "unavailable", fetch="timeout")
    add(done[:5], more=True)
    add(done[:-1])
    add([*done[:-1], done[0]])
    add([*done[:4], [_JOBS[4], "skipped"], *done[5:]])
    add([*done[:3], [_JOBS[3], "cancelled"], *done[4:]])
    add([[_JOBS[0], "failure"], *cases[3]["input"]["jobs"][1:]], result="failed")
    add([*done[:3], [_JOBS[3], "failure"], *done[4:]], "complete", "failed")
    raw = json.dumps(cases, sort_keys=True, separators=(",", ":")).encode()
    return {
        "version": ci_status.POLICY,
        "fingerprint": hashlib.sha256(raw).hexdigest(),
        "cases": cases,
    }
