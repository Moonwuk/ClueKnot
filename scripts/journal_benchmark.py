"""Reproducible, synthetic journal quality check. Never load a user's state or credentials."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from moonmcp import insights, usage
from moonmcp.config import Settings
from moonmcp.context import build_context
from moonmcp.findings import FindingsStore


def exercise(root: Path) -> tuple[dict, str]:
    ctx = build_context(Settings(state_dir=str(root)))
    target = "synthetic.invalid"
    run = ctx.runs.create(target)["id"]
    marker = "PRIVATE_SYNTHETIC_TEXT"
    peer = FindingsStore(db_path=str(root / "findings.db"))
    rows = []
    for i, severity in enumerate(("info", "medium", "low", "info")):
        row = ctx.findings.add(
            target=target,
            title=f"{marker} {i}",
            run_id=run if i < 3 else "",
            severity=severity,
            evidence=marker if i < 2 else "",
            cwe="CWE-359" if i < 2 else "",
            confidence="medium" if i == 1 else "",
            confidence_reason=marker if i == 1 else "",
            source_tool="demo" if i < 3 else "",
        )
        rows.append(row.id)
    ctx.findings.set_outcome(rows[0], "duplicate", expected_decision_id=0)
    latest = peer.history(rows[0])["decisions"][0]["id"]
    peer.set_outcome(rows[0], "wont_fix", expected_decision_id=latest)
    peer.set_outcome(rows[1], "unknown")
    try:
        ctx.findings.set_outcome(rows[0], "duplicate", expected_decision_id=latest)
    except ValueError as exc:
        assert "stale decision" in str(exc)
    else:
        raise AssertionError("accepted stale decision")
    for i in range(3):
        ctx.runs.add_artifact(run, "example", str(i), marker)
    with patch("moonmcp.usage.time.monotonic", return_value=2.0):
        for tool, ok in [
            ("add_finding", True),
            ("label_finding", True),
            ("finding_history", True),
            ("label_finding", False),
        ]:
            usage.record(tool, ok, 1.975)
    complete = insights.inspect(root)
    counts = complete["report"]["counts"]
    assert counts == {
        "findings": 4,
        "linked": 3,
        "classified": 2,
        "attributed": 3,
        "explained": 1,
        "evidence": 2,
        "labelled": 2,
        "reviewed": 0,
        "platform_events": 0,
        "artifacts": 3,
        "damaged": 0,
        "calls": 4,
        "errors": 1,
        "elapsed_ms": 100,
    }
    page = insights.viewer(complete)
    assert marker not in page and target not in page
    assert complete == insights.inspect(root)
    with ctx.runs._db:
        ctx.runs._db.execute("UPDATE artifacts SET content = content || 'x' WHERE id = 1")
    assert insights.inspect(root)["report"]["counts"] == dict(counts, damaged=1)
    return dict(
        dataset="journal-v1",
        counts=counts,
        stale_writes_rejected=1,
        changed_artifacts_detected=1,
        unchanged_artifacts_rejected=0,
    ), page


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--html", action="store_true")
    args = parser.parse_args()
    outputs = []
    for _ in range(2):
        with (
            TemporaryDirectory() as folder,
            patch.dict(
                os.environ,
                {"MOONMCP_STATE_DIR": folder, "MOONMCP_USAGE": "1", "HOME": folder},
                clear=True,
            ),
        ):
            outputs.append(exercise(Path(folder)))
    assert outputs[0] == outputs[1]
    result, page = outputs[0]
    if args.html:
        print(page.replace("ЛОКАЛЬНЫЙ СНИМОК", "УЧЕБНЫЕ ДАННЫЕ · JOURNAL V1"))
    else:
        print(json.dumps(dict(result, identical_runs=2), indent=2))


if __name__ == "__main__":
    main()
