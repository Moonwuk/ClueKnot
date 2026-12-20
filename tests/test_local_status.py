"""Offline regression for a local projection of ClueKnot CI and the journal API."""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from moonmcp import check_status, ci_status, diagnostics
from moonmcp.families.journal_peers import _assessment

from .test_agent_workflow_protocol import _ok, _session

ROOT = Path(__file__).resolve().parents[1]
# Six reconstructed intermediate states, one final state, nine simulated controls.
CASES = json.loads((ROOT / "tests/fixtures/clueknot_ci.json").read_text())["cases"]


def _snapshot(fetch="ok", next_page=False, jobs=None):
    if jobs is None:
        jobs = [[name, "success"] for name in sorted(ci_status.EXPECTED)]
    return json.dumps({"fetch": fetch, "next_page": next_page, "jobs": jobs})


def test_policy_matches_repo_workflow():
    # Keep the fixed policy independent of the client and the installed working directory.
    ci = (ROOT / ".github/workflows/ci.yml").read_text().split("\njobs:\n", 1)[1]
    jobs = set(re.findall(r"^  ([a-zA-Z0-9_-]+):", ci, re.M))
    # A custom job name or a new matrix axis changes the displayed names.
    assert not re.search(r"^    name:", ci, re.M)
    assert len(re.findall(r"^      matrix:", ci, re.M)) == 2
    for matrix in re.findall(r"^      matrix:\n((?:        .+\n)+)", ci, re.M):
        assert len(matrix.splitlines()) == 1
    for job, axis in (("test", "python-version"), ("smoke", "sdk")):
        values = json.loads(re.search(rf"^        {axis}: (\[.*\])$", ci, re.M)[1])
        jobs.remove(job)
        jobs.update(f"{job} ({value})" for value in values)
    assert ci_status.EXPECTED == jobs


def test_worker_failure_is_visible_even_on_a_limited_page():
    job = {"check": check_status.note_batch("failed", 1, 2)}
    status = check_status.batches([job], limited=True)
    assert status["status"] == "failed" and status["coverage"] == "partial"
    assert status["result"] == "unknown"
    assert status["reasons"] == ["batch_failed", "limit_reached"]
    for state, done in [("completed", 0), ("running", 3), ("other", 0), ("stopped", -1)]:
        assert check_status.note_batch(state, done, 2)["reasons"] == ["inconsistent_progress"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: f"case-{c['id']}")
def test_frozen_ci_examples(case):
    actual = ci_status.evaluate(json.dumps(case["input"]))
    assert {field: actual[field] for field in case["gold"]} == case["gold"]
    if case["id"] == 13:
        assert actual["status"] == "partial" and actual["reasons"] == ["skipped"]
        assert actual["counts"] == {"success": 7, "skipped": 1}


def test_only_positive_evidence_per_name_can_pass():
    expected = sorted(ci_status.EXPECTED)
    passed = [[name, "success"] for name in expected]
    assert ci_status.evaluate(_snapshot(jobs=passed[::-1]))["result"] == "passed"
    for index in range(len(expected)):
        other = passed[:index] + passed[index + 1 :]
        for status in ("pending", "skipped", "cancelled", "neutral", "failure", "timed_out", "bad"):
            assert (
                ci_status.evaluate(_snapshot(jobs=other + [[expected[index], status]]))["result"]
                != "passed"
            )
        assert ci_status.evaluate(_snapshot(jobs=other))["result"] == "unknown"
        assert ci_status.evaluate(_snapshot(jobs=passed + [passed[index]]))["result"] == "unknown"
    extra = ci_status.evaluate(_snapshot(jobs=passed + [["private-extra-job", "success"]]))
    assert extra["result"] == "unknown" and "private-extra-job" not in str(extra)
    assert ci_status.evaluate(_snapshot(next_page=True))["result"] == "unknown"
    assert (
        ci_status.evaluate(_snapshot(jobs=[[j, "skipped"] for j in expected]))["status"]
        == "skipped"
    )
    assert ci_status.evaluate(_snapshot(fetch="skipped", jobs=[]))["status"] == "skipped"
    with pytest.raises(ValueError):
        check_status.check("empty", result="passed")


@pytest.mark.parametrize(
    "raw",
    [
        b"\xff",
        "{}",
        "[]",
        "x" * (ci_status.MAX_BYTES + 1),
        "[" * 2000,
        _snapshot().replace('"fetch":', '"fetch":"timeout","fetch":'),
        _snapshot().replace("false", "0"),
        _snapshot(jobs=[["private", "arbitrary"]]),
        _snapshot(fetch="timeout"),
        _snapshot(jobs=[["x"]]),
        _snapshot(jobs=[[]]),
        json.dumps({**json.loads(_snapshot()), "result": "passed"}),
    ],
)
def test_invalid_snapshot_is_never_an_empty_search_or_a_green_build(raw):
    result = ci_status.evaluate(raw)
    assert (result["status"], result["result"]) == ("failed", "unknown")
    assert result["reasons"] == ["invalid_snapshot"] and "private" not in str(result)


@pytest.mark.parametrize("index,code", [(7, 0), (8, 2), (9, 2), (13, 2), (15, 1), (16, 1)])
def test_cli_exit_codes(index, code, monkeypatch, capsys):
    sample = json.dumps(CASES[index - 1]["input"])
    proc = subprocess.run(
        [sys.executable, "-m", "moonmcp", "ci-status"],
        input=sample,
        text=True,
        capture_output=True,
        timeout=20,
    )
    assert proc.returncode == code
    assert json.loads(proc.stdout) == ci_status.evaluate(sample)
    # The installed clueknot entry point delegates directly to diagnostics.main.
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(sample.encode("utf-8"))))
    assert diagnostics.main(["ci-status"]) == proc.returncode
    assert capsys.readouterr().out == proc.stdout


async def test_ci_after_restart_is_recomputed_from_the_current_journal_revision(tmp_path):
    async with _session(tmp_path) as writer:
        row = await _ok(
            writer,
            "memory_add",
            kind="ci_snapshot",
            title="CI 50592997270",
            body=json.dumps(CASES[12]["input"]),
        )
    async with _session(tmp_path) as reader:
        saved = await _ok(reader, "memory_get", item_id=row["id"])
        assert saved["trust"] == "untrusted" and saved["check"]["reasons"] == ["skipped"]
        assert saved["check"]["result"] == "unknown"
        page = await _ok(reader, "memory_search", kind="ci_snapshot")
        assert page["check"]["status"] == "complete" and page["check"]["result"] == "unknown"
        assert page["results"][0]["check"] == saved["check"]
        updated = await _ok(
            reader, "memory_add", kind="ci_snapshot", title="CI 50592997270", body=_snapshot()
        )
        assert updated["id"] == row["id"]
        current = await _ok(reader, "memory_get", item_id=row["id"], include_history=True)
        assert current["check"]["result"] == "passed" and current["trust"] == "untrusted"
        assert current["revision"] != saved["revision"]
        assert all("check" not in r["content"] for r in current["history"])
        await _ok(
            reader, "memory_add", kind="ci_snapshot", title="Malformed", body='{"result":"passed"}'
        )
        page = await _ok(reader, "memory_search", kind="ci_snapshot", limit=1)
        assert page["check"]["status"] == "partial"
        assert page["results"][0]["check"]["status"] == "failed"
        assert (await _ok(reader, "memory_search", kind="note"))["check"]["status"] == "empty"


def test_journal_snapshot_status_is_computed_locally():
    assert _assessment("usage", {"error": "timeout"})["status"] == "unavailable"
    assert _assessment("integrity", {"error": "journal_quarantined"})["status"] == "failed"
    assert _assessment("integrity", {"result": {"total": 0, "damaged": 0}})["status"] == "empty"
    assert _assessment("integrity", {"result": {"total": 1, "damaged": 0}})["result"] == "passed"
    assert check_status.window(0, limited=False, degraded=True)["status"] == "partial"
