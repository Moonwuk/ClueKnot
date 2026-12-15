"""Regression cases for synthetic editorial records across SQLite and local MCP."""

import hashlib
import sqlite3
from unittest.mock import patch

import pytest

from moonmcp import registry, sdk, server, toolspec
from moonmcp.families import discovery
from moonmcp.findings import FindingsStore
from moonmcp.flags import FlagStore
from moonmcp.memory import MemoryStore
from moonmcp.metrics import compute_metrics
from moonmcp.report.mirror import recover_mirrors
from moonmcp.runs import RunStore

from .test_agent_workflow_protocol import PROJECT, TARGET, _error, _ok, _session

PROOF = [{"ref": "fixture://notes", "source_group": "notes"}]


async def test_conflicting_decisions_survive_compact_restart(tmp_path):
    async with _session(tmp_path) as c:
        run = (await _ok(c, "run_start", target=TARGET, project=PROJECT))["run"]["id"]
        other = (await _ok(c, "run_start", target=TARGET))["run"]["id"]
        scope = {"run_id": run, "project": PROJECT}
        base = {"target": TARGET, "title": "Page count", "severity": "info"}
        await _ok(c, "add_finding", **base, run_id=other)
        first = await _ok(c, "add_finding", **base, run_id=run)
        second = await _ok(c, "add_finding", **base, run_id=run, evidence="rejected copy")
        for entry, outcome in [(first, "true_positive"), (second, "false_positive")]:
            await _ok(c, "label_finding", finding_id=entry["recorded"]["id"],
                      outcome=outcome, actor="reader", reason="manual decision")
        await _ok(c, "flag_record", **scope, target=TARGET, observation="review",
                  subject=second["subject"], evidence=PROOF, purpose="evidence")
        before = await _ok(c, "export_findings", **scope, format="json", ready_only=True)
        triage = await _ok(c, "triage_findings", run_id=run, apply=True)
        group, = triage["triage"]["prioritized"]
        ids = [first["recorded"]["id"], second["recorded"]["id"]]
        assert group["member_ids"] == ids and group["conflicting_verdicts"]
        assert triage["deduped"]["removed"] == 0
        assert before["selection"]["selected"] == 0
    async with _session(tmp_path, MOONMCP_COMPACT="1") as c:
        async def read(tool, **args):
            result = await _ok(c, "run_execute", run_id=run, tool_name=tool, arguments=args,
                               result_mode="full")
            assert result["requests"] == 0 and result["ok"]
            return result["data"]

        rows = (await read("list_findings", project=PROJECT))["findings"]
        assert [x["id"] for x in rows] == ids
        triage = (await read("triage_findings"))["triage"]
        assert triage["total"] == 2 and triage["prioritized"][0]["member_ids"] == ids
        assert rows[0]["evidence"] == "" and rows[1]["flags"][0]["purpose"] == "evidence"
        assert (await read("export_findings", project=PROJECT, ready_only=True, format="json"))["findings"] == []
        assert (await read("finding_history", finding_id=ids[1]))["decisions"][0]["reason"] == "manual decision"
        mirror = await read("memory_get", item_id=second["memory_id"], project=PROJECT)
        assert mirror["outcome"] == "false_positive" and mirror["flags"] == rows[1]["flags"]
        await _error(c, "run_execute", "run_target_mismatch", run_id=run,
                     tool_name="list_findings", arguments={"run_id": other})
        card = (await _ok(c, "tool_search", query="run_status"))["candidates"][0]
        assert card["route"] == "direct" and (await _ok(c, card["name"], run_id=run))["run"]["id"] == run
        assert (await _ok(c, "tool_describe", name="list_findings"))["route"] == "managed"
        blocked = await _ok(c, "tool_describe", name="run_usage")
        assert blocked["route"] == "unavailable" and blocked["availability"]["status"] == "unavailable"


async def test_mark_purpose_dependency_and_project_identity(tmp_path):
    async with _session(tmp_path) as c:
        run = (await _ok(c, "run_start", target=TARGET, project=PROJECT))["run"]["id"]
        scope = {"project": PROJECT, "run_id": run}
        note = await _ok(c, "add_finding", run_id=run, target=TARGET, severity="info",
                         title="Chapter", evidence="page 3")
        await _ok(c, "label_finding", finding_id=note["recorded"]["id"],
                  outcome="true_positive", actor="reader", reason="checked")
        bookmark = (await _ok(c, "flag_record", **scope, target=TARGET, observation="typography",
                              subject=note["subject"], evidence=PROOF, purpose="bookmark"))["flag"]
        await _ok(c, "flag_update", project=PROJECT, flag_id=bookmark["id"], status="stale", reason="old")
        show = {"format": "json", "ready_only": True, **scope}
        assert (await _ok(c, "export_findings", **show))["selection"]["selected"] == 1
        link = dict(src=bookmark["id"], dst=note["subject"], relation="marks", project=PROJECT)
        await _ok(c, "flag_link", **link, purpose="evidence", reason="used")
        assert (await _ok(c, "export_findings", **show))["selection"]["selected"] == 0
        typo = await _ok(c, "export_findings", **{**show, "project": PROJECT + "x"})
        assert typo["findings"] == [] and typo["selection"]["status"] == "project_mismatch"
        await _error(c, "flag_record", "invalid_input", project="unknown", run_id=run,
                     target=TARGET, observation="test", evidence=PROOF)
        await _ok(c, "flag_link", **link, purpose="contradiction", reason="conflict")
        row, = (await _ok(c, "list_findings", **scope))["findings"]
        assert "unresolved_contradiction" in row["review"]["blockers"]
        await _ok(c, "flag_link", **link, reason="retire", active=False)
        history = (await _ok(c, "flag_get", project=PROJECT, flag_id=bookmark["id"],
                             include_history=True))["flag"]["history"]
        assert history[-1]["detail"]["purpose"] == "contradiction"
        assert (await _ok(c, "export_findings", **show))["selection"]["selected"] == 1


@pytest.mark.parametrize("review_flag", [True, False])
def test_review_only_dependency_after_restart(tmp_path, monkeypatch, review_flag):
    monkeypatch.setenv("HERMES_PIPELINE_KB", str(tmp_path))
    (tmp_path / "prompts").mkdir()
    path = tmp_path / "prompts/report-review.md"
    path.write_text("first")
    ref = [{"ref": "prompts/report-review.md", "source_group": "review",
            "content_hash": hashlib.sha256(path.read_bytes()).hexdigest()}]
    database = str(tmp_path / "memory.db")
    store = FlagStore(database)
    flag = store.record(PROJECT, TARGET, "title", PROOF, run_id="a")["flag"]["id"]
    hid = store.propose(PROJECT, TARGET, "chapter", [flag], "read", "one", run_id="a")["id"]
    if review_flag:
        store.update(PROJECT, flag, "reviewed", "read", ref)
    store.review_hypothesis(PROJECT, hid, "supported", "review", PROOF if review_flag else ref, "completed")
    previous = store.brief(PROJECT, run_id="a")
    assert not previous["hypotheses"]["hypotheses"][0]["needs_review"]
    store.close()
    path.write_text("second")
    store = FlagStore(database)
    current = store.brief(PROJECT, run_id="a")
    assert current["revision"] != previous["revision"]
    hypothesis = store.hypothesis(PROJECT, hid)
    assert hypothesis["effective_status"] == "stale" and hypothesis["needs_review"]
    source = store.get(PROJECT, flag) if review_flag else hypothesis
    assert source["review_source_checks"][0]["status"] == "changed"
    if not review_flag:
        replaced = store.review_hypothesis(PROJECT, hid, "supported", "reread", PROOF, "completed")
        assert not replaced["needs_review"] and replaced["review_id"] != source["review_id"]
    store.close()


def test_old_mark_migration_is_conservative(tmp_path):
    database = str(tmp_path / "legacy.db")
    with sqlite3.connect(database) as db:
        db.execute("""CREATE TABLE flag_marks(flag_id TEXT,subject TEXT,reason TEXT,active INTEGER,
                    PRIMARY KEY(flag_id,subject))""")
        db.execute("INSERT INTO flag_marks VALUES ('old','finding:1','old',1)")
    db.close()
    store = FlagStore(database)
    assert store._db.execute("SELECT purpose FROM flag_marks").fetchone()[0] == "legacy"
    store.close()


def test_draft_display_and_retention_never_erase_ids(tmp_path):
    path = str(tmp_path / "findings.db")
    store = FindingsStore(cap=2, db_path=path)
    args = dict(title="chapter", target=TARGET, severity="low")
    decided = store.add(**args, run_id="one")
    store.set_outcome(decided.id, "true_positive", actor="reader", reason="read")
    a, b = [store.add(**args, evidence=proof) for proof in ("first", "second")]
    assert store.dedupe()["removed"] == 1
    assert store.get(a.id).evidence == "first" and store.get(b.id).evidence == "second"
    for i in range(6):
        store.add(**args, run_id="two", evidence=str(i))
        store.add(**args)
    store.close()
    reopened = FindingsStore(cap=2, db_path=path)
    assert reopened.history(decided.id)["decisions"][0]["actor"] == "reader"
    assert len(reopened.list(run_id="two")) == 6 and len(reopened.list(run_id="")) == 2
    assert reopened.get(b.id).evidence == "second"
    reopened.close()


@pytest.mark.parametrize("failure", ["add", "add_relation"])
async def test_journal_survives_partial_mirror_failure(fresh_context, failure):
    ctx = fresh_context
    args = dict(target=TARGET, severity="info", title="chapter", idempotency_key="page-23")
    with patch.object(ctx.memory, failure, side_effect=sqlite3.OperationalError("simulated")):
        saved = await server.add_finding(**args)
    fid = saved["recorded"]["id"]
    assert saved["sync"] == "pending" and ctx.findings.pending_mirrors() == [fid]
    journal = FindingsStore(db_path=ctx.findings.db_path)
    memory = MemoryStore(ctx.memory.db_path, findings=journal)
    recover_mirrors(journal, memory)
    assert journal.pending_mirrors() == [] and memory.brief(TARGET)["counts"]["findings"] == 1
    retry = await server.add_finding(**args)
    assert retry["sync"] == "complete" and retry["recorded"]["id"] == fid
    assert retry["memory_id"] == journal.mirror_id(fid)
    assert "error" in await server.add_finding(**{**args, "title": "different"})
    assert len(journal.list()) == 1
    memory.close()
    journal.close()


def test_reference_deduplication_and_missing_ground_truth():
    items = [dict(id=i, run_id="run", outcome="true_positive") for i in [1, 2]]
    opts = dict(run_id="run", known_case_ids=["a", "b"], dataset_version="v1")
    score = compute_metrics(items, **opts, case_by_finding={"1": "a", "2": "a"})
    assert (score["recall"], score["duplicate_matches"], score["missing_cases"]) == (0.5, 1, 1)
    reverse = compute_metrics(items, **{**opts, "known_case_ids": ["b", "a"]},
                              case_by_finding={"1": "a", "2": "b"})
    assert reverse["recall"] == 1 and reverse["reference_hash"] == score["reference_hash"]
    assert compute_metrics(items, **opts, case_by_finding={"1": "a"})["recall"] is None
    with pytest.raises(ValueError):
        compute_metrics(items, **opts, case_by_finding={"1": "b", "99": "a"})
    with pytest.raises(ValueError):
        compute_metrics(items, **{**opts, "known_case_ids": ["a", "a"]}, case_by_finding={})
    items[1]["run_id"] = "other"
    mixed = compute_metrics(items, known_positives=1)
    assert mixed["recall"] is None and mixed["recall_status"] == "mixed_runs"


def test_recovery_cursor_pages_and_completion(monkeypatch):
    store = RunStore()
    run = store.create(TARGET)["id"]
    for i in range(101):
        store.add_artifact(run, "note", str(i), "page")
    store.add_task(run, "Read")
    store.claim_task(run, "editor", lease_seconds=1)
    monkeypatch.setattr("moonmcp.runs.time.time", lambda: 10**10)
    small, marker = store.continuation(run, summary_only=True)
    full, next_marker = store.continuation(run)
    assert small["run"] == full["run"] and marker == next_marker
    assert full["run"]["tasks"]["blocked"] == 1
    assert full["artifact_page"]["total"] == 101
    end = store.artifact_page(run, offset=full["artifact_page"]["next_offset"])
    assert end["artifacts"][0]["name"] == "100" and end["artifact_page"]["next_offset"] is None
    store.finish(run, force=True)
    with pytest.raises(ValueError):
        store.set_coverage(run, "after", "blocked")
    store.close()


def test_shared_flags_are_loaded_by_page():
    store = FlagStore()
    flags = [store.record(PROJECT, TARGET, f"page {i}", PROOF)["flag"]["id"] for i in range(50)]
    for i in range(10):
        store.propose(PROJECT, TARGET, f"section {i}", flags, "read", "one")
    traces = []
    store._db.set_trace_callback(traces.append)
    data = store.brief(PROJECT)
    assert len(data["hypotheses"]["hypotheses"][0]["flags"]) == 50
    assert len(traces) < 60
    store.close()


async def test_discovery_uses_the_supplied_registry():
    app = sdk.MoonMCPFastMCP("fixture")
    discovery.register(app, server.safe_tool, server.get_context)
    assert set(toolspec.registry(server=app)) == {"server_status", "tool_search", "tool_catalog"}
    assert (await app.call_tool("tool_search", {"query": "run_status"})).isError is False
    for name, tool in sdk.registered_tools(server.mcp).items():
        if registry.policy(name).inherit_run:
            assert "run_id" in tool.parameters["properties"]


async def test_managed_notes_remain_readable_without_cross_run_upserts(tmp_path):
    async with _session(tmp_path, MOONMCP_COMPACT="1") as c:
        async def managed(run, tool, **args):
            result = await _ok(c, "run_execute", run_id=run, tool_name=tool, arguments=args,
                               result_mode="full")
            assert result["ok"] and result["requests"] == 0
            return result["data"]

        a, b = [(await _ok(c, "run_start", target=TARGET))["run"]["id"] for _ in range(2)]
        note = dict(kind="note", title="Chapter", target=TARGET)
        first = await managed(a, "memory_add", **note, body="draft A")
        second = await managed(b, "memory_add", **note, body="draft B")
        again = await managed(a, "memory_add", **note, body="revised A")
        assert first["id"] == again["id"] != second["id"]
        for run, entry, body in [(a, first, "revised A"), (b, second, "draft B")]:
            saved = await managed(run, "memory_get", item_id=entry["id"])
            assert saved["body"] == body and saved["run_id"] == run
            row, = (await managed(run, "memory_search", query="Chapter"))["results"]
            assert row["id"] == entry["id"] and row["body"] == body
    async with _session(tmp_path) as c:
        shared = await _ok(c, "memory_add", **note, body="shared")
        assert shared["id"] not in {first["id"], second["id"]}
        assert (await _ok(c, "memory_search", query="Chapter", run_id=""))["count"] == 1


async def test_binding_invalidates_prior_report_scope_cursor(tmp_path):
    async with _session(tmp_path) as c:
        run = (await _ok(c, "run_start", target=TARGET))["run"]["id"]
        saved = await _ok(c, "add_finding", run_id=run, target=TARGET,
                          title="Index", severity="info", evidence="page 3")
        await _ok(c, "label_finding", finding_id=saved["recorded"]["id"],
                  outcome="true_positive", actor="reader", reason="checked")
        before = await _ok(c, "run_brief", run_id=run, project="B", summary_only=True)
        assert before["report_review"]["ready"] == 1
        await _ok(c, "export_findings", run_id=run, project="A", ready_only=True, format="json")
        after = await _ok(c, "run_brief", run_id=run, project="B", since=before["changes"]["cursor"])
        assert after["report_review"]["project_scope"] == "mismatch"
        assert after["report_review"]["ready"] == 0 and after["changes"]["sections"] == ["analysis"]


def test_focused_source_budget_includes_only_own_review(monkeypatch):
    from moonmcp.report import references

    calls = []

    def lookup(prompt):
        calls.append(prompt)
        return {"content_hash": "a" * 64}

    def ref(name):
        return [{"ref": f"prompts/{name}.md", "content_hash": "a" * 64, "source_group": "notes"}]

    monkeypatch.setattr(references, "lookup", lookup)
    store = FlagStore()
    for i in range(33):
        store.record(PROJECT, TARGET, f"page {i}", ref(f"report-page-{i}"), run_id="a")
    calls.clear()
    rows = store.query(PROJECT, run_id="a", limit=50)["flags"]
    deferred, = [r for r in rows if r["needs_review"]]
    assert len(calls) == 32 and deferred["check_scope"] == "batch"
    assert deferred["source_checks"][0]["reason"] == "budget_exhausted"
    store.update(PROJECT, deferred["id"], "reviewed", "read", ref("report-review"))
    calls.clear()
    focused = store.get(PROJECT, deferred["id"])
    assert calls == [deferred["evidence"][0]["ref"].split("/")[1], "report-review.md"]
    assert focused["check_scope"] == "flag" and not focused["needs_review"]
    assert focused["review_source_checks"][0]["status"] == "matches"
    batch = store.query(PROJECT, run_id="a", limit=50)["flags"]
    assert next(item for item in batch if item["id"] == focused["id"])["needs_review"]
    store.close()
