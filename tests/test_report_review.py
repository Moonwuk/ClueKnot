"""Reproducible editorial handoffs across profiles and local server restarts."""

import csv
import hashlib
import io
import json
import sqlite3

import pytest

from moonmcp import sdk, server
from moonmcp.flags import FlagStore
from moonmcp.report import references

from .test_agent_workflow_protocol import PROJECT, TARGET, _error, _ok, _session


async def test_manual_journal_and_attributed_selection(tmp_path):
    async with _session(tmp_path) as c:
        run = (await _ok(c, "run_start", target=TARGET))["run"]["id"]
        scope = {"project": PROJECT, "run_id": run}
        first, second = [await _ok(c, "add_finding", target=TARGET, run_id=run, title=title,
                                   severity="high", evidence=evidence)
                         for title, evidence in [("Draft", "   "), ("Reviewed", "page 23")]]
        for item in (first, second):
            await _ok(c, "label_finding", finding_id=item["recorded"]["id"], outcome="true_positive")
        manual = await _ok(c, "export_findings", **scope, format="json")
        assert manual["summary"]["total"] == 2
        a, b = manual["findings"]
        assert a["review"]["blockers"] == ["missing_evidence", "missing_actor", "missing_reason"]
        assert not b["review"]["ready"] and b["review"]["has_evidence"]
        await _error(c, "export_findings", "invalid_input", run_id=run, ready_only=True)
        for _ in range(2):
            await _ok(c, "label_finding", finding_id=b["id"], outcome="true_positive",
                      actor="private editor", reason="private comparison")
        assert len((await _ok(c, "finding_history", finding_id=b["id"]))["decisions"]) == 2
        await _ok(c, "run_coverage_update", run_id=run, item="private chapter", status="blocked")
        for fmt in ("summary", "json", "csv", "sarif"):
            report = await _ok(c, "export_findings", **scope, format=fmt, ready_only=True)
            assert "private" not in str(report) and "Draft" not in str(report)
            selection = report["selection"]
            assert selection["selected"] == selection["withheld"] == 1
            assert selection["coverage"]["status"] == "partial" and selection["coverage"]["blocked"] == 1
            if fmt in {"summary", "json"}:
                assert report["summary"]["total"] == 1
            if fmt == "json":
                current, = report["findings"]
                assert current["id"] == b["id"] and current["review"]["ready"]
                assert selection["status"] == "baseline"
            elif fmt == "csv":
                row, = csv.DictReader(io.StringIO(report["csv"]))
                assert json.loads(row["review"])["ready"]
            elif fmt == "sarif":
                result, = report["sarif"]["runs"][0]["results"]
                assert result["properties"]["moonmcp"]["review"]["ready"]
                assert selection["status"] == "unchanged"
            else:
                assert "revision" not in selection
        assert (await _ok(c, "list_findings", **scope))["summary"]["total"] == 2


async def test_versioned_sources_after_restart_and_hidden_reader(tmp_path):
    folder = tmp_path / "prompts"
    folder.mkdir()
    fact, template = folder / "report-draft.md", folder / "report-style.md"
    fact.write_bytes(b"Private manuscript, 23 pages")
    template.write_bytes(b"Plain text")
    state = tmp_path / "state"
    config = {"HERMES_PIPELINE_KB": str(tmp_path)}
    async with _session(state, **config) as c:
        run = (await _ok(c, "run_start", target=TARGET))["run"]["id"]
        scope = {"project": PROJECT, "run_id": run}
        record = await _ok(c, "add_finding", run_id=run, title="Page count", target=TARGET,
                           severity="info", evidence="page numbering")
        fid = record["recorded"]["id"]
        await _ok(c, "label_finding", finding_id=fid, outcome="true_positive", actor="editor", reason="read")
        refs = []
        for source in (fact, template):
            ref = await _ok(c, "report_reference", prompt=source.name)
            refs.append(dict(source_group="editorial", ref=ref["source"], content_hash=ref["content_hash"]))
        refs[1]["role"] = "template"
        args = dict(**scope, subject=record["subject"], target=TARGET, observation="Draft", evidence=refs)
        flag = (await _ok(c, "flag_record", **args))["flag"]
        refs[0]["role"] = "fact"
        assert not (await _ok(c, "flag_record", **args))["created"]
        hypothesis = await _ok(c, "hypothesis_record", **scope, target=TARGET, claim="23 pages",
                               flag_ids=[flag["id"]], test_plan="Read the draft", expected_observation="23")
        hid = hypothesis["id"]
        await _ok(c, "hypothesis_update", project=PROJECT, hypothesis_id=hid,
                  status="supported", test_outcome="completed", reason="read", evidence=[refs[0]])
        baseline = await _ok(c, "run_brief", **scope, summary_only=True)
        assert baseline["report_review"]["ready"] == 1
        selected = await _ok(c, "export_findings", **scope, format="json", ready_only=True)
        assert selected["selection"]["selected"] == 1
        for n in range(11):
            await _ok(c, "flag_record", **scope, target=TARGET, observation=f"Note {n}",
                      evidence=[dict(ref="fixture://local", source_group="notes")])
        baseline = await _ok(c, "run_brief", **scope, summary_only=True)
        snapshot = baseline["flag_context"]["pages"]["hypotheses"]["snapshot"]
        assert flag["id"] not in baseline["flag_context"]["pages"]["flags"]["ids"]
    template.write_bytes(b"Bold headings")
    async with _session(state, **config) as c:
        brief = await _ok(c, "run_brief", **scope, summary_only=True, since=baseline["changes"]["cursor"])
        assert brief["changes"]["sections"] == ["analysis"]
        assert brief["flag_context"]["pages"]["hypotheses"]["review_ids"] == []
        assert brief["report_review"]["ready"] == 0
        await _error(c, "hypothesis_get", "stale_snapshot", **scope, snapshot=snapshot)
        style = (await _ok(c, "flag_get", project=PROJECT, flag_id=flag["id"]))["flag"]
        assert style["report_needs_review"] and not style["needs_review"]
        assert (await _ok(c, "hypothesis_get", **scope, hypothesis_id=hid))["effective_status"] == "supported"
        selected = await _ok(c, "export_findings", **scope, format="json", ready_only=True)
        assert selected["findings"] == [] and selected["selection"]["status"] == "changed"
        assert selected["selection"]["changed_source_flags"] == 1
        template.write_bytes(b"Plain text")
        fact.write_bytes(b"Private manuscript, 27 pages")
        new = await _ok(c, "run_brief", **scope, summary_only=True, since=brief["changes"]["cursor"])
        assert new["changes"]["status"] == "changed" and "Private" not in str(new)
        assert new["flag_context"]["pages"]["hypotheses"]["review_ids"] == [hid]
        item = await _ok(c, "hypothesis_get", **scope, hypothesis_id=hid)
        assert item["status"] == "supported" and item["effective_status"] == "stale"
        assert item["invalid_support"] == [flag["id"]]
        saved, = (await _ok(c, "list_findings", **scope))["findings"]
        assert saved["outcome"] == "true_positive" and saved["review"]["needs_review"]
        assert "Private" not in str(saved)
        assert (await _ok(c, "finding_history", finding_id=fid))["decisions"][0]["actor"] == "editor"
        fact.unlink()
        missing = (await _ok(c, "flag_get", project=PROJECT, flag_id=flag["id"]))["flag"]
        assert missing["source_checks"][0]["status"] == "unknown"
        assert missing["evidence"] == flag["evidence"]
        assert (await _ok(c, "run_brief", project="other", run_id=run))["analysis"]["flags"]["total"] == 0
    fact.write_bytes(b"Private manuscript, 23 pages")
    async with _session(state, **config, MOONMCP_HIDE_TOOLS="report_reference") as c:
        hidden = (await _ok(c, "flag_get", project=PROJECT, flag_id=flag["id"]))["flag"]
        assert all(r["status"] == "unknown" and r["current_hash"] is None for r in hidden["source_checks"])
        assert (await _ok(c, "export_findings", **scope, format="json", ready_only=True))["findings"] == []


async def test_portable_output_schemas_and_compact_discovery(tmp_path):
    async with _session(tmp_path) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
        assert tools["flag_search"].annotations.readOnlyHint
        assert not tools["flag_search"].annotations.openWorldHint
        assert tools["flag_record"].annotations is None and tools["export_findings"].annotations is None
        assert "snapshot" in tools["flag_search"].outputSchema["required"]
        assert "report_review" in tools["run_brief"].outputSchema["required"]
        assert "anyOf" in tools["export_findings"].outputSchema
    async with _session(tmp_path, MOONMCP_COMPACT="1") as c:
        compact = {t.name: t for t in (await c.list_tools()).tools}
        assert "flag_search" not in compact
        assert compact["run_brief"].outputSchema == tools["run_brief"].outputSchema
        assert (await _ok(c, "tool_describe", name="flag_search"))["output_schema"] == tools["flag_search"].outputSchema
    malformed = sdk.checked_result(sdk.get_registered(server.mcp, "run_brief"), {"run": "private text"})
    assert malformed["error"] == "output_validation_error" and "private text" not in str(malformed)


def test_limited_local_read_and_cve_versions(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_PIPELINE_KB", str(tmp_path))
    with sqlite3.connect(tmp_path / "nuclei_index.sqlite3") as db:
        db.execute("CREATE TABLE templates(id TEXT, severity TEXT)")
        db.execute("INSERT INTO templates VALUES ('CVE-2099-0001','low')")
    db.close()
    key = "CVE-2099-0001"
    digest = hashlib.sha256(f"{key}\nlow".encode()).hexdigest()
    item = dict(ref=f"nuclei_index.sqlite3#{key}", content_hash=digest, source_group="index")
    assert references.SourceChecks(True).review([item])["source_checks"][0]["status"] == "matches"
    with pytest.raises(ValueError, match="template"):
        FlagStore().record(PROJECT, TARGET, "Note", [{**item, "role": "template"}])
    seen = []
    monkeypatch.setattr(references, "lookup", lambda **args: seen.append(args) or {"content_hash": digest})
    checks = references.SourceChecks(True)
    assert not checks.review([{**item, "ref": "prompts/../report.md"}, {**item, "ref": "fixture://note"}])
    assert not seen
    out = checks.review([{**item, "ref": f"prompts/report-{n}.md"} for n in range(33)])
    assert len(seen) == 32 and out["source_checks"][-1]["status"] == "unknown"
    assert out["needs_review"]
