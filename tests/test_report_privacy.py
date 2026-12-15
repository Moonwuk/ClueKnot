"""Only synthetic local data. Exercise final bytes as well as structured fields."""

import csv
import io
import json
from copy import deepcopy

import pytest

from moonmcp import obsidian, reporting, strix_adapted
from moonmcp.report.privacy import EVIDENCE_LIMIT, TRUNCATED, counts_only, export_copy, redact

from .test_agent_workflow_protocol import PROJECT, TARGET, _observation, _ok, _session


@pytest.mark.parametrize("text", [
    "editor+canary@example.invalid", "Authorization: Basic canary", "Bearer canary",
    "Cookie: a=1; id=canary", "Set-Cookie: id=canary; Secure",
    'data {"password": "space canary", "role": 1}', "X-Api-Key: canary",
    "https://user:canary@example.invalid/path?access_token=canary&b=3",
    "-----BEGIN RSA PRIVATE KEY-----\ncanary\n-----END RSA PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----\ncanary", "client_secret=canary",
])
def test_redaction(text):
    assert "canary" not in redact(text)


def test_same_preview_in_files_locations_and_markdown(tmp_path):
    text = "line one\nline two\n" + "x" * 1900 + "\npassword=" + "canary" * 40 + "\n" + "z" * 500
    row = dict(id=45, title="editor+canary@example.invalid", detail="Cookie: id=canary",
               target="https://user:canary@local.invalid/item", evidence=text,
               severity="low", run_id="run-a", outcome="duplicate", source="Bearer canary")
    original = deepcopy(row)
    report = {"target": row["target"], "findings": [row]}
    preview = export_copy(row)["evidence"]
    assert len(preview) == EVIDENCE_LIMIT and preview.endswith(TRUNCATED)
    assert "[redacted]" in preview and "canary" not in preview
    assert export_copy({"evidence": "界" * EVIDENCE_LIMIT})["evidence"] == "界" * EVIDENCE_LIMIT
    for render in (reporting.format_sarif, strix_adapted.format_sarif_enhanced):
        doc = render([row])
        assert "canary" not in json.dumps(doc)
        run, = doc["runs"]
        assert "informationUri" not in run["tool"]["driver"]
        assert run["results"][0]["properties"]["evidence"] == preview
    md = reporting.format_markdown(report)
    assert "> line one\n> line two" in md and TRUNCATED in md and "canary" not in md
    assert "canary" not in strix_adapted.render_vulnerability_md(row)
    assert "canary" not in strix_adapted.render_findings_csv([row])
    obsidian.build_vault(str(tmp_path), engagement="editor+canary@example.invalid", findings=[row])
    for path in tmp_path.rglob("*"):
        assert "canary" not in str(path.relative_to(tmp_path))
        if path.is_file():
            assert "canary" not in path.read_text(encoding="utf-8")
    assert preview in next((tmp_path / "Findings").glob("*.md")).read_text(encoding="utf-8")
    assert row == original


def test_summary_uses_closed_categories_and_csv_cells_are_text():
    row = {"severity": "private", "outcome": "personal", "title": " \t=1+2", "detail": "@note"}
    assert counts_only([row]) == {"total": 1, "by_severity": {"other": 1}, "by_outcome": {"other": 1}}
    cells, = csv.DictReader(io.StringIO(strix_adapted.render_findings_csv([row])))
    assert cells["title"] == "' \t=1+2" and cells["endpoint"] == "'@note"
    assert counts_only([{"outcome": ""}, {"outcome": "unknown"}])["by_outcome"] == {
        "unlabelled": 1, "unknown": 1}
    cells, = csv.DictReader(io.StringIO(strix_adapted.render_findings_csv([{"title": "a\r=b"}])))
    assert cells["title"] == "a\n=b"


async def test_second_client_can_export_without_changing_originals(tmp_path):
    evidence = "draft\nAuthorization: Bearer canary\n" + "x" * 2100
    async with _session(tmp_path) as writer:
        run = (await _ok(writer, "run_start", target=TARGET))["run"]["id"]
        saved = await _ok(writer, "add_finding", run_id=run, target=TARGET, title="Draft",
                          detail="editor+canary@example.invalid", evidence=evidence, severity="info")
        fid = saved["recorded"]["id"]
        event, = (await _ok(writer, "audit_log", event="add_finding"))["events"]
        assert event["finding_id"] == fid and event["severity"] == "info"
        assert not {"target", "title", "detail", "evidence"}.intersection(event)
        flag = await _ok(writer, "flag_record", **_observation(subject=saved["subject"], run_id=run))
        await _ok(writer, "label_finding", finding_id=fid, outcome="duplicate",
                  actor="reviewer", reason="private reason")
        await _ok(writer, "add_finding", target=TARGET, title="Other", severity="low")
    tools = "list_findings,export_findings,render_finding_md,finding_history,export_csv,audit_log"
    async with _session(tmp_path, MOONMCP_EXPOSE_TOOLS=tools) as reader:
        selected = dict(run_id=run, project=PROJECT)
        summary = await _ok(reader, "export_findings", format="summary", **selected)
        assert summary == {"format": "summary", "summary": {
            "total": 1, "by_severity": {"info": 1}, "by_outcome": {"duplicate": 1}}}
        data = await _ok(reader, "export_findings", format="json", **selected)
        row, = data["findings"]
        assert row["subject"] == saved["subject"] and row["run_id"] == run
        assert row["outcome"] == "duplicate" and row["flags"][0]["id"] == flag["flag"]["id"]
        assert row["evidence"].endswith(TRUNCATED)
        exports = [data, await _ok(reader, "export_csv"),
                   await _ok(reader, "render_finding_md", finding_id=fid)]
        for fmt in ("csv", "sarif"):
            exports.append(await _ok(reader, "export_findings", format=fmt, **selected))
        assert "canary" not in str(exports) and "private reason" not in str(exports)
        events = (await _ok(reader, "audit_log", event="export_findings"))["events"]
        assert {event["format"] for event in events} == {"summary", "json", "csv", "sarif"}
        assert all(event["count"] == 1 for event in events)
        assert all(set(event) == {"ts", "event", "tool", "decision", "format", "count"}
                   for event in events)
        listed = await _ok(reader, "list_findings", **selected)
        assert listed["findings"][0]["evidence"] == evidence
        history = await _ok(reader, "finding_history", finding_id=fid)
        assert "private reason" in str(history) and "reviewer" in str(history)
