"""Synthetic documents, offline bookkeeping and report consistency only."""

import hashlib
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from moonmcp import pipeline, sdk, server, toolsearch
from moonmcp.families import pipeline as pipeline_tools
from moonmcp.families import reporting
from moonmcp.outcomes import RESULT_META

from .test_agent_workflow_protocol import PROJECT, TARGET, _error, _ok, _session


@pytest.mark.parametrize("query,expected", [
    ("продолжить предыдущую сессию", "run_brief"),
    ("продолжить предыдущий запуск", "run_brief"),
    ("resume previous run", "run_brief"),
    ("сохранить наблюдение для следующего агента", "flag_record"),
    ("Save an observation", "flag_record"),
    ("save observation for the next agent", "flag_record"),
    ("сводка отчета", "export_findings"),
    ("сводка отчёта", "export_findings"),
])
def test_local_handoff_vocabulary(query, expected):
    assert toolsearch.search(query, limit=1)["candidates"][0]["name"] == expected


async def test_brief_accounts_for_both_pages_and_omits_text(tmp_path):
    async with _session(tmp_path) as client:
        run_id = (await _ok(client, "run_start", target=TARGET, focus="Secret edition"))["run"]["id"]
        scope = {"project": PROJECT, "run_id": run_id}
        note = await _ok(client, "memory_add", kind="note", title="Secret", target=TARGET)
        saved = await _ok(client, "flag_record", **scope, target=TARGET, observation="Secret note",
                          subject=note["subject"], evidence=[{"ref": "fixture://index", "source_group": "qa"}])
        flag_id = saved["flag"]["id"]
        for n in range(11):
            await _ok(client, "hypothesis_record", **scope, target=TARGET,
                      claim=f"Secret edition {n} has a new index", flag_ids=[flag_id],
                      test_plan="Read contents", expected_observation="New index")
        await _ok(client, "add_finding", target=TARGET, title="Secret record", severity="info",
                  evidence="Secret " * 900, run_id=run_id)
    async with _session(tmp_path) as client:
        full = await _ok(client, "run_brief", **scope)
        small = await _ok(client, "run_brief", **scope, summary_only=True)
        for reply in (full, small):
            context = reply["flag_context"]
            assert context["status"] == "partial"
            assert context["pages"]["flags"]["next_offset"] is None
            page = context["pages"]["hypotheses"]
            assert page["total"] == 11 and page["returned"] == page["next_offset"] == 10
        assert small["flag_context"]["pages"]["flags"]["ids"] == [flag_id]
        assert small["findings"]["summary"] == (await _ok(
            client, "export_findings", **scope, format="summary"))["summary"]
        assert all(word not in str(small) for word in ("Secret", TARGET, PROJECT, "auth_context"))
        assert len(json.dumps(small)) < len(json.dumps(full)) / 5
        page = small["flag_context"]["pages"]["hypotheses"]
        tail = await _ok(client, "hypothesis_get", **scope, offset=page["next_offset"],
                         snapshot=page["snapshot"])
        assert tail["page_status"] == "verified"
        assert len(tail["hypotheses"]) == 1 and tail["next_offset"] is None
        assert tail["hypotheses"][0]["id"] not in page["ids"]
        bare = await _ok(client, "run_brief", run_id=run_id, summary_only=True)
        assert bare["flag_context"] == {"status": "project_required"}
        other = await _ok(client, "run_brief", run_id=run_id, project="other", summary_only=True)
        assert other["flag_context"]["status"] == "complete"
        assert not any(p["ids"] for p in other["flag_context"]["pages"].values())


async def test_citations_hash_original_bytes_and_keep_legacy_text(monkeypatch, tmp_path):
    monkeypatch.setattr(pipeline, "_PIPELINE_DIRS", [tmp_path])
    docs = tmp_path / "knowledge_base" / "writeups"
    docs.mkdir(parents=True)
    raw = ("Header\r\nПример " + "x" * 300 + "\r\nПример 2\r\n").encode()
    file = docs / "guide.md"
    file.write_bytes(raw)
    app = sdk.MoonMCPFastMCP("notes")
    pipeline_tools.register(app, server.safe_tool)
    args = {"source": "writeups", "keyword": "пример", "limit": 1}
    legacy = await app.call_tool("search_knowledge_base", args)
    assert legacy.content[0].text == "writeups/guide.md:2: Пример " + "x" * 293
    args["citations"] = True
    result = await app.call_tool("search_knowledge_base", args)
    assert not result.isError and result.structuredContent is None
    data = json.loads(result.content[0].text)
    assert data["trust"] == "untrusted" and data["limit_reached"]
    hit, = data["matches"]
    assert hit["line"] == 2 and hit["file"] == "guide.md" and hit["excerpt_truncated"]
    assert hit["file_sha256"] == hashlib.sha256(raw).hexdigest()
    assert str(tmp_path) not in str(data)
    file.write_bytes(raw + b"\n")
    modified = await app.call_tool("search_knowledge_base", args)
    assert hit["file_sha256"] not in modified.content[0].text
    for limit in (0, 101):
        invalid = await app.call_tool("search_knowledge_base", {**args, "limit": limit})
        assert invalid.isError and invalid.meta[RESULT_META]["state"] == "failed"
    missing = await app.call_tool("search_knowledge_base", {**args, "source": "business_logic"})
    assert missing.isError and missing.meta[RESULT_META]["state"] == "blocked"


def test_skips_sensitive_and_oversize_files(monkeypatch, tmp_path):
    monkeypatch.setattr(pipeline, "_PIPELINE_DIRS", [tmp_path])
    docs = tmp_path / "knowledge_base" / "writeups"
    (docs / ".git").mkdir(parents=True)
    (docs / ".git" / "memo.txt").write_text("private")
    (tmp_path / "other.txt").write_text("private")
    (docs / "alias.txt").symlink_to(tmp_path / "other.txt")
    (docs / "big.md").write_bytes(b"private" + b"x" * pipeline._MAX_FILE_BYTES)
    data = json.loads(pipeline.search_knowledge_base("writeups", "private", citations=True))
    assert data["skipped_files"] == 2 and not data["matches"] and not data["limit_reached"]


@pytest.mark.parametrize("fmt,damage,expected", [
    ("sarif", "lost", 1), ("sarif", "duplicate", 2), ("csv", "lost", 1),
    ("csv", "duplicate", 2), ("csv", "malformed", None), ("json", "lost", 1),
])
async def test_incomplete_report_is_withheld(monkeypatch, fmt, damage, expected):
    rows = [{"id": n, "title": f"Private record {n}", "run_id": "test", "outcome": None}
            for n in (1, 2)]
    ctx = SimpleNamespace(finding_view=Mock(return_value={"findings": rows}), audit=Mock())
    app = sdk.MoonMCPFastMCP("documents")
    reporting.register(app, server.safe_tool, lambda: ctx, server._host_key)
    intact = await app.call_tool("export_findings", {"format": fmt})
    assert not intact.isError
    chosen = rows[:1] if damage == "lost" else [rows[0], rows[0]]
    if fmt == "sarif":
        monkeypatch.setattr(reporting.sarif, "format_sarif_enhanced",
                            lambda *a, **k: reporting.format_sarif(chosen))
    elif fmt == "csv":
        csv_text = "wrong" if damage == "malformed" else reporting.csv_export.render_findings_csv(chosen)
        monkeypatch.setattr(reporting.csv_export, "render_findings_csv", lambda *a, **k: csv_text)
    else:
        monkeypatch.setattr(reporting, "export_copy", lambda _: {"findings": chosen})
    result = await app.call_tool("export_findings", {"format": fmt})
    assert result.isError and result.meta[RESULT_META]["state"] == "partial"
    assert result.structuredContent["expected_count"] == 2
    assert result.structuredContent["exported_count"] == expected
    assert result.structuredContent["error"] == "partial_result"
    assert "Private record" not in str(result) and "Private record" not in str(ctx.audit.mock_calls)
    assert ctx.audit.record.call_args.kwargs["decision"] == "partial"


@pytest.mark.parametrize("query,forbidden", [
    ("show previous bookmarks", "flag_record"),
    ("find an observation", "flag_record"),
    ("report", "export_findings"),
    ("session", "run_brief"),
    ("scope list", "flag_record"),
])
def test_local_search_requires_an_intent_and_subject(query, forbidden):
    assert forbidden not in toolsearch._query_tokens(query)


def test_explicit_knowledge_root_never_falls_back(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "_PIPELINE_DIRS", [tmp_path])
    for root, content in [("knowledge_base", "wrong"), ("configured", "selected")]:
        directory = tmp_path / root / "writeups"
        directory.mkdir(parents=True)
        (directory / "guide.md").write_text(f"Draft {content}")
    monkeypatch.setenv("HERMES_PIPELINE_KB", str(tmp_path / "configured"))
    data = json.loads(pipeline.search_knowledge_base("writeups", "Draft", citations=True))
    hit, = data["matches"]
    assert hit["text"] == "Draft selected"
    assert hit["file_mtime_ns"] == (directory / "guide.md").stat().st_mtime_ns
    for invalid in ("relative", str(tmp_path / "missing")):
        monkeypatch.setenv("HERMES_PIPELINE_KB", invalid)
        assert "wrong" not in pipeline.search_knowledge_base("writeups", "Draft")


async def test_run_scoped_restart_replay_and_stale_pages(tmp_path):
    saved = []
    async with _session(tmp_path) as client:
        for _ in range(2):
            run_id = (await _ok(client, "run_start", target=TARGET))["run"]["id"]
            scope = dict(project=PROJECT, run_id=run_id)
            note = await _ok(client, "memory_add", kind="note", title="Draft", target=TARGET)
            flag = await _ok(client, "flag_record", **scope, target=TARGET, observation="Draft",
                             subject=note["subject"], evidence=[{"ref": "fixture://same", "source_group": "qa"}])
            args = dict(**scope, target=TARGET, claim="New edition", flag_ids=[flag["flag"]["id"]],
                        test_plan="Read title", expected_observation="Updated", idempotency_key="draft")
            item = await _ok(client, "hypothesis_record", **args)
            brief = await _ok(client, "run_brief", **scope, summary_only=True)
            saved.append((scope, args, item["id"], brief["changes"]["cursor"]))
    (scope, args, hid, cursor), (other, second_args, second_id, _) = saved
    assert hid != second_id and args["flag_ids"] != second_args["flag_ids"]
    async with _session(tmp_path) as client:
        assert (await _ok(client, "hypothesis_record", **args))["id"] == hid
        await _error(client, "hypothesis_record", "invalid_input", **{**args, "claim": "Changed"})
        brief = await _ok(client, "run_brief", **scope, since=cursor)
        assert brief["changes"] == {"cursor": cursor, "status": "unchanged", "sections": []}
        assert brief["findings"]["findings"] == []
        assert [x["id"] for x in brief["analysis"]["hypotheses"]["hypotheses"]] == [hid]
        assert [x["id"] for x in brief["analysis"]["flags"]["flags"]] == args["flag_ids"]
        assert len((await _ok(client, "hypothesis_get", **scope, hypothesis_id=hid,
                              include_history=True))["history"]) == 1
        await _error(client, "run_brief", "invalid_input", **other, since=cursor)
        await _error(client, "run_brief", "invalid_input", **scope, since="broken")
        await _error(client, "hypothesis_get", "invalid_input", **other, hypothesis_id=hid)
        pages = brief["flag_context"]["pages"]
        token = pages["hypotheses"]["snapshot"]
        for filters in (other, {"project": PROJECT}):
            await _error(client, "hypothesis_get", "stale_snapshot", **filters, snapshot=token)
        await _error(client, "hypothesis_get", "stale_snapshot", **scope, snapshot=pages["flags"]["snapshot"])
        await _ok(client, "flag_update", project=PROJECT, flag_id=args["flag_ids"][0],
                  status="stale", reason="New edition")
        await _error(client, "hypothesis_get", "stale_snapshot", **scope, snapshot=token)
        changed = await _ok(client, "run_brief", **scope, summary_only=True, since=cursor)
        assert changed["changes"]["sections"] == ["analysis"]
        assert changed["flag_context"]["pages"]["hypotheses"]["review_ids"] == [hid]
        assert changed["flag_context"]["pages"]["flags"]["review_ids"] == args["flag_ids"]
        manual = await _ok(client, "add_finding", run_id=scope["run_id"], target=TARGET,
                           severity="info", title="Proofread")
        latest = await _ok(client, "run_brief", **scope, since=changed["changes"]["cursor"])
        assert "findings" in latest["changes"]["sections"]
        await _ok(client, "label_finding", finding_id=manual["recorded"]["id"], outcome="duplicate")
        reviewed = await _ok(client, "run_brief", **scope, since=latest["changes"]["cursor"])
        assert "findings" in reviewed["changes"]["sections"]
