"""Saved-report review. All data is synthetic and no external programs are needed."""

import json

import pytest

from moonmcp import server
from moonmcp.report import external

from .test_agent_workflow_protocol import TARGET, _error, _ok, _session

TOOL = "review_external_report"
ENV = "MOONMCP_REPORTS_DIR"
SELECT = {"source": "strix", "report_id": "edition-1"}


def save(folder, name, data):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(json.dumps(data), encoding="utf-8")


@pytest.fixture
def reports(tmp_path, monkeypatch):
    root = tmp_path / "private-library"
    monkeypatch.setenv(ENV, str(root))
    folder = root / "strix" / "edition-1"
    save(folder, "run.json", {"run_id": "private-run", "status": "completed",
                              "instruction": "private text", "llm_usage": {"cost": 1.25}})
    save(folder, "coverage.json", {
        "run_id": "private-run", "completeness": {"complete": True, "scan_status": "completed"},
        "summary": {"surfaces_reviewed": 0, "gaps": 1, "findings_filed": 1},
        "entries": [], "gaps": [{"detail": "private note"}], "machine_observed": {"findings_filed": 1},
    })
    save(folder, "vulnerabilities.json", [{"id": "private-1", "severity": "low", "title": "private"}])
    save(root / "sarif" / "edition-2", "findings.sarif", {"version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": "private"}}, "invocations": [{"executionSuccessful": True}],
         "results": [{"message": {"text": "private"}},
                     {"message": {"text": "private"}, "kind": "pass", "level": "none"}]},
        {"tool": {"driver": {"name": "private"}}, "invocations": [{"executionSuccessful": False}],
         "results": [{"kind": "review", "message": {"text": "private"}, "level": "none"},
                     {"kind": "fail", "message": {"text": "private"}, "level": "error"}]},
    ]})
    return root


async def test_stdio_discovery_counts_revision_and_no_journal_mutation(reports, tmp_path):
    async with _session(tmp_path / "state", **{ENV: str(reports)}) as client:
        tools = [tool for tool in (await client.list_tools()).tools if tool.name == TOOL]
        tool, = tools
        assert tool.annotations.readOnlyHint and not tool.annotations.openWorldHint
        assert tool.outputSchema and set(tool.inputSchema["properties"]) == {
            "source", "report_id", "expected_revision"}
        assert await _ok(client, TOOL) == {"configured": True, "sources": ["sarif", "strix"]}
        catalog = await _ok(client, TOOL, source="strix")
        assert catalog == {"source": "strix", "report_ids": ["edition-1"], "truncated": False}
        first = await _ok(client, TOOL, **SELECT)
        assert first["trust"] == "untrusted" and "private" not in str(first)
        summary = first["summary"]
        assert summary["record_complete"] and summary["gaps"] == 1
        assert summary["reported_items"] == 0 and summary["reported_cost_usd"] == 1.25
        assert summary["levels"] == {"low": 1} and summary["reported_findings"] == 1
        pin = first["revision"]
        assert await _ok(client, TOOL, **SELECT, expected_revision=pin) == first
        save(reports / "strix" / "edition-1", "vulnerabilities.json",
             [{"id": "private-1", "severity": "low", "title": "private change"}])
        await _error(client, TOOL, "stale_snapshot", **SELECT, expected_revision=pin)
        assert (await _ok(client, TOOL, **SELECT))["revision"] != pin
        assert (await _ok(client, "list_findings"))["summary"]["total"] == 0


async def test_compact_search_and_zero_requests(reports, tmp_path):
    async with _session(tmp_path / "state", MOONMCP_COMPACT="1", **{ENV: str(reports)}) as client:
        for query in ("strix", "внешний отчёт strix", "SARIF"):
            result = await _ok(client, "tool_search", query=query)
            assert result["candidates"][0]["name"] == TOOL
        desc = await _ok(client, "tool_describe", name=TOOL)
        assert desc["request_accounting"] == "local"
        run = (await _ok(client, "run_start", target=TARGET))["run"]["id"]
        result = await _ok(client, "run_execute", run_id=run, tool_name=TOOL,
                           arguments={"source": "sarif", "report_id": "edition-2"})
        assert result["ok"] and result["requests"] == 0 and "private" not in str(result)
        summary = result["data"]["summary"]
        assert summary["process_status"] == "failed"
        assert summary["reported_findings"] == 2 and summary["gaps"] is None
        assert summary["levels"] == {"warning": 1, "error": 1}
        assert summary["result_kinds"] == {"pass": 1, "review": 1, "fail": 2}


async def test_hidden_tool_is_unavailable_even_by_name(reports, tmp_path):
    async with _session(tmp_path / "state", MOONMCP_HIDE_TOOLS=TOOL, **{ENV: str(reports)}) as c:
        assert TOOL not in {tool.name for tool in (await c.list_tools()).tools}
        await _error(c, "tool_describe", "tool_unavailable", name=TOOL)
        await _error(c, TOOL, **SELECT)


async def test_new_reader_needs_no_client_or_dispatch_change(reports, monkeypatch):
    def books(documents):
        assert set(documents) == {"summary.json"}
        return {"process_status": "unknown", "reported_findings": documents["summary.json"]["typos"],
                "count_source": "summary", "levels": {}}

    monkeypatch.setitem(external.ADAPTERS, "books", external.Adapter(("summary.json",), books))
    folder = reports / "books" / "edition-3"
    save(folder, "summary.json", {"typos": 5, "comment": "private text"})
    save(folder, "ignored.json", {"typos": 0})
    assert (await server.review_external_report())["sources"] == ["books", "sarif", "strix"]
    assert (await server.review_external_report("books"))["report_ids"] == ["edition-3"]
    result = await server.review_external_report("books", "edition-3")
    assert result["summary"]["reported_findings"] == 5
    assert result["trust"] == "untrusted" and "private" not in str(result)
    assert (await server.review_external_report("books", "edition-3", result["revision"])) == result
    save(folder, "summary.json", {"typos": -1})
    assert external.review("books", "edition-3")["error"] == "invalid_report"


def test_readers_cannot_disclose_arbitrary_text_or_request_paths(reports, monkeypatch):
    with pytest.raises(ValueError):
        external.Adapter(("../summary.json",), dict)
    unsafe = external.Adapter(("run.json",), lambda docs: {
        "process_status": "completed", "reported_findings": 0, "levels": {},
        "count_source": "index", "comment": docs["run.json"]["instruction"],
    })
    monkeypatch.setitem(external.ADAPTERS, "strix", unsafe)
    result = external.review(**SELECT)
    assert result["error"] == "invalid_report" and "private" not in str(result)


def test_unknown_is_distinct_from_zero_and_incomplete(reports):
    folder = reports / "strix" / "edition-1"
    (folder / "vulnerabilities.json").unlink()
    summary = external.review(**SELECT)["summary"]
    assert summary["reported_findings"] == 1 and summary["count_source"] == "summary"
    assert summary["levels"] == {}
    (folder / "coverage.json").unlink()
    save(folder, "run.json", {"run_id": "private", "status": "interrupted"})
    summary = external.review(**SELECT)["summary"]
    assert summary["process_status"] == "interrupted" and summary["record_complete"] is None
    assert summary["reported_findings"] is None and summary["count_source"] == "unknown"
    save(folder, "vulnerabilities.json", [])
    summary = external.review(**SELECT)["summary"]
    assert summary["reported_findings"] == 0 and summary["count_source"] == "index"
    assert summary["reported_items"] is None and summary["gaps"] is None


@pytest.mark.parametrize("filename,change", [
    ("run.json", {"run_id": "different"}),
    ("run.json", {"status": "running"}),
    ("run.json", {"llm_usage": {"cost": -1}}),
    ("run.json", {"llm_usage": {"cost": float("nan")}}),
    ("coverage.json", {"gaps": []}),
    ("coverage.json", {"machine_observed": {"findings_filed": True}}),
    ("coverage.json", {"schema_version": 2}),
    ("vulnerabilities.json", []),
    ("vulnerabilities.json", [{"id": ""}]),
])
def test_inconsistent_reports_are_withheld(reports, filename, change):
    folder = reports / "strix" / "edition-1"
    data = json.loads((folder / filename).read_text(encoding="utf-8"))
    save(folder, filename, data | change if isinstance(change, dict) else change)
    result = external.review(**SELECT)
    assert result["error"] == "invalid_report" and "private" not in str(result)


def test_duplicate_ids_and_duplicate_keys(reports):
    folder = reports / "strix" / "edition-1"
    (folder / "coverage.json").unlink()
    save(folder, "vulnerabilities.json", [{"id": "same"}, {"id": "same"}])
    assert external.review(**SELECT)["error"] == "invalid_report"
    (folder / "vulnerabilities.json").unlink()
    (folder / "run.json").write_bytes(b'{"run_id":"A","run_id":"B","status":"failed"}')
    assert external.review(**SELECT)["error"] == "invalid_report"


def test_inline_sarif_only_and_no_guessed_completion(reports):
    folder = reports / "sarif" / "edition-2"
    doc = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "private"}}, "results": []}]}
    save(folder, "findings.sarif", doc)
    summary = external.review("sarif", "edition-2")["summary"]
    assert summary["reported_findings"] == 0 and summary["process_status"] == "unknown"
    run = doc["runs"][0]
    for change in ({"results": None}, {"results": [{"message": {}, "kind": "private"}]},
                   {"invocations": [{"executionSuccessful": "False"}]},
                   {"externalPropertyFileReferences": {"results": [{"location": {"uri": "private"}}]}}):
        save(folder, "findings.sarif", {**doc, "runs": [run | change]})
        assert external.review("sarif", "edition-2")["error"] == "invalid_report"
    save(folder, "findings.sarif", {**doc, "version": "2.0.0"})
    assert external.review("sarif", "edition-2")["error"] == "invalid_report"


def test_moonmcp_sarif_uses_the_same_reader(reports):
    from moonmcp.reporting import format_sarif
    document = format_sarif([{"title": "private", "severity": "info", "id": 7}])
    save(reports / "sarif" / "edition-2", "findings.sarif", document)
    result = external.review("sarif", "edition-2")
    assert result["summary"]["levels"] == {"note": 1}
    assert "private" not in str(result)


async def test_configuration_and_input_are_explicit(reports, monkeypatch):
    for source, alias, pin in (("other", "", ""), ("", "edition-1", ""), ("../strix", "", ""),
                               ("strix", "../edition-1", ""), ("strix", "/private", ""),
                               ("strix", "c:\\private", ""), ("strix", "NUL", ""),
                               ("strix", "", "a" * 64), ("strix", "edition-1", "invalid")):
        result = await server.review_external_report(source, alias, pin)
        assert result["error"] == "invalid_input" and "private" not in str(result)
    monkeypatch.chdir(reports)
    monkeypatch.delenv(ENV)
    assert not external.review()["configured"]
    for path in ("", ".", str(reports / "missing")):
        monkeypatch.setenv(ENV, path)
        assert external.review(**SELECT)["error"] == "not_configured"


def test_catalog_is_bounded_and_skips_non_aliases(reports, monkeypatch):
    folder = reports / "strix"
    (folder / ".private").mkdir()
    (folder / "private.txt").touch()
    assert external.review("strix")["report_ids"] == ["edition-1"]
    monkeypatch.setattr(external, "_MAX_ENTRIES", 2)
    assert external.review("strix")["truncated"]


@pytest.mark.parametrize("relative", [".", "strix", "strix/edition-1", "strix/edition-1/run.json"])
def test_no_links(reports, relative):
    path = reports / relative
    original = path.rename(reports.parent / "private-original")
    try:
        path.symlink_to(original, target_is_directory=original.is_dir())
    except OSError:
        pytest.skip("symlinks unavailable")
    result = external.review(**SELECT)
    assert "error" in result and "private" not in str(result)
    if relative == "strix/edition-1":
        assert external.review("strix")["report_ids"] == []


def test_total_byte_limit_and_unstable_snapshot(reports, monkeypatch):
    folder = reports / "strix" / "edition-1"
    size = sum(path.stat().st_size for path in folder.iterdir())
    monkeypatch.setattr(external, "_MAX_BYTES", size - 1)
    assert external.review(**SELECT)["error"] == "unreadable_report"
    monkeypatch.setattr(external, "_MAX_BYTES", size)
    assert "summary" in external.review(**SELECT)
    snapshot = external._snapshot

    def change(*args):
        files = snapshot(*args)
        (folder / "coverage.json").unlink(missing_ok=True)
        return files

    monkeypatch.setattr(external, "_snapshot", change)
    assert external.review(**SELECT)["error"] == "stale_snapshot"
