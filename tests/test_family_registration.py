"""Extracted families bind context per server and preserve legacy protocol data."""

import csv
import io
import json
from contextlib import ExitStack, contextmanager
from functools import cache
from types import SimpleNamespace

from moonmcp import pipeline, sdk, server
from moonmcp.audit import AuditLog
from moonmcp.config import Settings
from moonmcp.context import build_context
from moonmcp.families import memory, monitoring
from moonmcp.families import pipeline as pipeline_tools
from moonmcp.families.composition import JournalRegistration
from moonmcp.memory import MemoryStore
from moonmcp.telemetry.collector import TelemetryCollector


async def test_memory_family_registrations_do_not_share_context():
    stores = [MemoryStore(), MemoryStore()]
    try:
        applications = [sdk.MoonMCPFastMCP("first"), sdk.MoonMCPFastMCP("second")]
        exports = []
        for application, store in zip(applications, stores, strict=True):
            ctx = SimpleNamespace(memory=store)
            exports.append(memory.register(application, server.safe_tool,
                                           lambda ctx=ctx: ctx, server._host_key))
        created = await exports[0]["memory_add"]("note", "First context only", target="example.test")
        assert (await exports[0]["memory_get"](created["id"]))["title"] == "First context only"
        assert (await exports[1]["memory_get"](created["id"]))["error"] == "not_found"
        protocol = await applications[0].call_tool("memory_get", {"item_id": created["id"]})
        payload = protocol.model_dump(mode="json", by_alias=True)
        assert not payload["isError"]
        assert payload["structuredContent"]["title"] == "First context only"
        assert exports[0]["memory_get"] is not exports[1]["memory_get"]
    finally:
        for store in stores:
            store.close()


async def test_monitoring_readers_are_bound_to_their_application():
    first = SimpleNamespace(audit=AuditLog(), telemetry=TelemetryCollector())
    second = SimpleNamespace(audit=AuditLog(), telemetry=TelemetryCollector())
    first.audit.record("sample")
    first.audit.record("other")
    first.telemetry.record_request("GET", "https://project.test/items", 200, 0.12)

    def bind(name, ctx):
        app = sdk.MoonMCPFastMCP(name)
        read_audit = monitoring.register_audit_log(app, server.safe_tool, lambda: ctx)
        read_resource = monitoring.register_audit_resource(app, lambda: ctx)
        read_telemetry = monitoring.register_telemetry(app, server.safe_tool, lambda: ctx)
        return app, read_audit, read_resource, read_telemetry

    app, audit_log, audit_resource, telemetry = bind("first", first)
    _, other_audit, other_resource, other_telemetry = bind("second", second)
    assert (await audit_log(event="sample"))["count"] == 1
    assert (await audit_log(limit=1, event="sample"))["count"] == 0
    assert (await other_audit())["events"] == []
    assert json.loads(audit_resource())["events"] == first.audit.recent(200)
    assert json.loads(other_resource())["events"] == []
    assert (await telemetry())["requests_total"] == 1
    assert (await other_telemetry())["requests_total"] == 0

    description = next(t for t in await app.list_tools() if t.name == "telemetry")
    schema = description.model_dump(mode="json", by_alias=True)["inputSchema"]
    assert schema["properties"]["action"]["default"] == "stats"
    assert schema["properties"]["minutes"]["default"] == 10
    response = await app.call_tool("telemetry", {"action": " Timeline ", "minutes": 2})
    payload = response.model_dump(mode="json", by_alias=True)
    assert payload["structuredContent"] == {"events": first.telemetry.get_timeline(2), "minutes": 2}


async def test_pipeline_text_keeps_legacy_schema_and_wire_shape(monkeypatch, tmp_path):
    monkeypatch.setattr(pipeline, "_PIPELINE_DIRS", [tmp_path])
    application = sdk.MoonMCPFastMCP("pipeline")
    exports = pipeline_tools.register(application, server.safe_tool)
    assert isinstance(await exports["list_queue"](), str)
    before = await exports["list_queue"]()
    protocol = await application.call_tool("list_queue", {})
    assert protocol.content[0].text == before
    described = next(t for t in await application.list_tools() if t.name == "list_queue")
    assert described.model_dump(mode="json", by_alias=True).get("outputSchema") is None
    assert sdk.output_schema(sdk.get_registered(application, "list_queue")) is None


def test_family_imports_are_safe_without_loading_server(tmp_path):
    import os
    import subprocess
    import sys

    environment = dict(os.environ, MOONMCP_STATE_DIR=str(tmp_path / "unused-state"))
    code = """
import importlib, json, pkgutil, sys
from moonmcp import families
for module in pkgutil.walk_packages(families.__path__, families.__name__ + "."):
    importlib.import_module(module.name)
print(json.dumps({'server_loaded': 'moonmcp.server' in sys.modules}))
"""
    completed = subprocess.run([sys.executable, "-c", code], env=environment, check=True,
                               capture_output=True, text=True, timeout=15)
    assert json.loads(completed.stdout) == {"server_loaded": False}
    assert not (tmp_path / "unused-state").exists()


def test_registered_handlers_retain_python_exports():
    for name, tool in sdk.registered_tools(server.mcp).items():
        assert getattr(server, name) is tool.fn
    for name in ("memory_resource", "runs_resource", "findings_resource", "audit_resource"):
        assert callable(getattr(server, name))


def test_extracted_tools_remain_available_as_python_server_exports():
    for name in ("injection_info", "memory_brief", "run_start", "add_finding", "list_queue",
                 "http_probe", "cve_lookup", "edge_map", "audit_log", "telemetry",
                 "render_finding_md", "generate_remediation"):
        registered = sdk.get_registered(server.mcp, name)
        assert registered.fn is getattr(server, name)
        assert registered.fn.__module__.startswith("moonmcp.families.")


@contextmanager
def _journal_app(directory):
    with ExitStack() as stack:
        @cache
        def context():
            ctx = build_context(Settings(state_dir=str(directory)))
            for store in (ctx.memory, ctx.runs, ctx.findings, ctx.flags):
                stack.callback(store.close)
            return ctx

        app = sdk.MoonMCPFastMCP("journal")
        registration = JournalRegistration(app, server.safe_tool, context)
        registration.register_audit_log()
        registration.register_documents()
        registration.register_resources()
        registration.register_outputs()
        assert context.cache_info().currsize == 0
        yield app, context


async def _read(app, uri):
    result, = await app.read_resource(uri)
    return json.loads(result.content)


async def test_local_resources_are_lazy_isolated_and_survive_restart(tmp_path, monkeypatch):
    monkeypatch.delenv("MOONMCP_AUDIT_LOG", raising=False)
    first, second = tmp_path / "one", tmp_path / "two"
    with _journal_app(first) as (app, get_context), _journal_app(second) as (other, _):
        assert [str(row.uri) for row in await app.list_resources()] == [
            "findings://current", "audit://recent", "memory://recent", "runs://recent"]
        assert not first.exists() and not second.exists()
        assert (await _read(app, "findings://current"))["findings"] == []
        assert first.exists() and not second.exists()
        ctx = get_context()
        for idx in range(101):
            ctx.memory.add(kind="note", title=f"note {idx}")
        for idx in range(51):
            ctx.runs.create("fixture.test", focus=f"entry {idx}")
        for level in ("low", "high"):
            ctx.findings.add(target="fixture.test", severity=level, title=level)
        ctx.audit.record("sample")

        assert (await _read(other, "memory://recent"))["recent"] == []
        assert (await _read(other, "runs://recent"))["runs"] == []
        assert (await _read(other, "findings://current"))["findings"] == []
        assert (await _read(other, "audit://recent"))["events"] == []
        assert (await _read(app, "audit://recent"))["events"] == ctx.audit.recent(200)
        expected = {
            "memory://recent": {"stats": ctx.memory.stats(), "recent": ctx.memory.recent(100)},
            "runs://recent": {"runs": ctx.runs.list_runs(limit=50)},
            "findings://current": ctx.findings.as_dict(),
        }
        assert len(expected["memory://recent"]["recent"]) == 100
        assert len(expected["runs://recent"]["runs"]) == 50
        for uri, payload in expected.items():
            assert await _read(app, uri) == payload

    with _journal_app(first) as (reopened, _):
        for uri, payload in expected.items():
            assert await _read(reopened, uri) == payload


async def test_csv_export_uses_its_own_journal_and_audits_without_row_data(tmp_path, monkeypatch):
    from moonmcp import strix_adapted
    from moonmcp.report.csv_export import render_findings_csv

    assert strix_adapted.render_findings_csv is render_findings_csv
    assert server.export_csv.__module__ == "moonmcp.families.reporting"
    monkeypatch.delenv("MOONMCP_AUDIT_LOG", raising=False)
    header = "id,title,severity,timestamp,target,endpoint\n"
    empty = {"format": "csv", "count": 0, "csv": header}
    with _journal_app(tmp_path / "left") as (app, get_context), _journal_app(tmp_path / "right") as (other, _):
        ctx = get_context()
        ctx.findings.add(title="=private", severity="low", target="one.test")
        ctx.findings.add(title="Second, row", severity="high", target="one.test")
        ctx.findings.add(title="Different", severity="low", target="two.test")
        originals = ctx.findings.as_dict()

        async def export(application, **filters):
            result = await application.call_tool("export_csv", filters)
            wire = result.model_dump(mode="json", by_alias=True)
            assert not wire["isError"]
            assert json.loads(wire["content"][0]["text"]) == wire["structuredContent"]
            return wire["structuredContent"]

        assert await export(other) == empty
        assert not ctx.audit.recent(10)
        assert await export(app, target="two.test", severity="high") == empty
        selected = await export(app, target="one.test", severity="low")
        assert selected["count"] == 1
        assert selected["csv"].startswith(header)
        row, = csv.DictReader(io.StringIO(selected["csv"]))
        assert row["title"] == "'=private" and row["severity"] == "LOW"
        both = await export(app, target="one.test")
        assert [r["title"] for r in csv.DictReader(io.StringIO(both["csv"]))] == ["Second, row", "'=private"]
        events = ctx.audit.recent(10)
        assert sorted(event["count"] for event in events) == [0, 1, 2]
        for event in events:
            assert event == {"ts": event["ts"], "event": "export_csv", "tool": "export_csv",
                             "decision": "export", "count": event["count"]}
        assert ctx.findings.as_dict() == originals


async def test_documents_use_the_selected_journal_and_keep_records_intact(tmp_path, monkeypatch):
    from moonmcp.report import autofix

    monkeypatch.delenv("MOONMCP_AUDIT_LOG", raising=False)
    monkeypatch.setattr(autofix, "_CHEATSHEET_DIR", tmp_path / "empty")
    with _journal_app(tmp_path / "first") as (app, get_context), _journal_app(tmp_path / "second") as (other, second):
        ctx = get_context()
        row = ctx.findings.add(title="Only in first", severity="low", target="first.test", type="auth")
        originals = ctx.findings.as_dict()

        async def read(application, name, **options):
            result = await application.call_tool(name, {"finding_id": row.id, **options})
            wire = result.model_dump(mode="json", by_alias=True)
            return json.loads(wire["content"][0]["text"])

        for name in ("render_finding_md", "generate_remediation"):
            missing = await read(other, name)
            assert missing["error"] == "not_found"
        other_row = second().findings.add(title="Only in second", severity="info", target="second.test")
        assert other_row.id == row.id
        assert "Only in second" in (await read(other, "render_finding_md"))["markdown"]
        assert "Only in first" in (await read(app, "render_finding_md"))["markdown"]
        assert (await read(other, "generate_remediation"))["target"] == "second.test"
        document = await read(app, "generate_remediation")
        assert document["target"] == "first.test"
        assert "Authentication" in document["remediation"]
        assert "suggested_patch" not in document
        suggestion = await read(app, "generate_remediation", code_context="value = 1")
        assert "Suggested patch" in suggestion["suggested_patch"]
        assert ctx.findings.as_dict() == originals
        event, = ctx.audit.recent(10)
        assert event == {"ts": event["ts"], "event": "render_finding_md",
                         "tool": "render_finding_md", "decision": "export", "count": 1}
