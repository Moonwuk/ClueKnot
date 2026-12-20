"""Extracted families bind context per server and preserve legacy protocol data."""

import json
from types import SimpleNamespace

from moonmcp import pipeline, sdk, server
from moonmcp.audit import AuditLog
from moonmcp.families import memory, monitoring
from moonmcp.families import pipeline as pipeline_tools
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
                 "http_probe", "cve_lookup", "edge_map", "audit_log", "telemetry"):
        registered = sdk.get_registered(server.mcp, name)
        assert registered.fn is getattr(server, name)
        assert registered.fn.__module__.startswith("moonmcp.families.")
