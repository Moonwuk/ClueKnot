"""Offline regression checks for local state, counters and import boundaries."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from moonmcp import agent_state, insights, report_transport, strix_adapted
from moonmcp.report import counters

ROOT = Path(__file__).resolve().parents[1]


def test_snapshot_is_independent_of_the_runtime():
    assert strix_adapted.AgentGraph is agent_state.AgentGraph
    assert strix_adapted.Status is agent_state.Status
    tree = agent_state.AgentGraph()
    assert tree.render_tree() == "(no agents)"
    tree.register("p", "Parent")
    tree.register("b", "Second", "p")
    tree.register("a", "First", "p")
    tree.update_status("a", "waiting")
    tree.update_status("b", "completed")
    tree.set_metadata("p", "revision", 2)
    assert tree.active_count() == 2
    assert tree.render_tree("a").splitlines() == [
        "- [running] Parent (p)", "  - [waiting] First (a) ← you", "  - [completed] Second (b)",
    ]
    snap = tree.snapshot()
    tree.trigger_budget_stop()
    tree.set_metadata("p", "revision", 3)
    assert tree.budget_stopped and not snap["budget_stopped"]
    assert snap["metadata"]["p"]["revision"] == 2
    assert json.loads(json.dumps(snap)) == snap


def test_counts_keep_their_public_imports_and_wire_encoding():
    for name in ("FIELDS", "VERSION", "aggregate", "junit", "otlp", "prometheus"):
        assert getattr(insights, name) is getattr(counters, name)
    assert report_transport.encode is counters.encode
    assert counters.encode({"z": 1, "a": "Я"}) == b'{"a":"\\u042f","z":1}'
    with pytest.raises(ValueError):
        counters.encode({"x": float("nan")})
    data = {"version": counters.VERSION, "counts": dict.fromkeys(counters.FIELDS, 0)}
    assert counters.aggregate(data) == data
    assert "moonmcp_calls 0\n" in counters.prometheus(data)
    assert 'skipped="3"' in counters.junit(data)
    with pytest.raises(ValueError):
        counters.aggregate({**data, "text": "private"})


@pytest.mark.parametrize(("modules", "absent"), [
    (["agent_state", "report.counters"], ["insights", "report_transport", "strix_adapted", "server"]),
    (["journal_checks", "journal_access"], ["report_transport", "insights", "server"]),
    (["report_transport", "reader_federation"], ["insights", "server"]),
    (["insights"], ["report_transport", "reader_federation", "server"]),
    (["journal_state"], ["context", "server", "net.http"]),
    (["serialization"], ["context", "server"]),
    (["result_status"], ["sdk", "outcomes", "server"]),
    (["sdk"], ["outcomes", "server"]),
    (["visibility"], ["context", "server", "journal_state"]),
    (["report.editorial"], ["findings", "server"]),
    (["outcomes", "sdk"], ["server"]),
    (["sdk", "outcomes"], ["server"]),
    (["report.editorial", "findings"], ["server"]),
    (["findings", "report.editorial"], ["server"]),
    (["families.composition", "families.discovery", "toolspec", "toolsearch", "agent_tools"], ["server"]),
])
def test_local_imports_do_not_load_unrelated_services(tmp_path, modules, absent):
    script = """
import importlib, json, os, sys
sys.path.insert(0, sys.argv[1])
os.environ['MOONMCP_STATE_DIR'] = sys.argv[2]
for name in json.loads(sys.argv[3]):
    importlib.import_module('moonmcp.' + name)
for name in json.loads(sys.argv[4]):
    assert 'moonmcp.' + name not in sys.modules, name
"""
    state = tmp_path / "journal"
    subprocess.run([sys.executable, "-I", "-B", "-c", script, str(ROOT), str(state),
                    json.dumps(modules), json.dumps(absent)], cwd=tmp_path, check=True, timeout=30)
    assert not state.exists()


def test_audit_attribution_is_explicit_at_each_call_site():
    import ast

    tree = ast.parse((ROOT / "moonmcp/server.py").read_bytes())
    checked = 0
    for handler in tree.body:
        if not isinstance(handler, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in ast.walk(handler):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            if node.func.id != "_require_scope":
                continue
            names = [kw.value for kw in node.keywords if kw.arg == "tool"]
            assert len(names) == 1, handler.name
            if handler.name == "active_tool":
                assert ast.unparse(names[0]) == "func.__name__"
            else:
                assert isinstance(names[0], ast.Constant) and names[0].value == handler.name
            checked += 1
    assert checked > 0


async def test_denial_uses_supplied_audit_name_without_inspecting_the_stack(monkeypatch):
    from types import SimpleNamespace

    from moonmcp import server
    from moonmcp.audit import AuditLog

    ctx = SimpleNamespace(settings=SimpleNamespace(allow_intrusive=False), audit=AuditLog())
    monkeypatch.setattr(server, "get_context", lambda: ctx)
    with pytest.raises(TypeError, match="tool"):
        await server._require_scope("fixture.invalid", intrusive=True)
    for name, logged in (("server_status", "server_status"), ("free text", "other")):
        with pytest.raises(server.ToolBlocked):
            await server._require_scope("fixture.invalid", tool=name, intrusive=True)
        event, = ctx.audit.recent(1)
        assert event["decision"] == "deny" and event["tool"] == logged


@pytest.mark.parametrize("first", ["toolspec", "server"])
def test_legacy_metadata_uses_the_same_filtered_app_in_both_import_orders(tmp_path, first):
    """The implicit fallback may load the default app. Reading local names needs no database."""
    script = """
import importlib, os, sys
sys.path.insert(0, sys.argv[1])
os.environ.update(MOONMCP_STATE_DIR=sys.argv[2], MOONMCP_PROFILE="",
                  MOONMCP_COMPACT="0", MOONMCP_EXPOSE_TOOLS="audit_log", MOONMCP_HIDE_TOOLS="")
importlib.import_module("moonmcp." + sys.argv[3])
if sys.argv[3] == "toolspec":
    assert "moonmcp.server" not in sys.modules
from moonmcp import toolspec
original = toolspec.registry()
from moonmcp import registry, server
assert set(original) == registry.ORIENTATION_TOOLS | {"audit_log"}
assert list(original) == list(toolspec.registry(server=server.mcp))
assert toolspec.describe("export_csv")["error"] == "tool_unavailable"
"""
    directory = tmp_path / "unused"
    subprocess.run([sys.executable, "-I", "-B", "-c", script, str(ROOT), str(directory), first],
                   cwd=tmp_path, check=True, timeout=45)
    assert not directory.exists()
