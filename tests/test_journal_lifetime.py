"""Private temporary journals only. No external client, network or credentials."""

import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from moonmcp import journal_state, sdk, server, usage
from moonmcp.families.composition import JournalRegistration, journal_application
from moonmcp.journal_state import ContextOwner, journal_context


def _stores(view):
    return view.flags, view.runs, view.memory, view.findings


def _closed(stores):
    for store in stores:
        with pytest.raises(sqlite3.ProgrammingError):
            store._db.execute("SELECT 1")


def test_first_access_is_serialized_and_shutdown_releases_all_handles(tmp_path):
    root = tmp_path / "private"
    with journal_context(root) as read:
        assert not root.exists()
        barrier = Barrier(5)

        def first(_):
            barrier.wait(timeout=10)
            return read()

        with ThreadPoolExecutor(max_workers=5) as pool:
            views = list(pool.map(first, range(5)))
        assert all(view is views[0] for view in views)
        stores = _stores(read())
        for store in stores:
            assert store._db.execute("SELECT 1").fetchone()[0] == 1
    _closed(stores)
    with pytest.raises(RuntimeError, match="closed"):
        read()


def test_registration_and_duplicate_rejection_are_lazy(tmp_path):
    root = tmp_path / "unopened"
    with journal_context(root) as read:
        app = sdk.MoonMCPFastMCP("fixture")
        registration = JournalRegistration(app, server.safe_tool, read)
        registration.register_readers()
        names = list(sdk.registered_tools(app))
        assert names == ["audit_log", "render_finding_md", "generate_remediation", "export_csv", "telemetry"]
        with pytest.raises(ValueError, match="duplicate tool name"):
            registration.register_readers()
        assert list(sdk.registered_tools(app)) == names
    assert not root.exists()


def test_directory_and_audit_are_local_to_reader(tmp_path, monkeypatch):
    process_log = tmp_path / "process.jsonl"
    default = tmp_path / "process"
    monkeypatch.setenv("MOONMCP_AUDIT_LOG", str(process_log))
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(default))
    monkeypatch.setattr(server, "build_context", Mock(side_effect=AssertionError))
    with journal_context(tmp_path / "a") as left, journal_context(tmp_path / "b") as right:
        left().audit.record("local")
        assert left().audit.recent(1)[0]["event"] == "local"
        assert not right().audit.recent(1)
        assert left().telemetry is not right().telemetry
        assert not hasattr(left(), "http")
        assert not hasattr(left(), "auth")
    assert not process_log.exists() and not default.exists()


def test_late_open_failure_closes_earlier_connections_and_allows_retry(tmp_path, monkeypatch):
    previous = []
    with journal_context(tmp_path / "retry") as read:
        with monkeypatch.context() as patch:
            for cls in (journal_state.FindingsStore, journal_state.MemoryStore, journal_state.RunStore):
                def close(instance, original=cls.close):
                    previous.append(instance)
                    original(instance)
                patch.setattr(cls, "close", close)
            patch.setattr(journal_state, "FlagStore", Mock(side_effect=OSError("fixture")))
            with pytest.raises(OSError, match="fixture"):
                read()
            assert len(previous) == 3
            _closed(previous)
        assert read().findings.list() == []


def test_context_owner_closes_all_stores_once_when_one_close_fails():
    stores = [Mock() for _ in range(4)]
    stores[3].close.side_effect = RuntimeError("close failed")
    view = journal_state.JournalState(*stores, audit=Mock(), telemetry=Mock())
    owner = ContextOwner(lambda: view)
    assert owner.get() is view
    with pytest.raises(RuntimeError, match="close failed"):
        owner.close()
    owner.close()
    for store in stores:
        store.close.assert_called_once_with()


def test_stdio_shutdown_preserves_borrowed_state_and_resets_owned_state(monkeypatch):
    monkeypatch.delenv("MOONMCP_JOURNAL_PEERS", raising=False)
    monkeypatch.setattr(server, "_owner", ContextOwner(server._default_context))
    monkeypatch.setattr(server, "_CTX", None)
    owned = SimpleNamespace(close_journal=Mock(), flags=SimpleNamespace(), scope=Mock())
    borrowed = SimpleNamespace(close_journal=Mock())
    factory = Mock(return_value=owned)
    monkeypatch.setattr(server, "build_context", factory)

    def interrupted():
        assert server.get_context() is server.get_context() is owned
        raise RuntimeError("interrupted")

    monkeypatch.setattr(server.mcp, "run", interrupted)
    with pytest.raises(RuntimeError, match="interrupted"):
        server.run()
    owned.scope.seal.assert_called_once_with()
    owned.close_journal.assert_called_once_with()
    replacement = SimpleNamespace(close_journal=Mock(), flags=SimpleNamespace(), scope=Mock())
    factory.return_value = replacement
    monkeypatch.setattr(server.mcp, "run", server.get_context)
    server.run()
    replacement.scope.seal.assert_called_once_with()
    replacement.close_journal.assert_called_once_with()
    monkeypatch.setattr(server, "_CTX", borrowed)
    server.run()
    borrowed.close_journal.assert_not_called()
    assert factory.call_count == 2


def test_embedded_application_does_not_load_server_or_network_runtime(tmp_path):
    source = Path(__file__).resolve().parents[1]
    code = """
import asyncio, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from moonmcp import toolspec
from moonmcp.families.journal import journal_application

async def main():
    directory = Path("private")
    with journal_application(directory) as (app, read):
        assert len(await app.list_resources()) == 4
        assert [row.name for row in await app.list_tools()] == ["audit_log"]
        assert list(toolspec.registry(server=app)) == ["audit_log"]
        assert toolspec.describe("audit_log", server=app)["name"] == "audit_log"
        assert toolspec.describe("telemetry", server=app)["error"] == "tool_unavailable"
        assert not directory.exists()
        response = await app.call_tool("audit_log", {})
        assert not response.model_dump(by_alias=True)["isError"]
        assert read().audit.recent(1) == []
    for name in ("server", "families.composition", "context", "auth", "net.http", "intel.oast_server", "intercept"):
        assert "moonmcp." + name not in sys.modules, name

asyncio.run(main())
"""
    process = tmp_path / "default"
    env = dict(os.environ, MOONMCP_STATE_DIR=str(process), MOONMCP_USAGE="0",
               MOONMCP_EXPOSE_TOOLS="audit_log", MOONMCP_HIDE_TOOLS="", MOONMCP_PROFILE="")
    subprocess.run([sys.executable, "-I", "-B", "-c", code, str(source)], cwd=tmp_path,
                   check=True, env=env, timeout=30)
    assert not process.exists()
    assert not (tmp_path / "private" / "usage.db").exists()


def _counts(reader):
    return {r["tool"]: (r["calls"], r["errors"]) for r in usage.totals(reader.directory)}


async def test_usage_tracks_the_bound_directory_across_cwd_and_env_changes(tmp_path, monkeypatch):
    process = tmp_path / "default"
    process.mkdir(mode=0o700)
    monkeypatch.setenv("MOONMCP_USAGE", "1")
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(process))
    monkeypatch.delenv("MOONMCP_EXPECTED_LOCATION_ID", raising=False)
    monkeypatch.chdir(tmp_path)
    with (
        journal_application(Path("left")) as (left, first),
        journal_application(Path("right")) as (right, second),
    ):
        assert first.directory == tmp_path / "left"
        assert second.directory == tmp_path / "right"
        assert not first.directory.exists() and not second.directory.exists()
        monkeypatch.chdir(process)
        await left.call_tool("audit_log", {})
        monkeypatch.setenv("MOONMCP_STATE_DIR", str(first.directory))
        await right.call_tool("telemetry", {})
        await right.call_tool("audit_log", {})
        assert not (process / "usage.db").exists()
        assert _counts(first) == {"audit_log": (1, 0)}
        assert _counts(second) == {"audit_log": (1, 0), "telemetry": (1, 0)}
    with journal_application(first.directory) as (reopened, again):
        await reopened.call_tool("audit_log", {})
        assert _counts(again) == {"audit_log": (2, 0)}
        assert _counts(second) == {"audit_log": (1, 0), "telemetry": (1, 0)}
    with pytest.raises(RuntimeError, match="closed"):
        first()
    with pytest.raises(RuntimeError, match="closed"):
        second()


async def test_conflicting_registration_cannot_redirect_counters(tmp_path, monkeypatch):
    monkeypatch.setenv("MOONMCP_USAGE", "1")
    monkeypatch.delenv("MOONMCP_EXPECTED_LOCATION_ID", raising=False)
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(tmp_path))
    app = sdk.MoonMCPFastMCP("fixture")
    with journal_context(tmp_path / "one") as first, journal_context(tmp_path / "two") as second:
        JournalRegistration(app, server.safe_tool, first).register_readers()
        with pytest.raises(ValueError, match="duplicate tool name"):
            JournalRegistration(app, server.safe_tool, second).register_readers()
        await app.call_tool("audit_log", {})
        assert not second.directory.exists()
        assert _counts(first) == {"audit_log": (1, 0)}
        assert not (tmp_path / "usage.db").exists()


async def test_unavailable_counter_has_no_fallback_to_default_journal(tmp_path, monkeypatch):
    from moonmcp.journal_check import state_info

    monkeypatch.setenv("MOONMCP_USAGE", "1")
    with journal_context(tmp_path / "process") as default:
        default()
        root = str(default.directory)
        monkeypatch.setenv("MOONMCP_STATE_DIR", root)
        monkeypatch.setenv("MOONMCP_EXPECTED_LOCATION_ID", state_info(root)["location_id"])
        with journal_application(tmp_path / "embedded") as (app, read):
            result = await app.call_tool("audit_log", {})
            assert not result.model_dump(by_alias=True)["isError"]
            assert not (read.directory / "usage.db").exists()
            assert not (default.directory / "usage.db").exists()
        # A normal SDK application still records in the configured process journal.
        await sdk.MoonMCPFastMCP("default").call_tool("missing", {})
        counter, = usage.totals(default.directory)
        assert counter["calls"] == counter["errors"] == 1 and counter["tool"] == "other"


def test_local_catalog_does_not_inspect_process_capabilities(monkeypatch, tmp_path):
    from moonmcp import toolspec

    for name in ("MOONMCP_PROFILE", "MOONMCP_EXPOSE_TOOLS", "MOONMCP_HIDE_TOOLS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(toolspec, "capabilities", Mock(side_effect=AssertionError))
    with journal_application(tmp_path / "unopened") as (app, read):
        specs = toolspec.registry(server=app)
        assert len(specs) == 5
        assert specs == toolspec.registry(snapshot={}, server=app)
        assert not read.directory.exists()
    toolspec.capabilities.assert_not_called()


def test_capability_snapshots_do_not_share_process_state(monkeypatch):
    from moonmcp import toolspec

    load = Mock(side_effect=[{"first": 1, "second": 2}, {"first": 3}])
    monkeypatch.setattr(toolspec, "capabilities", load)
    view = toolspec._CapabilitySnapshot(None)
    load.assert_not_called()
    assert view["second"] == 2 and view["first"] == 1
    load.assert_called_once_with(None)
    assert toolspec._CapabilitySnapshot(None)["first"] == 3
    assert load.call_count == 2


@pytest.mark.parametrize("collision", ["tool", "resource"])
async def test_late_conflict_preserves_the_original_application(tmp_path, collision):
    root = tmp_path / "unopened"
    app = sdk.MoonMCPFastMCP("host")

    def existing() -> str:
        return "host"

    if collision == "tool":
        app.tool(name="telemetry")(existing)
    else:
        app.resource("runs://recent")(existing)
    tools = sdk.registered_tools(app)
    resources = await app.list_resources()
    with journal_context(root) as read:
        with pytest.raises(ValueError, match="duplicate"):
            JournalRegistration(app, server.safe_tool, read).register_readers()
        assert sdk.registered_tools(app) == tools
        assert await app.list_resources() == resources
    assert not root.exists()


@pytest.mark.parametrize("missing", [False, True])
def test_finalization_verifies_order_and_completeness_before_filtering(tmp_path, missing):
    root = tmp_path / "unopened"
    with journal_context(root) as read:
        app = sdk.MoonMCPFastMCP("fixture")
        readers = JournalRegistration(app, server.safe_tool, read)
        readers.register_documents()
        if not missing:
            readers.register_audit_log()
        readers.register_resources()
        readers.register_outputs()
        before = list(sdk.registered_tools(app))
        with pytest.raises(RuntimeError, match="journal registrations"):
            readers.finalize({"MOONMCP_EXPOSE_TOOLS": "telemetry"})
        assert list(sdk.registered_tools(app)) == before
    assert not root.exists()


async def test_host_accounting_stays_separate_from_embedded_readers(tmp_path, monkeypatch):
    process = tmp_path / "host"
    process.mkdir(mode=0o700)
    monkeypatch.setenv("MOONMCP_USAGE", "1")
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(process))
    monkeypatch.delenv("MOONMCP_EXPECTED_LOCATION_ID", raising=False)
    app = sdk.MoonMCPFastMCP("host")

    @app.tool()
    async def host_note() -> dict:
        return {"text": "host"}

    with journal_context(tmp_path / "embedded") as read:
        readers = JournalRegistration(app, server.safe_tool, read)
        readers.register_readers()
        readers.finalize({})
        await app.call_tool("audit_log", {})
        await app.call_tool("host_note", {})
        assert _counts(read) == {"audit_log": (1, 0)}
        row, = usage.totals(process)
        assert row["tool"] == "other" and row["calls"] == 1 and not row["errors"]


def test_journal_assembly_preserves_previous_imports():
    from moonmcp.families import journal

    assert journal.JournalRegistration is JournalRegistration
    assert journal.journal_application is journal_application
