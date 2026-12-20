"""Private temporary journals only. No external client, network or credentials."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from moonmcp import journal_state, sdk, server
from moonmcp.families.composition import JournalRegistration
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
    owned = SimpleNamespace(close_journal=Mock(), flags=SimpleNamespace())
    borrowed = SimpleNamespace(close_journal=Mock())
    factory = Mock(return_value=owned)
    monkeypatch.setattr(server, "build_context", factory)

    def interrupted():
        assert server.get_context() is server.get_context() is owned
        raise RuntimeError("interrupted")

    monkeypatch.setattr(server.mcp, "run", interrupted)
    with pytest.raises(RuntimeError, match="interrupted"):
        server.run()
    owned.close_journal.assert_called_once_with()
    replacement = SimpleNamespace(close_journal=Mock(), flags=SimpleNamespace())
    factory.return_value = replacement
    monkeypatch.setattr(server.mcp, "run", server.get_context)
    server.run()
    replacement.close_journal.assert_called_once_with()
    monkeypatch.setattr(server, "_CTX", borrowed)
    server.run()
    borrowed.close_journal.assert_not_called()
    assert factory.call_count == 2
