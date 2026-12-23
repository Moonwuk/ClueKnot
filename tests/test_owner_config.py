"""Offline regression checks for owner TOML, migration and the local CLIs."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from moonmcp import (
    __main__,
    diagnostics,
    insights,
    note_jobs,
    note_sources,
    owner_config,
    owner_scope,
)
from moonmcp.audit import AuditLog
from moonmcp.config import load_settings
from moonmcp.owner_config import ConfigError, configured, parse

TEMPLATE = Path(__file__).resolve().parents[1] / "clueknot.toml"


@pytest.fixture
def draft(tmp_path, monkeypatch):
    for name in list(os.environ):
        if name.startswith("MOONMCP_") or name == "HERMES_PIPELINE_KB":
            monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(owner_scope, "read_settings_file", lambda: None)
    root = tmp_path / "Журнал"
    return TEMPLATE.read_text(encoding="utf-8").replace("/var/lib/clueknot/journal", str(root))


def test_template_and_existing_policy_use_same_defaults(draft):
    parsed = parse(draft.encode())
    assert parsed.policy == owner_scope.OwnerScope("loaded")
    assert parsed.environment["MOONMCP_STRICT_STATE"] == "1"
    assert parsed.environment["MOONMCP_USAGE"] == "0"
    assert "MOONMCP_NOTE_PINS" not in parsed.environment
    assert "MOONMCP_AUDIT_LOG" not in parsed.environment
    minimal = 'version = 1\n[journal]\nstate_dir = "/var/lib/clueknot/journal"\n[scope]\nallow=[]\ndeny=[]'
    assert parse(minimal.encode()) == parse(TEMPLATE.read_bytes())


@pytest.mark.parametrize("old,new", [
    ("version = 1", "version = true"), ("version = 1", "version = 2"),
    ("version = 1", "version = 1\nversion = 1"),
    ("[scope]", "[unknown]"), ("allow = []", "allow = [false]"),
    ("deny = []", "state_dir = 'secret'"), ("allow = []", "allow = ['bad/path']"),
    ("allow_external_tools = false", "allow_external_tools = 1"),
    ("[privacy]", "[privacy]\ntoken = 'secret'"),
    ("compact = false", "compact = 'false'"), ("strict_state = true", "strict_state = 1"),
    ("expected_location_id = \"\"", "expected_location_id = 'no'"),
    ("max_bytes = 4194304", "max_bytes = 511"), ("backups = 3", "backups = 21"),
    ("backups = 3", "backups = true"), ("log_level = \"WARNING\"", "log_level = 'ALL'"),
    ("knowledge_dir = \"\"", "knowledge_dir = '~/personal'"),
    ("knowledge_dir = \"\"", "knowledge_dir = '/tmp/../other'"),
    ("vault_dir = \"\"", "vault_dir = '/'"),
    ("# [notes.pins]", "[notes.pins]\n'bad.md' = 'bad'"),
    ("project = \"\"", 'project = "abc\\u0000"'),
])
def test_bad_keys_values_and_types_are_rejected_as_a_unit(draft, old, new):
    assert old in draft
    with pytest.raises(ConfigError):
        parse(draft.replace(old, new).encode())


def test_overlaps_rejected(draft, tmp_path):
    with pytest.raises(ConfigError, match="audit.path"):
        parse(draft.replace('path = ""', f'path = "{tmp_path}/Журнал/memory.db"').encode())
    raw = draft.replace('directory = ""', f'directory = "{tmp_path}/notes"', 1)
    with pytest.raises(ConfigError, match="reports.vault_dir"):
        parse(raw.replace('vault_dir = ""', f'vault_dir = "{tmp_path}/notes/export"').encode())


def test_both_diagnostics_check_untrusted_draft_without_installing(draft, tmp_path, capsys, monkeypatch):
    path = tmp_path / "clueknot.toml"
    path.write_text(draft, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MOONMCP_CONFIG", str(path))
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(tmp_path / "elsewhere"))
    for cli in (diagnostics.main, __main__.main):
        assert cli(["validate-config", "--file", str(path)]) == 0
        assert json.loads(capsys.readouterr().out)["source"] == "draft"
        assert cli(["validate-config"]) == 0
        assert json.loads(capsys.readouterr().out)["source"] == "legacy"
    assert set(tmp_path.iterdir()) == {path}
    assert "MOONMCP_STRICT_STATE" not in os.environ


@pytest.mark.parametrize("content", [
    b"private-name = 'private-value'\n", b"[bad private-name", b"\xff", b" " * 65537,
    b"version=1\n[notes]\nprivate-name='private-value'\n[scope]",
])
def test_invalid_installed_file_never_falls_back(content, draft, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(owner_scope, "read_settings_file", lambda: content)
    monkeypatch.setattr(owner_scope, "read_owner_scope", lambda _: pytest.fail("legacy was read"))
    assert diagnostics.main(["validate-config"]) == 2
    result = capsys.readouterr().out
    assert not json.loads(result)["ok"] and "private-" not in result
    assert __main__.main([]) == 2
    captured = capsys.readouterr()
    assert "private-" not in captured.err and not captured.out
    assert not list(tmp_path.iterdir())


def test_protected_path_and_invalid_permissions(monkeypatch):
    monkeypatch.setattr(owner_scope, "_identity", lambda: 4123)
    read = Mock(side_effect=PermissionError("private"))
    monkeypatch.setattr(owner_scope, "_read_file", read)
    with pytest.raises(ConfigError, match="untrusted_file"):
        owner_config.installed()
    read.assert_called_once_with(("etc", "clueknot", "4123"), "clueknot.toml")


@pytest.mark.parametrize("name,value", [
    ("MOONMCP_STATE_DIR", "/another"), ("MOONMCP_STRICT_STATE", "0"),
    ("MOONMCP_AUDIT_BACKUPS", "2"), ("MOONMCP_NOTES_DIR", "/untrusted"),
    ("MOONMCP_SCOPE", "extra.test"), ("MOONMCP_NOTE_PINS", "{}"),
])
def test_conflicting_clients_cannot_replace_owner_preferences(
    name, value, draft, tmp_path, capsys, monkeypatch,
):
    monkeypatch.setattr(owner_scope, "read_settings_file", lambda: draft.encode())
    monkeypatch.setenv(name, value)
    assert diagnostics.main(["validate-config"]) == 2
    assert "environment_conflict" in capsys.readouterr().out
    assert __main__.main([]) == 2
    assert os.environ[name] == value and not list(tmp_path.iterdir())


def test_load_settings_compares_owner_before_opening_any_journal(draft, tmp_path, monkeypatch):
    monkeypatch.setattr(owner_scope, "read_settings_file", lambda: draft.encode())
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(tmp_path / "other"))
    with pytest.raises(ConfigError, match="journal.state_dir"):
        load_settings()
    assert not list(tmp_path.iterdir())
    monkeypatch.delenv("MOONMCP_STATE_DIR")
    assert load_settings().state_dir == str(tmp_path / "Журнал")


def test_snapshot_is_shared_without_leaking_into_next_client(draft, tmp_path, monkeypatch):
    raw = draft.replace('path = ""', f'path = "{tmp_path}/audit.jsonl"')
    raw = raw.replace("backups = 3", "backups = 7").replace("usage = false", "usage = true")
    raw = raw.replace("# [notes.pins]", "[notes.pins]")
    raw = raw.replace('directory = ""', f'directory = "{tmp_path}/notes"', 1)
    (tmp_path / "notes").mkdir()
    reader = Mock(return_value=raw.encode())
    monkeypatch.setattr(owner_scope, "read_settings_file", reader)
    monkeypatch.setenv("MOONMCP_AUDIT_FSYNC", "on")
    monkeypatch.setenv("MOONMCP_ALLOW_INTRUSIVE", "1")
    monkeypatch.setenv("MOONMCP_ALLOW_EXTERNAL_TOOLS", "1")
    with configured():
        reader.return_value = b"invalid"
        settings = load_settings()
        assert settings.state_dir == str(tmp_path / "Журнал")
        assert settings.scope_policy == "loaded" and not settings.scope
        assert not settings.allow_intrusive and not settings.allow_external_tools
        assert settings.enforce_scope and settings.block_private
        audit = AuditLog.from_env()
        assert audit.path == str(tmp_path / "audit.jsonl") and audit.backup_count == 7
        assert note_sources.configured_root() == tmp_path / "notes"
        assert note_sources.note_pins() == {}
        assert os.environ["MOONMCP_USAGE"] == "1"
    reader.assert_called_once()
    assert "MOONMCP_STATE_DIR" not in os.environ and "MOONMCP_NOTE_PINS" not in os.environ
    assert os.environ["MOONMCP_AUDIT_FSYNC"] == "on"


def test_journal_and_note_commands_share_state(draft, tmp_path, monkeypatch):
    monkeypatch.setattr(owner_scope, "read_settings_file", lambda: draft.encode())
    for module in (insights, note_jobs):
        def read_state():
            assert os.environ["MOONMCP_STATE_DIR"] == str(tmp_path / "Журнал")
            return 0
        monkeypatch.setattr(module, "_main", read_state)
        assert module.main() == 0
        assert "MOONMCP_STATE_DIR" not in os.environ


def test_private_non_destructive_legacy_migration(draft, tmp_path, monkeypatch, capsys):
    root = tmp_path / 'Проект "А"'
    path = tmp_path / "draft.toml"
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(root))
    monkeypatch.setenv("MOONMCP_NOTES_PROJECT", "Первая запись")
    monkeypatch.setenv("MOONMCP_AUDIT_BACKUPS", "6")
    monkeypatch.setenv("MOONMCP_REPORT_TOKEN", "private-value")
    monkeypatch.setenv("MOONMCP_SCOPE", "untrusted.test")
    monkeypatch.setenv("MOONMCP_NOTE_PINS", json.dumps({"Тест.md": "a" * 64}))
    policy = owner_scope.OwnerScope("loaded", ("fixed.test",), ("private.fixed.test",))
    monkeypatch.setattr(owner_scope, "read_owner_scope", lambda _: policy)
    args = ["config-init", "--from-current", str(path)]
    assert diagnostics.main(args) == 0
    raw = path.read_bytes()
    parsed = parse(raw)
    assert parsed.policy == policy and b"untrusted.test" not in raw
    assert parsed.environment["MOONMCP_STATE_DIR"] == str(root)
    assert parsed.environment["MOONMCP_NOTES_PROJECT"] == "Первая запись"
    assert parsed.environment["MOONMCP_AUDIT_BACKUPS"] == "6"
    assert json.loads(parsed.environment["MOONMCP_NOTE_PINS"]) == {"Тест.md": "a" * 64}
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert diagnostics.main(args) == 2
    assert "private-value" not in capsys.readouterr().out and b"private-value" not in raw
    assert raw == path.read_bytes() and not root.exists()


def test_actual_command_writes_only_a_draft(draft, tmp_path):
    path = tmp_path / "settings.toml"
    for cmd in (["config-init", str(path)], ["validate-config", "--file", str(path)]):
        result = subprocess.run([sys.executable, "-m", "moonmcp", *cmd], check=True,
                                capture_output=True, timeout=30)
        assert json.loads(result.stdout)["ok"]
    assert path.is_file() and len(list(tmp_path.iterdir())) == 1


async def test_real_stdio_uses_one_read_only_snapshot(draft, tmp_path):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    from .test_agent_workflow_protocol import _ok

    # Only the OS file read is simulated. The command, parser, context,
    # journal permissions and stdio client all use their real implementations.
    script = """
import sys
from pathlib import Path
from unittest.mock import patch
from moonmcp import owner_scope
from moonmcp.__main__ import main
with patch.object(owner_scope, "read_settings_file", return_value=Path(sys.argv[1]).read_bytes()) as read:
    result = main([])
    read.assert_called_once()
    raise SystemExit(result)
"""
    path = tmp_path / "synthetic.toml"
    path.write_text(draft.replace("deny = []", 'deny = ["blocked.test"]'), encoding="utf-8")
    params = StdioServerParameters(command=sys.executable, args=["-c", script, str(path)], env={"HOME": str(tmp_path)})
    async with stdio_client(params) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            await session.initialize()
            before = await _ok(session, "scope_list")
            assert before["policy"] == "loaded" and before["empty"] and before["read_only"]
            assert before["out_of_scope"] == ["blocked.test"]
            path.write_bytes(b"invalid")
            assert await _ok(session, "scope_list") == before
    assert (tmp_path / "Журнал" / "memory.db").is_file()


def test_graph_command_reads_same_directory_and_pins(draft, tmp_path, monkeypatch, capsys):
    from moonmcp import note_graph

    directory = tmp_path / "Заметки"
    directory.mkdir()
    raw = draft.replace('directory = ""', f'directory = "{directory}"', 1)
    raw = raw.replace("# [notes.pins]", "[notes.pins]")
    monkeypatch.setattr(owner_scope, "read_settings_file", lambda: raw.encode())
    monkeypatch.setattr(sys, "argv", ["note_graph", str(tmp_path / "snapshot")])

    def inspect_config(destination):
        assert note_sources.configured_root() == directory
        assert note_sources.note_pins() == {}
        return {"pages": 0, "references": 0}

    monkeypatch.setattr(note_graph, "snapshot", inspect_config)
    assert note_graph.main() == 0
    assert json.loads(capsys.readouterr().out)["pages"] == 0
    assert "MOONMCP_NOTES_DIR" not in os.environ


@pytest.mark.skipif(os.name != "posix", reason="POSIX journal mode checks")
def test_direct_context_keeps_strict_permissions_and_audit(draft, tmp_path, monkeypatch):
    from moonmcp.context import build_context

    journal = tmp_path / "Журнал"
    journal.mkdir()
    journal.chmod(0o755)
    audit = tmp_path / "audit.jsonl"
    raw = draft.replace('path = ""', f'path = "{audit}"')
    reader = Mock(return_value=raw.encode())
    monkeypatch.setattr(owner_scope, "read_settings_file", reader)
    with pytest.raises(ValueError, match="unsafe owner or permissions"):
        build_context()
    assert not list(journal.iterdir())
    assert "MOONMCP_STRICT_STATE" not in os.environ
    journal.chmod(0o700)
    ctx = build_context()
    try:
        assert ctx.audit.path == str(audit)
        assert ctx.settings.state_dir == str(journal)
        assert reader.call_count == 2
    finally:
        ctx.close_journal()
    assert "MOONMCP_AUDIT_LOG" not in os.environ


def test_imported_server_keeps_owner_settings_until_shutdown(draft, tmp_path, monkeypatch):
    from moonmcp import server
    from moonmcp.journal_state import ContextOwner

    raw = draft.replace('path = ""', f'path = "{tmp_path}/audit.jsonl"')
    reader = Mock(return_value=raw.encode())
    monkeypatch.setattr(owner_scope, "read_settings_file", reader)
    monkeypatch.setattr(server, "_owner", ContextOwner(server._default_context))
    monkeypatch.setattr(server, "_CTX", None)

    def serve():
        assert os.environ.get("MOONMCP_STRICT_STATE") == "1"
        reader.return_value = b"invalid"
        ctx = server.get_context()
        assert ctx.audit.path == str(tmp_path / "audit.jsonl")
        assert os.environ.get("MOONMCP_STATE_DIR") == str(tmp_path / "Журнал")
        raise RuntimeError("interrupted")

    monkeypatch.setattr(server.mcp, "run", serve)
    with pytest.raises(RuntimeError, match="interrupted"):
        server.run()
    reader.assert_called_once()
    assert "MOONMCP_STATE_DIR" not in os.environ and "MOONMCP_AUDIT_LOG" not in os.environ
