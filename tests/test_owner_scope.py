"""Offline access-control regressions. No resource other than the test journal is used."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from moonmcp import owner_scope, server
from moonmcp.config import load_settings
from moonmcp.programs import Program, ProgramStore
from moonmcp.scope import ScopeError, apply_persisted_scope

from .test_agent_workflow_protocol import TARGET, _error, _ok, _session


def _document(root: Path, **fields) -> bytes:
    data = {"version": 1, "state_dir": str(root), "allow": ["owner.test"], "deny": ["secret.owner.test"]}
    return json.dumps({**data, **fields}).encode()


@pytest.fixture
def journal(tmp_path, monkeypatch):
    for key in list(os.environ):
        if key.startswith("MOONMCP_"):
            monkeypatch.delenv(key)
    root = tmp_path / "journal"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("MOONMCP_STATE_DIR", str(root))
    return root


@pytest.mark.parametrize("change", [
    {"deny": None}, {"allow": ["*"]}, {"allow": "owner.test"}, {"allow": ["bad/path"]},
    {"deny": [""]}, {"allow": ["*."]}, {"deny": [None]}, {"allow": ["192.0.2.1/24"]},
    {"allow_intrusive": "false"}, {"allow_external_tools": 1},
    {"extra": "unknown"}, {"version": True}, {"version": 2}, {"allow": ["owner.test."]},
])
def test_bad_policy_rejects_the_entire_document(journal, change):
    with pytest.raises(ValueError):
        owner_scope._parse(_document(journal, **change), str(journal))


def test_owner_policy_is_bound_to_a_journal(journal):
    data = _document(journal, allow=["*.example.test", "192.0.2.0/24", "2001:db8::1"])
    assert owner_scope._parse(data, str(journal)).allow == ("*.example.test", "192.0.2.0/24", "2001:db8::1")
    assert owner_scope._parse(data, str(journal.parent)).allow == ()
    with pytest.raises(ValueError):
        owner_scope._parse(data[:-1] + b', "deny": []}', str(journal))


def test_permissions_are_checked_for_each_kind_of_descriptor():
    for directory, kind in ((True, stat.S_IFDIR), (False, stat.S_IFREG)):
        info = SimpleNamespace(st_uid=0, st_mode=kind | 0o644, st_nlink=1, st_size=100)
        owner_scope._check_owner(info, directory=directory)
        for override in ({"st_uid": 500}, {"st_mode": kind | 0o620}, {"st_mode": kind | 0o606},
                         {"st_mode": stat.S_IFIFO | 0o644}):
            with pytest.raises(ValueError):
                owner_scope._check_owner(SimpleNamespace(**(vars(info) | override)), directory=directory)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux policy file descriptors")
def test_owner_tree_uses_real_descriptor_checks(journal, monkeypatch):
    # Simulate only the OS identity and root directory. Descriptor traversal,
    # symlink handling, modes, hard links and bounded reads use real files.
    tree = journal.parent
    etc = tree / "etc"
    base = etc / "clueknot" / "scope.d"
    base.mkdir(parents=True)
    file = base / "8123.json"
    os_view = Mock(wraps=os)
    os_view.name = "posix"
    os_view.getuid.return_value = os_view.geteuid.return_value = 8123
    for name in ("O_NOFOLLOW", "O_DIRECTORY", "O_RDONLY", "O_NONBLOCK"):
        setattr(os_view, name, getattr(os, name))
    os_view.supports_dir_fd = {os_view.open}
    os_view.open.side_effect = lambda name, *a, **kw: os.open(tree if name == "/" else name, *a, **kw)

    def fake_owner(fd):
        info = os.fstat(fd)
        names = ("st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        return SimpleNamespace(st_uid=0, **{k: getattr(info, k) for k in names})

    os_view.fstat.side_effect = fake_owner
    monkeypatch.setattr(owner_scope, "os", os_view)

    def read():
        return owner_scope.read_owner_scope(str(journal))

    assert read().status == "missing"
    file.write_bytes(_document(journal))
    file.chmod(0o640)
    assert read().allow == ("owner.test",)
    os_view.geteuid.return_value = 0
    assert read().status == "privileged_process"
    os_view.geteuid.return_value = 8123
    etc.chmod(0o777)
    assert read().status == "invalid"
    etc.chmod(0o755)
    file.chmod(0o666)
    assert read().status == "invalid"
    file.chmod(0o640)
    twin = file.with_suffix(".other")
    os.link(file, twin)
    assert read().status == "invalid"
    file.unlink()
    file.symlink_to(twin)
    assert read().status == "invalid"
    file.unlink()
    file.write_bytes(b"{" + b" " * 65536)
    assert read().status == "invalid"
    file.write_bytes(b"{")
    assert read().status == "invalid"
    file.write_bytes(_document(journal))
    assert read().status == "loaded"
    etc.rename(tree / "original")
    etc.symlink_to(tree / "original", target_is_directory=True)
    assert read().status == "invalid"


@pytest.mark.parametrize("name,value", [
    ("MOONMCP_SCOPE", "extra.test"), ("MOONMCP_SCOPE_EXCLUDE", ""),
    ("MOONMCP_ENFORCE_SCOPE", "0"), ("MOONMCP_BLOCK_PRIVATE", "false"),
])
def test_launcher_cannot_override_owner_policy(journal, monkeypatch, name, value):
    monkeypatch.setattr(owner_scope, "read_owner_scope",
                        lambda directory: owner_scope._parse(_document(journal), directory))
    monkeypatch.setenv(name, value)
    settings = load_settings()
    assert settings.enforce_scope and settings.block_private
    assert not settings.scope and settings.scope_policy != "loaded"


def test_reloading_uses_only_the_owner_snapshot(journal, monkeypatch):
    data = _document(journal)
    monkeypatch.setattr(owner_scope, "read_owner_scope",
                        lambda directory: owner_scope._parse(data, directory))
    legacy = journal / "scope.json"
    legacy.write_text('{"allow":["extra.test"],"deny":[]}')
    store = ProgramStore(str(journal))
    store.add(Program(name="old", scope=["extra.test"]))
    store.use("old")
    original = (journal / "programs.json").read_bytes()
    first = server._default_context()
    try:
        assert first.programs.active_name is None
        assert first.scope.is_in_scope("owner.test")
        assert not first.scope.is_in_scope("secret.owner.test")
        assert not first.scope.is_in_scope("extra.test")
        for change in (lambda: first.scope.add("extra.test"), first.scope.clear,
                       lambda: first.scope.remove("secret.owner.test"),
                       lambda: first.scope.exclude("owner.test"),
                       lambda: setattr(first.scope, "enforce", False),
                       lambda: setattr(first.scope, "block_private", False),
                       lambda: apply_persisted_scope(first.scope, str(legacy))):
            with pytest.raises(ScopeError):
                change()
        data = _document(journal, allow=[])
        assert first.scope.is_in_scope("owner.test")
    finally:
        first.close_journal()
    second = server._default_context()
    try:
        assert second.scope.is_empty and second.scope.enforce
        assert (journal / "programs.json").read_bytes() == original
    finally:
        second.close_journal()


@pytest.mark.parametrize("compact", ["0", "1"])
async def test_scope_read_only_on_stdio_and_restart(journal, compact):
    legacy = journal / "scope.json"
    legacy.write_text('{"allow":["other.test"],"deny":[]}')
    async with _session(journal, MOONMCP_COMPACT=compact) as client:
        before = await _ok(client, "scope_list")
        assert before["read_only"] and before["in_scope"] == [TARGET]
        for name in ("scope_add", "scope_remove", "scope_exclude"):
            await _error(client, name, "disabled", target="other.test")
        assert await _ok(client, "scope_list") == before
    async with _session(journal, fixture_policy=False, MOONMCP_SCOPE="other.test") as client:
        listing = await _ok(client, "scope_list")
        assert listing["enforced"] and listing["empty"]
        await _error(client, "scope_add", "disabled", target=TARGET)
        assert await _ok(client, "scope_list") == listing
    assert json.loads(legacy.read_text()) == {"allow": ["other.test"], "deny": []}


async def test_program_selection_cannot_grant_or_drop_exclusions(journal, monkeypatch):
    monkeypatch.setattr(owner_scope, "read_owner_scope",
                        lambda directory: owner_scope._parse(_document(journal), directory))
    ctx = server._default_context()
    monkeypatch.setattr(server, "_CTX", ctx)
    try:
        before = await server.scope_list()
        good = await server.program_add("good", scope="owner.test", exclude="secret.owner.test")
        assert good["active"]
        original = (journal / "programs.json").read_bytes()
        for name, activate in (("bad", True), ("good", False), ("good", True)):
            assert (await server.program_add(name, scope="owner.test", activate=activate))["error"] == "disabled"
            assert (journal / "programs.json").read_bytes() == original
        refused = await server.program_add("different", scope="other.test", activate=False)
        assert refused["error"] == "disabled"
        assert (journal / "programs.json").read_bytes() == original
        # A stale or hand-edited profile also cannot replace the owner policy.
        ctx.programs.add(Program(name="different", scope=["other.test"]))
        assert (await server.program_use("different"))["error"] == "disabled"
        assert ctx.programs.active_name == "good"
        await server.program_remove("good")
        assert await server.scope_list() == before
    finally:
        ctx.close_journal()


def test_cli_cannot_promote_a_caller_or_persist_scope(journal):
    env = dict(os.environ, MOONMCP_SCOPE="other.test")
    result = subprocess.run([sys.executable, "-m", "moonmcp", "call", "scope_add",
                             "--arg", "target=other.test"], env=env, text=True, capture_output=True, timeout=30)
    assert result.returncode == 1
    assert json.loads(result.stdout)["error"] == "disabled"
    assert "other.test" not in result.stdout + result.stderr
    assert not (journal / "scope.json").exists()


def test_launcher_can_only_reduce_capabilities(journal, monkeypatch):
    data = _document(journal)
    monkeypatch.setattr(owner_scope, "read_owner_scope",
                        lambda directory: owner_scope._parse(data, directory))
    monkeypatch.setenv("MOONMCP_ALLOW_EXTERNAL_TOOLS", "1")
    monkeypatch.setenv("MOONMCP_ALLOW_INTRUSIVE", "1")
    settings = load_settings()
    assert not settings.allow_intrusive and not settings.allow_external_tools
    data = _document(journal, allow=[], allow_external_tools=True, allow_intrusive=True)
    settings = load_settings()
    assert not settings.allow_intrusive and not settings.allow_external_tools
    data = _document(journal, allow_external_tools=True, allow_intrusive=True)
    monkeypatch.setenv("MOONMCP_ALLOW_EXTERNAL_TOOLS", "0")
    monkeypatch.setenv("MOONMCP_ALLOW_INTRUSIVE", "0")
    settings = load_settings()
    assert not settings.allow_intrusive and not settings.allow_external_tools


@pytest.mark.parametrize("variable", ["MOONMCP_ENFORCE_SCOPE", "MOONMCP_BLOCK_PRIVATE"])
def test_cli_refuses_disabled_guards_before_journal_creation(journal, variable):
    state = journal / "absent"
    env = dict(os.environ, MOONMCP_STATE_DIR=str(state))
    env[variable] = "0"
    result = subprocess.run([sys.executable, "-m", "moonmcp", "call", "scope_list"],
                            env=env, text=True, capture_output=True, timeout=30)
    assert result.returncode == 2 and variable in result.stderr
    assert not state.exists()
