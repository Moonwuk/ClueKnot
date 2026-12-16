"""Tests for the Strix proxy-injection installer (scripts/install_strix_proxy_patch).

Everything runs against a module file inside a temp directory that mimics the
pipx layout — the real Strix install is never touched.
"""

from __future__ import annotations

import ast
import runpy
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "install_strix_proxy_patch.py"
MODULE = runpy.run_path(str(SCRIPT))

# A trimmed but structurally-identical copy of strix/runtime/caido_bootstrap.py
# (1.0.4): the patcher's anchors (ORIG_BOOTSTRAP_HEAD, ANCHOR, marker) must
# match this shape.
SAMPLE = '''\
"""Caido client bootstrap."""
from __future__ import annotations

import asyncio
import json
import logging
from typing import TYPE_CHECKING

from caido_sdk_client import Client, TokenAuthOptions
from caido_sdk_client.types import CreateProjectOptions


if TYPE_CHECKING:
    from agents.sandbox.session import BaseSandboxSession


logger = logging.getLogger(__name__)


_LOGIN_AS_GUEST_BODY = "{}"


async def _login_as_guest(
    session: BaseSandboxSession,
    *,
    container_url: str,
    attempts: int = 10,
) -> str:
    """curl helper."""
    for i in range(1, attempts + 1):
        result = await session.exec("curl", "-fsS")
        return str(result)
    raise RuntimeError("failed")


async def bootstrap_caido(
    session: BaseSandboxSession,
    *,
    host_url: str,
    container_url: str,
) -> Client:
    """Connect to the in-container Caido sidecar and select a fresh project."""
    logger.info("Bootstrapping Caido client (host=%s, container=%s)", host_url, container_url)

    access_token = await _login_as_guest(session, container_url=container_url)

    client = Client(host_url)
    await client.connect()

    project = await client.project.create(
        CreateProjectOptions(name="sandbox", temporary=True),
    )
    await client.project.select(project.id)
    logger.info("Caido project selected: %s", project.id)
    return client
'''


@pytest.fixture
def installed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    pkg = tmp_path / "site-packages" / "strix"
    (pkg / "runtime").mkdir(parents=True)
    boot = pkg / "runtime" / "caido_bootstrap.py"
    boot.write_text(SAMPLE)
    monkeypatch.setenv("STRIX_PACKAGE_PATH", str(pkg))
    return boot


def _run(*args: str, capsys: pytest.CaptureFixture) -> None:
    argv = [str(SCRIPT), *args]
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(sys, "argv", argv)
        MODULE["main"]()


def test_apply_inserts_helper_and_call(installed: Path, capsys: pytest.CaptureFixture) -> None:
    _run(capsys=capsys)
    src = installed.read_text()
    ast.parse(src)  # result must stay importable
    assert "async def _create_bb_tamper_rule(" in src
    assert src.count("# >>> moonmcp strix proxy patch >>>") == 2
    # return client must remain on its own line
    assert "    return client\n" in src
    assert "patch <<<    return client" not in src


def test_apply_is_idempotent(installed: Path, capsys: pytest.CaptureFixture) -> None:
    _run(capsys=capsys)
    first = installed.read_text()
    _run(capsys=capsys)
    assert installed.read_text() == first


def test_revert_restores_original(installed: Path, capsys: pytest.CaptureFixture) -> None:
    original = installed.read_text()
    _run(capsys=capsys)
    _run("--revert", capsys=capsys)
    assert installed.read_text() == original
    assert not installed.with_suffix(".py.bak-moonmcp").exists()


def test_revert_without_backup_strips_markers(
    installed: Path, capsys: pytest.CaptureFixture, tmp_path: Path
) -> None:
    _run(capsys=capsys)
    installed.with_suffix(".py.bak-moonmcp").unlink()  # simulate lost backup
    _run("--revert", capsys=capsys)
    src = installed.read_text()
    ast.parse(src)
    assert "# >>> moonmcp strix proxy patch >>>" not in src
    assert "async def bootstrap_caido(" in src


def test_check_reports_state(installed: Path, capsys: pytest.CaptureFixture) -> None:
    _run("--check", capsys=capsys)
    assert "clean" in capsys.readouterr().out
    _run(capsys=capsys)
    _run("--check", capsys=capsys)
    assert "PATCHED" in capsys.readouterr().out


def test_refuses_unknown_bootstrap(installed: Path, capsys: pytest.CaptureFixture) -> None:
    installed.write_text(SAMPLE.replace("select a fresh project", "select project v9"))
    exit_code = MODULE["apply"](installed)  # noqa: SLF001 - direct guard check
    assert exit_code == 1
    # file must remain unpatched
    assert "# >>> moonmcp strix proxy patch >>>" not in installed.read_text()


def test_return_stays_outside_if_block(installed: Path, capsys: pytest.CaptureFixture) -> None:
    """The injected if-block must not swallow the trailing return statement."""
    _run(capsys=capsys)
    import ast as _ast
    src = installed.read_text()
    tree = _ast.parse(src)
    fn = next(n for n in tree.body if isinstance(n, _ast.AsyncFunctionDef) and n.name == "bootstrap_caido")
    assert isinstance(fn.body[-1], _ast.Return)


def test_env_gate_in_generated_block(installed: Path, capsys: pytest.CaptureFixture) -> None:
    """The injected call must be a no-op unless both env vars are present."""
    _run(capsys=capsys)
    src = installed.read_text()
    assert 'os.environ.get("STRIX_BB_HEADER", "")' in src
    assert 'os.environ.get("STRIX_PROXY_MODE", "inject") != "off"' in src
