"""Prevent drift between the local journal UI, package assets and public guide."""

import re
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from moonmcp import journal_views
from moonmcp.dashboard import health, labdata, ledger
from moonmcp.dashboard.server import ASSETS
from moonmcp.interface.viewer_data import providers

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "moonmcp" / "dashboard"


def test_navigation_assets_and_limits_match_guide():
    shell = (UI / "index.html").read_text(encoding="utf-8")
    files = re.findall(r'(?:src|href)="(/[^"]+)"', shell)
    assert len(files) == len(set(files))
    assert set(files) == ASSETS.keys() - {"/"}
    for url in files:
        assert url == "/" + ASSETS[url][0]
        assert (UI / ASSETS[url][0]).is_file()
    script = (UI / "ui.js").read_text(encoding="utf-8")
    guide = (ROOT / "docs" / "DASHBOARD.md").read_text(encoding="utf-8")
    section = guide.split("## Что показывают разделы\n", 1)[1].split("\n###", 1)[0]
    rows = re.findall(r"^\| ([^|]+?) \|", section, re.MULTILINE)[1:]
    labels = re.findall(r'\w+:"([^"]+)"', script.split("const tabs = {", 1)[1].split("};", 1)[0])
    assert labels and rows == labels
    assert f"{ledger.LIMIT} последними" in guide
    assert f"до {health.PAGE} строк за запрос" in guide
    assert f"{len(labdata.dataset()['cases'])} контрольных заданий" in guide
    assert f"{journal_views.MAX_BYTES // 2**20} МиБ" in guide


def test_type_checks_have_no_whole_module_exemptions():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    options = config["tool"]["mypy"]
    for entry in [options, *options.get("overrides", [])]:
        assert not entry.get("ignore_errors")
    assert sum(len(row.get("disable_error_code", [])) for row in options.get("overrides", [])) <= 15


def test_legacy_viewer_keeps_lazy_readers_and_fixed_routes():
    graph = Mock(return_value=SimpleNamespace(render_tree=lambda: [], active_count=lambda: 0))
    store = Mock()
    ctx = SimpleNamespace(findings=store, scope=Mock(), history=Mock())
    handlers = providers(ctx, graph)
    assert set(handlers) == {"/", "/history", "/agents", "/findings"}
    assert not graph.called and not store.method_calls
    ctx.scope.entries.return_value = []
    store.summary.return_value = {"total": 1}
    store.as_dict.return_value = {"items": []}
    ctx.history.count = 0
    ctx.history.list.return_value = []
    assert handlers["/"]()["total_findings"] == 1
    store.summary.return_value = {"total": 2}
    assert handlers["/"]()["total_findings"] == 2
    assert handlers["/findings"]() == {"items": []}
    assert handlers["/agents"]() == {"tree": [], "active": 0}
    assert handlers["/history"]() == {"count": 0, "shown": 0, "exchanges": []}
    ctx.history.list.assert_called_once_with(limit=50)
