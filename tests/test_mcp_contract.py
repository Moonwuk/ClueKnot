"""Public metadata only. Never invoke tools or read resource and prompt contents."""

import asyncio
import json
import sys
from copy import deepcopy
from unittest.mock import AsyncMock, Mock

import pytest

from moonmcp import catalog
from scripts import mcp_contract as contract


def example():
    return {"format": 1, "sdk": "fixture", "profiles": {"fixture": {
        "tools": {"first": {"inputSchema": contract.fingerprint({"type": "string"})}, "second": {}},
        "resources": {"demo://one": {}}, "resourceTemplates": {}, "prompts": {"draft": {}},
    }}}


async def test_two_fresh_stdio_sessions_match():
    assert set(contract.PROFILES) == set(catalog.profile_names())
    first = await asyncio.wait_for(contract.capture("full", False), timeout=60)
    second = await asyncio.wait_for(contract.capture("full", False), timeout=60)
    assert "memory://recent" in first["resources"] and first["prompts"]
    assert "export_csv" in first["tools"] and "inputSchema" in first["tools"]["export_csv"]
    snapshots = [{"format": 1, "sdk": "same", "profiles": {"full": entries}}
                 for entries in (first, second)]
    report = contract.compare(*snapshots)
    assert not report["changes"] and not report["reordered"]


def test_order_alone_is_reported_separately():
    old = example()
    new = deepcopy(old)
    group = new["profiles"]["fixture"]
    group["tools"] = dict(reversed(group["tools"].items()))
    result = contract.compare(old, new)
    assert not result["changes"]
    assert result["reordered"] == [["fixture", "tools"]]


def test_changed_schema_resource_uri_and_removed_prompt():
    old = example()
    new = deepcopy(old)
    group = new["profiles"]["fixture"]
    group["tools"]["first"]["inputSchema"] = contract.fingerprint({"type": "boolean"})
    group["resources"] = {"demo://two": {}}
    group["prompts"].clear()
    report = contract.compare(old, new)
    assert report["changes"] == [
        ["fixture", "tools", "first", ["inputSchema"]],
        ["fixture", "resources", "demo://one", "removed"],
        ["fixture", "resources", "demo://two", "added"],
        ["fixture", "prompts", "draft", "removed"],
    ]
    assert not report["reordered"]


def test_incompatible_or_incomplete_baseline():
    for key in ("sdk", "format", "profiles"):
        with pytest.raises(ValueError):
            contract.compare({**example(), key: {}}, example())
    broken = example()
    del broken["profiles"]["fixture"]["resourceTemplates"]
    with pytest.raises(ValueError, match="Incomplete"):
        contract.compare(broken, example())


def test_json_object_order_is_irrelevant_but_types_matter():
    assert contract.fingerprint({"x": 1, "y": True}) == contract.fingerprint({"y": True, "x": 1})
    assert contract.fingerprint({"x": 1}) != contract.fingerprint({"x": True})


def page(name, cursor=None):
    response = Mock()
    response.model_dump.return_value = {
        "prompts": [{"name": name, "description": "fixture-only text"}], "nextCursor": cursor,
    }
    return response


async def test_metadata_pagination_and_private_descriptions():
    request = AsyncMock(side_effect=[page("one", "more"), page("two")])
    result = await contract.collect(request, "prompts")
    assert list(result) == ["one", "two"]
    assert request.call_args.kwargs["params"].cursor == "more"
    assert result["two"]["description"] == contract.fingerprint("fixture-only text")
    assert "fixture-only text" not in json.dumps(result)


@pytest.mark.parametrize("name,cursor", [("one", None), ("two", "more")])
async def test_duplicate_identity_or_repeated_cursor_is_incomplete(name, cursor):
    request = AsyncMock(side_effect=[page("one", "more"), page(name, cursor)])
    with pytest.raises(ValueError):
        await contract.collect(request, "prompts")


def test_cli_exit_codes(monkeypatch, tmp_path, capsys):
    baseline = tmp_path / "before.json"
    baseline.write_text(json.dumps(example()), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["mcp_contract.py", "--compare", str(baseline)])
    after = example()
    monkeypatch.setattr(contract, "snapshot", AsyncMock(return_value=after))
    assert contract.main() == 0
    after["profiles"]["fixture"]["tools"]["first"].clear()
    assert contract.main() == 1
    baseline.write_text("{}", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        contract.main()
    assert exc.value.code == 2
    assert "Could not check metadata" in capsys.readouterr().err
