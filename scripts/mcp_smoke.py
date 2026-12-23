"""Exercise the installed wheel through MCP stdio, without importing source.

Run with the wheel environment's Python: ``python -I scripts/mcp_smoke.py``.
The server runs from a temporary cwd with isolated state and Python import paths.
Only local reference/target lookups and deliberately invalid calls are invoked.
"""

from __future__ import annotations

import asyncio
import importlib.metadata
import importlib.util
import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def field(obj, old, new):
    return getattr(obj, new) if hasattr(obj, new) else getattr(obj, old)


async def smoke(workdir: Path) -> dict:
    repository = Path(__file__).resolve().parent.parent
    spec = importlib.util.find_spec("moonmcp")
    if spec is None or not spec.origin:
        raise AssertionError("MoonMCP must be installed before running the wheel smoke test")
    installed_path = Path(spec.origin).resolve()
    if installed_path.is_relative_to(repository):
        raise AssertionError(f"Wheel smoke resolved a source checkout: {installed_path}")
    from moonmcp.config_draft import check_draft, create_draft

    draft = workdir / "clueknot.toml"
    create_draft(draft, migrate=False)
    check_draft(draft)
    assert "настройки владельца" in draft.read_text(encoding="utf-8")

    env = {key: value for key, value in os.environ.items()
           if not key.startswith("MOONMCP_") and key != "PYTHONPATH"}
    env["MOONMCP_STATE_DIR"] = str(workdir / "state")
    params = StdioServerParameters(command=sys.executable, args=["-I", "-m", "moonmcp"],
                                   cwd=str(workdir), env=env)
    async with stdio_client(params) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            initialized = await session.initialize()
            assert field(initialized, "serverInfo", "server_info").version == importlib.metadata.version("moonmcp")
            status = await session.call_tool("server_status", {})
            runtime = status.model_dump(by_alias=True)["structuredContent"]["runtime"]
            build = runtime["build"]
            assert runtime["versions_match"]
            assert build["version"] == importlib.metadata.version("moonmcp")
            assert build["channel"] == "development" and build["dirty"] is False
            assert len(build["commit"]) == 40 and len(build["fingerprint"]) == 64
            assert build["version"].endswith("+g" + build["commit"])
            listed = await session.list_tools()
            by_name = {tool.name: tool for tool in listed.tools}
            assert field(by_name["flag_search"].annotations, "readOnlyHint", "read_only_hint")
            assert "report_review" in field(by_name["run_brief"], "outputSchema", "output_schema")["required"]
            empty = await session.call_tool("export_findings", {"format": "summary"})
            assert not field(empty, "isError", "is_error") and field(empty, "structuredContent", "structured_content")["summary"]["total"] == 0
            names = {tool.name for tool in listed.tools}
            assert {"injection_info", "run_status"} <= names, "required tools missing"
            assert len(names) == len(listed.tools), "duplicate tool names"
            assert field(listed, "nextCursor", "next_cursor") is None, "smoke must cover all advertised tools"

            refused = await session.call_tool("memory_add", {
                "kind": "note", "title": "Synthetic client proposal", "trust": "curated",
            })
            wire = refused.model_dump(by_alias=True)
            assert wire["isError"] and wire["structuredContent"]["error"] == "invalid_input"
            counts = await session.call_tool("memory_stats", {})
            assert counts.model_dump(by_alias=True)["structuredContent"]["total"] == 0

            reference = await session.call_tool("injection_info", {"injection_class": "ssti"})
            assert field(reference, "isError", "is_error") is False, reference
            assert field(reference, "structuredContent", "structured_content") is not None
            assert field(reference, "structuredContent", "structured_content")["id"] == "ssti"

            recipe = await session.call_tool("research_environment", {"action": "describe"})
            assert field(recipe, "isError", "is_error") is False
            assert field(recipe, "structuredContent", "structured_content")["recipe"] == "sqlite-orders-v1"
            assert len(field(recipe, "structuredContent", "structured_content")["capsules"]) == 4
            notes = await session.call_tool("research_environment", {
                "action": "describe", "recipe": "sqlite-notes-v1"})
            assert field(notes, "isError", "is_error") is False
            assert field(notes, "structuredContent", "structured_content")["recipe"] == "sqlite-notes-v1"
            assert len(field(notes, "structuredContent", "structured_content")["capsules"]) == 4
            assert all(c["recipe"] == "sqlite-notes-v1" for c in field(notes, "structuredContent", "structured_content")["capsules"])

            invalid = await session.call_tool("run_status", {"run_id": "missing-smoke-run"})
            assert field(invalid, "isError", "is_error") is True, "application error was reported as protocol success"
            assert field(invalid, "structuredContent", "structured_content") is not None
            assert field(invalid, "structuredContent", "structured_content")["error"] == "invalid_input"
            assert json.loads(invalid.content[0].text) == field(invalid, "structuredContent", "structured_content")
            assert reference.meta["moonmcp.result"]["state"] == "completed"
            assert invalid.meta["moonmcp.result"]["error"]["code"] == "invalid_input"
            textual = await session.call_tool("get_target", {"name": "moonmcp-smoke-missing-target"})
            assert field(textual, "isError", "is_error")
            assert field(textual, "structuredContent", "structured_content") is None
            assert textual.meta["moonmcp.result"]["error"]["code"] == "not_found"
            bad_args = await session.call_tool("http_probe", {})
            assert field(bad_args, "isError", "is_error")
            assert bad_args.meta["moonmcp.result"]["error"]["code"] == "invalid_input"


    return {"server": field(initialized, "serverInfo", "server_info").name, "tools": len(names),
            "installed_package": str(installed_path), "structured_success": True,
            "structured_error": True, "checks": ["local_reference", "research_recipe", "missing_run", "text_error", "argument_error"]}


def main() -> None:
    with TemporaryDirectory(prefix="moonmcp-wheel-smoke-") as directory:
        result = asyncio.run(asyncio.wait_for(smoke(Path(directory)), timeout=30))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
