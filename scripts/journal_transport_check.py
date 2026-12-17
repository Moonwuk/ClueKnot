"""Verify default resource isolation and opt-in checks through both MCP transports."""

import asyncio
import hashlib
import json
import os
import secrets
import sys
from contextlib import AsyncExitStack
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client

from moonmcp import insights, journal_access, report_transport
from moonmcp.sdk import SDK2

if SDK2:
    from httpx2 import AsyncClient
else:
    from httpx import AsyncClient


async def through_stdio(port: int, key: str, report: dict):
    """Run the same installed wheel as a separate consumer. No access to source state."""
    digest = hashlib.sha256(report_transport.encode(report)).hexdigest()
    with TemporaryDirectory() as state:
        env = dict(
            HOME=state,
            MOONMCP_STATE_DIR=state,
            MOONMCP_EXPOSE_TOOLS="journal_sources,journal_check",
            MOONMCP_JOURNAL_PEERS=f"DEMO={port},{digest}",
            MOONMCP_PEER_DEMO=key,
        )
        params = StdioServerParameters(
            command=sys.executable, args=["-I", "-m", "moonmcp"], env=env, cwd=state
        )
        async with (
            stdio_client(params) as (reader, writer),
            ClientSession(reader, writer) as client,
        ):
            await client.initialize()
            assert {"journal_sources", "journal_check"} <= {
                t.name for t in (await client.list_tools()).tools
            }
            sources = await client.call_tool("journal_sources", {})
            assert json.loads(sources.content[0].text)["sources"] == [
                {"source": "DEMO", "snapshot_sha256": digest, "state": "configured"}
            ]
            check = await client.call_tool(
                "journal_check", {"source": "DEMO", "section": "integrity"}
            )
            result = json.loads(check.content[0].text)
            assert result["source"] == "DEMO" and result["snapshot_sha256"] == digest
            assert result["result"] == {
                "total": 3,
                "verified": 2,
                "damaged": 1,
                "status": "mismatch",
            }


async def check_readers(report):
    """Two independent SDK sessions, one live operator and no shared report token."""
    keys = {alias: secrets.token_hex(32) for alias in ("FIRST", "SECOND")}
    with patch.dict(os.environ, {"MOONMCP_READER_" + k: v for k, v in keys.items()}, clear=True):
        owner = journal_access.AgentAccess()
    with report_transport.server(report, 0, access=owner) as http:
        url = f"http://127.0.0.1:{http.server_port}/mcp"
        worker = Thread(target=http.serve_forever, daemon=True)
        worker.start()
        try:
            async with AsyncExitStack() as stack:
                sessions, clients = {}, {}
                for alias, section in (("FIRST", "integrity"), ("SECOND", "usage")):
                    owner.command(f"grant {alias} {section} 60 3")
                    clients[alias] = await stack.enter_async_context(
                        AsyncClient(
                            headers={"Authorization": "Bearer " + keys[alias]},
                            trust_env=False,
                            follow_redirects=False,
                        )
                    )
                    streams = await stack.enter_async_context(
                        streamable_http_client(url, http_client=clients[alias])
                    )
                    session = await stack.enter_async_context(ClientSession(*streams[:2]))
                    sessions[alias] = session
                    init = await session.initialize()
                    assert init.capabilities.resources is None
                    (tool,) = (await session.list_tools()).tools
                    assert tool.name == "journal_check"
                    reply = await session.call_tool(tool.name, {"section": section})
                    assert json.loads(reply.content[0].text)["section"] == section

                async def denied():
                    res = await clients["FIRST"].post(
                        url,
                        json={
                            "jsonrpc": "2.0",
                            "id": 77,
                            "method": "tools/call",
                            "params": {
                                "name": "journal_check",
                                "arguments": {"section": "integrity"},
                            },
                        },
                    )
                    assert res.status_code == 403 and not res.content

                owner.command("pause FIRST")
                await denied()
                owner.command("resume FIRST")
                result = await sessions["FIRST"].call_tool(
                    "journal_check", {"section": "integrity"}
                )
                assert json.loads(result.content[0].text)["result"]["verified"] == 2
                owner.command("revoke FIRST")
                await denied()
                result = await sessions["SECOND"].call_tool("journal_check", {"section": "usage"})
                assert "calls" in json.loads(result.content[0].text)["result"]
                print("Verified independent SDK readers and live revocation")
        finally:
            http.shutdown()
            worker.join(3)


async def check():
    report = {"version": 1, "counts": dict.fromkeys(insights.FIELDS, 0)}
    report["counts"].update(artifacts=3, damaged=1)
    await check_readers(report)
    for enabled in (False, True):
        key = secrets.token_hex(32)
        with patch.dict(os.environ, MOONMCP_REPORT_TOKEN=key):
            http = report_transport.server(report, 0, checks=enabled)
        url = f"http://127.0.0.1:{http.server_port}/mcp"
        worker = Thread(target=http.serve_forever, daemon=True)
        with http:
            worker.start()
            try:
                async with AsyncClient(
                    headers={"Authorization": "Bearer " + key},
                    trust_env=False,
                    follow_redirects=False,
                ) as client:
                    async with streamable_http_client(url, http_client=client) as streams:
                        reader, writer = streams[:2]
                        async with ClientSession(reader, writer) as session:
                            init = await session.initialize()
                            assert (init.capabilities.tools is not None) == enabled
                            (resource,) = (await session.list_resources()).resources
                            assert str(resource.uri) == report_transport.URI
                            reply = await session.read_resource(resource.uri)
                            assert json.loads(reply.contents[0].text) == report
                            if enabled:
                                (tool,) = (await session.list_tools()).tools
                                assert tool.name == "journal_check"
                                checked = await session.call_tool(
                                    tool.name, {"section": "integrity"}
                                )
                                assert (
                                    json.loads(checked.content[0].text)["result"]["verified"] == 2
                                )
                if enabled:
                    await through_stdio(http.server_port, key, report)
                print(
                    "Verified local journal with SDK", 2 if SDK2 else 1, "checks enabled:", enabled
                )
            finally:
                http.shutdown()
                worker.join(3)


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(check(), timeout=30))
