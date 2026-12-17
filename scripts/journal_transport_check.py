"""Use the installed SDK against one ephemeral loopback journal, with no tool access."""

import asyncio
import json
import os
import secrets
from threading import Thread
from unittest.mock import patch

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from moonmcp import insights, report_transport
from moonmcp.sdk import SDK2

if SDK2:
    from httpx2 import AsyncClient
else:
    from httpx import AsyncClient


async def check():
    report = {"version": 1, "counts": dict.fromkeys(insights.FIELDS, 0)}
    key = secrets.token_hex(32)
    with patch.dict(os.environ, MOONMCP_REPORT_TOKEN=key):
        http = report_transport.server(report, 0)
    url = f"http://127.0.0.1:{http.server_port}/mcp"
    worker = Thread(target=http.serve_forever, daemon=True)
    with http:
        worker.start()
        try:
            async with AsyncClient(
                headers={"Authorization": "Bearer " + key}, trust_env=False, follow_redirects=False
            ) as client:
                async with streamable_http_client(url, http_client=client) as streams:
                    reader, writer = streams[:2]
                    async with ClientSession(reader, writer) as session:
                        init = await session.initialize()
                        assert not init.capabilities.tools
                        (resource,) = (await session.list_resources()).resources
                        assert str(resource.uri) == report_transport.URI
                        reply = await session.read_resource(resource.uri)
                        assert json.loads(reply.contents[0].text) == report
                        print("Verified the aggregate-only MCP resource with SDK", 2 if SDK2 else 1)
        finally:
            http.shutdown()
            worker.join(3)


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(check(), timeout=12))
