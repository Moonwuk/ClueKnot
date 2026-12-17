"""Wheel smoke test with two synthetic, separately controlled local Markdown publishers."""

from __future__ import annotations

import asyncio
import json
import secrets
import subprocess
import sys
from contextlib import ExitStack, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


@contextmanager
def publisher(base: Path, key: str, copies: int):
    notes = base / "notes"
    notes.mkdir(parents=True)
    env = dict(HOME=str(base), MOONMCP_STATE_DIR=str(base / "state"), MOONMCP_NOTES_DIR=str(notes))
    (notes / "demo.md").write_text("- [ ] [[Example]]\n" * copies, encoding="utf-8")
    cli = [sys.executable, "-I", "-m", "moonmcp.note_jobs"]

    def invoke(*args):
        return json.loads(subprocess.check_output([*cli, *args], env=env, cwd=base, timeout=10))

    job = invoke("plan", "wiki", "demo.md")
    assert job["state"] == "pending"
    assert invoke("approve", job["id"])["state"] == "ready"
    assert invoke("work")["jobs"][0]["state"] == "completed"
    with subprocess.Popen(
        [*cli, "publish", job["id"]],
        env=dict(env, MOONMCP_READER_TEST=key),
        cwd=base,
        text=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    ) as process:

        def command(line):
            print(line, file=process.stdin, flush=True)
            return json.loads(process.stdout.readline())

        try:
            info = json.loads(process.stdout.readline())
            assert command("grant TEST wiki 120 10")["state"] == "active"
            yield f"{info['port']},{info['pins']['wiki']}", command
        finally:
            try:
                process.communicate("quit\n", timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise


async def check():
    with TemporaryDirectory() as temp, ExitStack() as stack:
        root = Path(temp)
        env = {"HOME": temp}
        specs, owners = [], {}
        for n, name in enumerate(("FIRST", "SECOND"), start=1):
            key = secrets.token_hex(32)
            env["MOONMCP_PEER_" + name] = key
            spec, owners[name] = stack.enter_context(publisher(root / name, key, n))
            specs.append(f"{name}={spec}")
        args = ["-I", "-m", "moonmcp.insights", "federate", "--section", "wiki", *specs]
        cli = [sys.executable, *args]
        both = json.loads(subprocess.check_output(cli, env=env, cwd=root, timeout=15))
        assert both["complete"]
        params = StdioServerParameters(
            command=sys.executable, args=[*args, "--stdio"], env=env, cwd=temp
        )
        async with (
            stdio_client(params) as (reader, writer),
            ClientSession(reader, writer) as client,
        ):
            await client.initialize()
            assert {t.name for t in (await client.list_tools()).tools} == {
                "summary_sources",
                "summary_read",
            }

            async def read(alias):
                result = await client.call_tool("summary_read", {"source": alias})
                return json.loads(result.content[0].text)

            assert (await read("FIRST"))["result"]["wikilinks"] == 1
            assert (await read("SECOND"))["result"]["wikilinks"] == 2
            assert owners["FIRST"]("revoke TEST")["state"] == "revoked"
            assert (await read("FIRST"))["status"] == "denied"
            assert (await read("SECOND"))["status"] == "ok"

        partial = subprocess.run(cli, env=env, cwd=root, timeout=15, stdout=subprocess.PIPE)
        assert partial.returncode == 2
        data = json.loads(partial.stdout)
        assert not data["complete"]
        assert data["sources"]["FIRST"] == {"status": "denied"}
        assert data["sources"]["SECOND"]["result"]["wikilinks"] == 2
        print(
            "Verified isolated Markdown counts, two local sources, live revocation and partial results"
        )


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(check(), timeout=60))
