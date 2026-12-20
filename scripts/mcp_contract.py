"""Snapshot the current checkout's public MCP metadata, or compare it to a saved snapshot.

Run from the root of a trusted checkout. The baseline is JSON data only. Start
a fresh local stdio server per profile and only request metadata, never tool
execution, prompt contents or journal records.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
import tempfile
from importlib.metadata import version
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import PaginatedRequestParams

PROFILES = ("full", "strix", "passive", "knowledge", "recon")
SECTIONS = {"tools": "name", "resources": "uri", "resourceTemplates": "uriTemplate", "prompts": "name"}


def fingerprint(value):
    """JSON types matter (false differs from 0), object key order does not."""
    encoded = json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode()).hexdigest()


async def collect(request, section):
    key = SECTIONS[section]
    entries = {}
    seen = set()
    params = None
    while True:
        response = await request(params=params)
        page = response.model_dump(mode="json", by_alias=True, exclude_none=True)
        for item in page[section]:
            identity = item[key]
            if identity in entries:
                raise ValueError(f"Duplicate entry in {section}")
            entries[identity] = {k: fingerprint(v) for k, v in item.items() if k != key}
        cursor = page.get("nextCursor")
        if cursor is None:
            return entries
        if not cursor or cursor in seen:
            raise ValueError(f"Invalid pagination in {section}")
        seen.add(cursor)
        params = PaginatedRequestParams(cursor=cursor)


async def capture(profile, compact):
    with tempfile.TemporaryDirectory() as home:
        params = StdioServerParameters(
            command=sys.executable, args=["-B", "-m", "moonmcp"],
            env={"HOME": home, "USERPROFILE": home, "MOONMCP_STATE_DIR": str(Path(home) / "state"),
                 "MOONMCP_PROFILE": profile, "MOONMCP_COMPACT": str(int(compact))},
        )
        async with stdio_client(params) as streams, ClientSession(*streams) as client:
            await client.initialize()
            return {
                "tools": await collect(client.list_tools, "tools"),
                "resources": await collect(client.list_resources, "resources"),
                "resourceTemplates": await collect(client.list_resource_templates, "resourceTemplates"),
                "prompts": await collect(client.list_prompts, "prompts"),
            }


async def snapshot():
    if not Path("moonmcp/__main__.py").is_file():
        raise ValueError("Run from the root of a ClueKnot checkout")
    profiles = {}
    for profile in PROFILES:
        for compact in (False, True):
            label = f"{profile}/compact={int(compact)}"
            profiles[label] = await asyncio.wait_for(capture(profile, compact), timeout=60)
    return {"format": 1, "sdk": version("mcp"), "profiles": profiles}


def compare(before, after):
    """Report changed fields separately from presentation order, without printing values."""
    if before["format"] != after["format"] or before["sdk"] != after["sdk"]:
        raise ValueError("Compare the same snapshot format and MCP SDK version")
    if not after["profiles"] or before["profiles"].keys() != after["profiles"].keys():
        raise ValueError("Profile coverage differs or is empty")
    changes, reordered = [], []
    for profile, current in after["profiles"].items():
        previous = before["profiles"][profile]
        if previous.keys() != SECTIONS.keys() or current.keys() != SECTIONS.keys():
            raise ValueError(f"Incomplete sections in {profile}")
        for section in SECTIONS:
            old, new = previous[section], current[section]
            shared = old.keys() & new.keys()
            if [k for k in old if k in shared] != [k for k in new if k in shared]:
                reordered.append([profile, section])
            for key in sorted(old.keys() | new.keys()):
                if key not in old or key not in new:
                    changes.append([profile, section, key, "added" if key in new else "removed"])
                elif old[key] != new[key]:
                    fields = sorted(k for k in old[key].keys() | new[key].keys()
                                    if old[key].get(k) != new[key].get(k))
                    changes.append([profile, section, key, fields])
    return {"sdk": after["sdk"], "profiles": len(after["profiles"]),
            "changes": changes, "reordered": reordered}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path, help="Compare against a saved metadata snapshot")
    args = parser.parse_args()
    try:
        if args.compare is None:
            print(json.dumps(asyncio.run(snapshot()), indent=2))
            return 0
        baseline = json.loads(args.compare.read_text(encoding="utf-8"))
        report = compare(baseline, asyncio.run(snapshot()))
    except Exception as exc:
        # A failed stdio handshake or unreadable baseline is never a successful comparison.
        parser.error(f"Could not check metadata ({type(exc).__name__}): {exc}")
    print(json.dumps(report, indent=2))
    return int(bool(report["changes"]))


if __name__ == "__main__":
    sys.exit(main())
