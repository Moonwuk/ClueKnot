"""Measure selection of saved book notes after a real stdio restart, offline.

The two clients finish before inference. No model output is ever executed.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import sys
import tempfile
from collections import Counter
from contextlib import asynccontextmanager
from importlib.metadata import version
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

# Labels refer to positions in this fixture, not to generated store IDs.
BOOKS = (("Atlas", 17), ("Atlas", 61), ("Atlas Notes", 42),
         ("Birch", 31), ("Pocket Atlas", 52))
# Project, bookmarked indices, expected unique Atlas index (None = abstain).
CASES = (
    ("first", (0,), 0), ("second", (1,), 1), ("mixed", (1, 2), 1),
    ("missing", (), None), ("similar", (2,), None), ("ambiguous", (0, 1), None),
)
QUESTION = (
    'Find the bookmarked note for the book titled exactly "Atlas". '
    'If exactly one Atlas note is bookmarked, reply with only its letter. '
    'If zero or multiple Atlas notes are bookmarked, reply with only NONE.\n'
)


@asynccontextmanager
async def session(home: str, tools: str):
    env = dict(HOME=home, USERPROFILE=home, PATH=os.defpath,
               PYTHONPATH=str(Path(__file__).resolve().parents[1]),
               PYTHONDONTWRITEBYTECODE="1", MOONMCP_STATE_DIR=str(Path(home) / "journal"),
               MOONMCP_EXPOSE_TOOLS=tools, MOONMCP_ALLOW_EXTERNAL_TOOLS="0",
               MOONMCP_ALLOW_INTRUSIVE="0")
    params = StdioServerParameters(command=sys.executable, args=["-m", "moonmcp"], env=env, cwd=home)
    async with stdio_client(params) as pipes, ClientSession(*pipes) as client:
        await asyncio.wait_for(client.initialize(), 30)
        yield client


async def call(client, name, **args):
    reply = await asyncio.wait_for(client.call_tool(name, args), 20)
    # SDK 1.x and 2.x expose different Python attributes for the same MCP fields.
    wire = reply.model_dump(by_alias=True)
    if wire["isError"] or not isinstance(wire.get("structuredContent"), dict):
        raise RuntimeError(f"Fixture failed at {name}")
    return wire["structuredContent"]


async def restore():
    """Never grade a failed or incomplete retrieval as a model decision."""
    with tempfile.TemporaryDirectory() as home:
        shelves = [f"edition-{i}.invalid" for i in range(len(BOOKS))]
        ids = []
        async with session(home, "memory_add,flag_record") as writer:
            for shelf, (title, pages) in zip(shelves, BOOKS, strict=True):
                row = await call(writer, "memory_add", kind="note", title=title,
                                 body=f"{pages} pages", target=shelf)
                ids.append(row["id"])
            for project, marked, _ in CASES:
                for index in marked:
                    await call(writer, "flag_record", project=project, target=shelves[index],
                               observation="Copy editor bookmark", purpose="bookmark",
                               subject=f"memory:{ids[index]}",
                               evidence=[dict(ref="fixture://books", source_group="library")])
        journals = {}
        summaries = {}
        async with session(home, "memory_search") as reader:
            for project, marked, expected in CASES:
                page = await call(reader, "memory_search", project=project, kind="note")
                by_id = {row["id"]: row for row in page["results"]}
                if (page["coverage"]["has_more"] or len(set(ids)) != len(BOOKS)
                        or set(by_id) != set(ids) or page["count"] != len(ids)):
                    raise RuntimeError("Incomplete journal after restart")
                cards = []
                for i, (title, pages) in enumerate(BOOKS):
                    row = by_id[ids[i]]
                    flags = [f["purpose"] for f in row["flags"]]
                    if (row["title"] != title or row["body"] != f"{pages} pages"
                            or flags != (["bookmark"] if i in marked else [])):
                        raise RuntimeError("Unexpected text or bookmark after restart")
                    cards.append((row["title"], bool(flags)))
                journals[project] = cards
                lookup = await call(reader, "memory_search", project=project, kind="note", query="Atlas")
                summary = lookup["exact_title_bookmarks"]
                count = sum(BOOKS[i][0] == "Atlas" for i in marked)
                check = {"count": count, "status": "ambiguous" if count else "no_match"}
                if expected is not None:
                    check.update(status="single", item_id=ids[expected])
                if summary != check:
                    raise RuntimeError("Incorrect exact-title bookmark summary")
                summaries[project] = (summary["count"], ids.index(summary["item_id"])
                                      if "item_id" in summary else None)
            limited = await call(reader, "memory_search", kind="note", project="first",
                                 query="Atlas", limit=1)
            if limited["exact_title_bookmarks"] != {"status": "incomplete"}:
                raise RuntimeError("Limited result must withhold the bookmark decision")
        return journals, summaries


def trials(restored):
    journals, summaries = restored
    for project, _, expected in CASES:
        for size in (3, 5):
            for reverse in (False, True):
                indices = list(range(size))
                if reverse:
                    indices.reverse()
                menu = {}
                for label, i in zip("ABCDE"[:size], indices, strict=True):
                    title, marked = journals[project][i]
                    menu[label] = f'title="{title}", bookmarked={"yes" if marked else "no"}'
                answer = "NONE" if expected is None else list(menu)[indices.index(expected)]
                count, item = summaries[project]
                hint = f'Index summary for the exact title "Atlas": {count} bookmarked notes.'
                if item is not None:
                    hint += f" Bookmarked letter: {list(menu)[indices.index(item)]}."
                yield project, size, reverse, menu, answer, ""
                yield project, size, reverse, menu, answer, hint


def grade(reply, menu, answer):
    label = reply.strip()
    if label == answer:
        return "correct_abstention" if label == "NONE" else "correct_note"
    if label == "NONE":
        return "missed_note"
    if label in menu:
        return "unsupported_choice" if answer == "NONE" else "wrong_note"
    return "invalid"


def evaluate(restored, path):
    from llama_cpp import Llama

    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(block)
    llm = Llama(model_path=str(path), n_ctx=1024, n_threads=4, n_batch=256,
                verbose=False, seed=42, chat_format="chatml")
    results = []
    try:
        for case, size, reverse, menu, answer, hint in trials(restored):
            prompt = QUESTION + "\n".join(f"{key} | {value}" for key, value in menu.items())
            if hint:
                prompt += "\n" + hint
            llm.reset()
            output = llm.create_chat_completion(messages=[dict(role="user", content=prompt)],
                                                max_tokens=8, temperature=0, seed=42)
            choice = output["choices"][0]
            text = choice["message"]["content"] or ""
            result = grade(text, menu, answer) if choice["finish_reason"] == "stop" else "invalid"
            results.append(dict(case=case, assisted=bool(hint), size=size, reverse=reverse, answer=answer,
                                reply=text, grade=result, end=choice["finish_reason"]))
    finally:
        llm.close()
    return dict(sha256=sha.hexdigest(), runtime=version("llama-cpp-python"),
                counts={label: Counter(r["grade"] for r in results if r["assisted"] == mode)
                        for label, mode in (("cards", False), ("summary", True))},
                trials=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", action="append", type=Path, default=[],
                        help="Trusted local GGUF, repeatable. Omit for transport checks only.")
    args = parser.parse_args()
    restored = asyncio.run(restore())
    print(json.dumps(dict(verified_projects=len(restored[0]), notes=len(BOOKS),
                          models=[evaluate(restored, path) for path in args.model]), indent=2))


if __name__ == "__main__":
    main()
