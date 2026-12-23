"""Opt-in Graphify snapshot of local editorial Markdown, outside the MCP process."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import sys
import tempfile
from pathlib import Path

from . import note_sources


def _stage(root: Path, folder: Path) -> dict[str, str]:
    """Parse only the bytes we hashed, in a disposable tree without vault settings."""
    hashes: dict[str, str] = {}
    seen: set[str] = set()
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        file = rel.as_posix()
        if not note_sources.valid_name(file) or not path.is_file():
            continue
        if not note_sources.parse(f"obsidian/{file}#L1"):
            raise ValueError("A Markdown locator is too long")
        title = rel.stem.casefold()
        if title in seen:
            raise ValueError("Duplicate note names. Use unique titles for this snapshot")
        seen.add(title)
        raw, _ = note_sources.read_note(root, rel, note_sources.MAX_BYTES)
        if b"\x00" in raw or not raw.decode("utf-8").strip():
            raise ValueError("Expected non-empty UTF-8 Markdown")
        copy = folder / rel
        copy.parent.mkdir(parents=True, exist_ok=True)
        with copy.open("xb") as stream:
            stream.write(raw)
        hashes[file] = hashlib.sha256(raw).hexdigest()
    if not hashes:
        raise ValueError("No eligible Markdown notes")
    return hashes


def _project(data: dict, hashes: dict[str, str]) -> dict:
    """Keep page links with origins only. Drop prose, frontmatter and inferred links."""
    pages = {}
    for item in data["nodes"]:
        if item.get("node_kind") == "page" and item.get("source_file") in hashes:
            file = item["source_file"]
            pages[item["id"]] = {
                "id": item["id"], "label": Path(file).name, "node_kind": "page",
                "file_type": "document", "source_file": file, "source_location": "L1",
                "ref": f"obsidian/{file}#L1", "file_sha256": hashes[file],
            }
    if {n["source_file"] for n in pages.values()} != set(hashes):
        raise ValueError("Incomplete Graphify page index or overlapping page IDs")
    links = []
    for edge in data["edges"]:
        src, dst = edge["source"], edge["target"]
        if (src not in pages or dst not in pages or edge.get("relation") != "references"
                or edge.get("confidence") != "EXTRACTED"):
            continue
        file = pages[src]["source_file"]
        location = edge.get("source_location", "")
        ref = f"obsidian/{file}#{location}"
        if edge.get("source_file") != file or not note_sources.parse(ref):
            raise ValueError("Expected a file and line for each direct link")
        links.append({
            "source": src, "target": dst, "relation": "references", "confidence": "EXTRACTED",
            "provenance": "EXTRACTED", "source_file": file, "source_location": location,
            "ref": ref, "file_sha256": hashes[file],
        })
    return {"directed": True, "multigraph": False, "graph": {"generator": "moonmcp-notes"},
            "nodes": list(pages.values()), "links": links}


def snapshot(destination: Path) -> dict:
    root = note_sources.configured_root()
    if root is None:
        raise ValueError("Set MOONMCP_NOTES_DIR to a dedicated absolute notes directory")
    if destination.resolve().is_relative_to(root.resolve()) or destination.exists():
        raise ValueError("Choose a new snapshot folder outside the notes directory")
    try:
        from graphify.extract import extract
    except ImportError as exc:
        raise ValueError("Install graphifyy in the optional snapshot environment") from exc
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp) / "notes"
        hashes = _stage(root, staging)
        with contextlib.redirect_stdout(sys.stderr):
            data = extract([staging / name for name in hashes], root=staging,
                           cache_root=Path(tmp), parallel=False)
        graph = _project(data, hashes)
    destination.mkdir(parents=True, mode=0o700)
    with (destination / "graph.json").open("x", encoding="utf-8") as output:
        json.dump(graph, output, ensure_ascii=False, indent=2)
    return {"pages": len(graph["nodes"]), "references": len(graph["links"])}


def main() -> int:
    from .owner_config import run_configured

    return run_configured(_main)


def _main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("destination", type=Path, help="New folder for graph.json")
    args = cli.parse_args()
    try:
        print(json.dumps(snapshot(args.destination)))
    except (ValueError, OSError, RuntimeError) as exc:
        cli.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
