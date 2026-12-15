"""Graphify integration with synthetic Markdown. No graph library required in core CI."""

import hashlib
import json

import pytest

from moonmcp import note_graph, pipeline


def test_projection_selects_only_document_links_and_provenance(tmp_path, monkeypatch):
    docs = tmp_path / "Atlas"
    docs.mkdir()
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(docs))
    (docs / "Index.md").write_text("private body\n[[Верстка]]", encoding="utf-8")
    (docs / "Верстка.md").write_text("Edition 1")
    (docs / ".private.md").write_text("Hidden")
    (docs / "Draft.json").write_text("Hidden")
    staging = tmp_path / "copy"
    hashes = note_graph._stage(docs, staging)
    assert set(hashes) == {"Index.md", "Верстка.md"}
    pages = [dict(node_kind="page", id=k, source_file=file, frontmatter={"private": "secret"})
             for k, file in enumerate(hashes)]
    link = dict(source=0, target=1, relation="references", confidence="EXTRACTED",
                source_file="Index.md", source_location="L2")
    data = {"nodes": pages, "edges": [link, {**link, "confidence": "INFERRED"},
                                     {**link, "target": 99}]}
    graph = note_graph._project(data, hashes)
    assert "private" not in str(graph) and "secret" not in str(graph) and str(tmp_path) not in str(graph)
    edge, = graph["links"]
    assert edge["ref"] == "obsidian/Index.md#L2"
    assert edge["file_sha256"] == pipeline.note_version(edge["ref"])
    assert edge["confidence"] == edge["provenance"] == "EXTRACTED"
    (docs / "Index.md").write_text("new body\n[[Верстка]]", encoding="utf-8")
    assert pipeline.note_version(edge["ref"]) != edge["file_sha256"]
    with pytest.raises(ValueError, match="Incomplete"):
        note_graph._project({**data, "nodes": pages[:1]}, hashes)
    with pytest.raises(ValueError, match="file and line"):
        note_graph._project({**data, "edges": [{**link, "source_location": None}]}, hashes)


def test_graph_refuses_ambiguous_names_and_writing_to_vault(tmp_path, monkeypatch):
    root = tmp_path / "notes"
    (root / "second").mkdir(parents=True)
    (root / "A.md").write_text("Source")
    (root / "second/a.md").write_text("Copy")
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(root))
    with pytest.raises(ValueError, match="Duplicate"):
        note_graph._stage(root, tmp_path / "copy")
    for destination in (root / "generated", tmp_path):
        with pytest.raises(ValueError, match="new snapshot"):
            note_graph.snapshot(destination)
    assert not (root / "generated").exists()


def test_graphify_when_installed(tmp_path, monkeypatch):
    pytest.importorskip("graphify.extract")
    root = tmp_path / "notes"
    root.mkdir()
    first = root / "Index.md"
    first.write_text("# Start\n[[Edition]]\n")
    (root / "Edition.md").write_text("# Edition\nEditor text\n")
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(root))
    out = tmp_path / "one"
    assert note_graph.snapshot(out) == {"pages": 2, "references": 1}
    graph = json.loads((out / "graph.json").read_text())
    edge, = graph["links"]
    assert edge["ref"] == "obsidian/Index.md#L2"
    assert edge["file_sha256"] == hashlib.sha256(first.read_bytes()).hexdigest()
    assert "Editor text" not in str(graph)
