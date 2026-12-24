"""Display-only OSI annotations for software diagrams. No discovery or free text."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass

COMPONENTS = frozenset(
    {"application", "browser", "service", "component", "library", "module", "database", "sqlite"}
)
RELATIONS = ("uses", "depends_on")
# No inference across layers, including the transport used by HTTP.
LABELS = {
    "L7": ("http", "http11", "http2", "http3", "grpc", "websocket", "sql"),
    "L6": ("json", "utf8", "xml", "protobuf"),
    "L5": ("integrated", "session"),
    "L4": ("tcp", "udp", "quic"),
    "L3": ("ip", "ipv4", "ipv6"),
    "L2": ("ethernet", "wifi"),
    "L1": ("copper", "fiber", "radio"),
}


@dataclass(frozen=True)
class Connection:
    source: str
    destination: str
    relation: str
    kind: str
    layers: tuple[tuple[str, str], ...]
    notes: tuple[tuple[str, tuple[str, ...]], ...]

    @property
    def key(self) -> tuple[str, str, str]:
        return self.source, self.destination, self.relation


def _identifier(value: object, prefix: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(prefix + r"-?[0-9]{1,19}", value):
        raise ValueError
    number = int(value[1:].lstrip("-"))
    if not 0 < number < 2**63:
        raise ValueError
    return prefix + str(number)


def parse(rows: object) -> tuple[Connection, ...]:
    """Validate the bounded owner configuration without opening any journal."""
    if not isinstance(rows, list) or len(rows) > 128:
        raise ValueError
    result: dict[tuple[str, str, str], Connection] = {}
    for row in rows:
        if not isinstance(row, dict) or row.keys() - {
            "from",
            "to",
            "relation",
            "kind",
            "layers",
            "notes",
        }:
            raise ValueError
        source = _identifier(row.get("from"), "E")
        destination = _identifier(row.get("to"), "E")
        kind = row.get("kind")
        relation = row.get("relation", "uses")
        if source == destination or kind not in ("network", "local") or relation not in RELATIONS:
            raise ValueError
        layers = row.get("layers", {})
        notes = row.get("notes", {})
        if not isinstance(layers, dict) or not isinstance(notes, dict):
            raise ValueError
        if kind == "local" and layers:
            raise ValueError
        for level, label in layers.items():
            if label not in LABELS.get(level, ()):
                raise ValueError
        references = []
        for level, ids in notes.items():
            if level not in ({"local"} if kind == "local" else layers):
                raise ValueError
            if not isinstance(ids, list) or not 1 <= len(ids) <= 16:
                raise ValueError
            normalized = tuple(_identifier(i, "M") for i in ids)
            if len(set(normalized)) != len(normalized):
                raise ValueError
            references.append((level, normalized))
        entry = Connection(
            source, destination, relation, kind, tuple(layers.items()), tuple(references)
        )
        if entry.key in result:
            raise ValueError
        result[entry.key] = entry
    return tuple(result.values())


def project(journal: dict, entries: tuple[Connection, ...]) -> dict:
    """Only attach metadata to visible directed connections and related notes."""
    components = {n["id"] for n in journal["nodes"] if n.get("category") in COMPONENTS}
    attachments: dict[str, set[str]] = defaultdict(set)
    visible: dict[tuple[str, str, str], None] = {}
    for index, (a, b, source) in enumerate(journal["edges"]):
        if source != "relations":
            continue
        verb = journal["edge_labels"].get(index)
        if a in components and b in components and a != b and verb in RELATIONS:
            visible[(a, b, verb)] = None
        if a.startswith("M") and b in components and verb in ("describes", "references"):
            attachments[b].add(a)
    routes = []
    skipped = 0
    for entry in entries:
        if entry.key not in visible:
            skipped += 1
            continue
        del visible[entry.key]
        a, b, verb = entry.key
        notes = {}
        for level, ids in entry.notes:
            notes[level] = [i for i in ids if i in attachments[a] or i in attachments[b]]
            skipped += len(ids) - len(notes[level])
        routes.append(
            dict(src=a, dst=b, verb=verb, kind=entry.kind, layers=dict(entry.layers), notes=notes)
        )
    for a, b, verb in visible:
        routes.append(dict(src=a, dst=b, verb=verb, kind="unknown", layers={}, notes={}))
    return {
        "routes": routes,
        "skipped": skipped,
        "components": sorted(components, key=lambda x: int(x[1:])),
    }
