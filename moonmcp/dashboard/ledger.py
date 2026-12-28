"""A bounded read-only projection of local metadata. No free text crosses the API."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from .. import check_status
from ..flags import _effective_status
from ..journal_check import check_location, journal_reader, state_info
from .graph_review import GraphReview

LIMIT = 600
STATES = frozenset(
    """
    untrusted curated true_positive false_positive duplicate wont_fix unknown
    confirmed rejected insufficient submitted accepted new open closed resolved
    refuted dismissed archived linked pending active stale reviewed
""".split()
)
# Closed vocabulary. Neither source text nor custom graph predicates leave SQLite as labels.
ENTITY_LABELS = frozenset(
    {
        "service",
        "component",
        "library",
        "module",
        "browser",
        "sqlite",
        "project",
        "technology",
        "document",
        "database",
        "dataset",
        "application",
        "team",
    }
)
RELATION_LABELS = frozenset(
    {
        "contains",
        "uses",
        "references",
        "describes",
        "part_of",
        "depends_on",
        "related_to",
    }
)
# Fixed identifiers only. No value or field name from a journal becomes SQL.
SOURCES = {
    "notes": """id,created_at,trust,revision,target_key,provenance,
              finding_id IS NOT NULL OR source IN ('memory_add','memory_lesson') FROM mem.memory""",
    "entities": "id,created_at,trust,revision,name,target_identity,kind FROM mem.entities",
    "records": "id,created_at,outcome FROM main.findings",
    "marks": "rowid,id,created_at,status,expires_at FROM mem.observation_flags",
    "revisions": """id,item_type,item_id,revision,recorded_at,trust,accepted,
        CASE WHEN length(CAST(content AS BLOB))<=65536 THEN content END
        FROM mem.memory_revisions""",
    "decisions": "id,finding_id,changed_at,outcome,previous FROM main.finding_decisions",
    "reviews": "id,finding_id,recorded_at,verdict FROM main.editorial_reviews",
    "history": "id,finding_id,recorded_at,'' FROM main.historical_reviews",
    "activity": """id,object_id,created_at,kind,CASE WHEN kind='review'
        AND length(CAST(detail AS BLOB))<=65536 THEN detail END
        FROM mem.analysis_events WHERE kind IN ('review','marked','unmarked','linked','relation_retired')
        AND object_id IN (SELECT id FROM mem.observation_flags)""",
    "external": "id,review_id,recorded_at,status FROM main.editorial_platform",
    "copies": "finding_id,memory_id FROM main.finding_mirrors",
    "tags": "flag_id,subject FROM mem.flag_marks WHERE active=1",
    "connections": "src,dst FROM mem.flag_relations WHERE active=1",
    "relations": "src,dst,target_identity,target_key,rel FROM mem.relations",
}


def stamp(value: object) -> str:
    if isinstance(value, str) and 10 <= len(value) <= 40:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
        except (ValueError, OverflowError):
            pass
    return ""


def status(value: object) -> str:
    return str(value) if isinstance(value, str) and value in STATES else "unknown"


def ref(prefix: str, value: object) -> str:
    return f"{prefix}{value}" if type(value) is int and value > 0 else ""


class Projection:
    def __init__(self, db: sqlite3.Connection, *, owner: bool = False):
        self.review = GraphReview(owner=owner)
        self.db = db
        self.nodes: dict[str, dict] = {}
        self.unresolved: list[list[str]] = []
        self.edges: list[list[str]] = []
        self.edge_labels: dict[int, str] = {}
        self.events: list[dict] = []
        self.sections: dict[str, dict] = {}
        self.flags: dict[str, str] = {}
        self.entities: dict[tuple, list[str]] = {}
        self.qualified: dict[tuple, list[str]] = {}
        self.targets: dict[str, str] = {}
        self.client_notes: set[str] = set()
        self.reviews: dict[int, str] = {}
        self.fields: dict[tuple, int] = {}

    def rows(self, key: str) -> list:
        part = self.sections[key] = {"count": 0, "missing": 0, "limited": False, "error": False}
        try:
            # One extra row distinguishes a full page from an incomplete sample.
            rows = self.db.execute(
                f"SELECT {SOURCES[key]} ORDER BY rowid DESC LIMIT ?", (LIMIT + 1,)
            ).fetchall()
        except sqlite3.Error:
            part["error"] = True
            return []
        part.update(count=min(len(rows), LIMIT), limited=len(rows) > LIMIT)
        return rows[:LIMIT]

    def gap(self, key: str) -> None:
        self.sections[key]["missing"] += 1

    def add(
        self, section: str, code: str, date: str, state: str, revision: int = 0, origin: str = ""
    ) -> None:
        if not code or code in self.nodes:
            self.gap(section)
            return
        when = stamp(date)
        if not when:
            self.gap(section)
        self.nodes[code] = {
            "id": code,
            "at": when,
            "state": status(state),
            "origin": origin or section,
            "current": revision if type(revision) is int else 0,
            "versions": [],
        }
        self.events.append(dict(node=code, at=when, kind="created", state=""))

    def records(self) -> None:
        for i, dt, trust, rev, key, provenance, client in self.rows("notes"):
            code = ref("M", i)
            # Match the effective trust of existing records read through MemoryStore.
            if client:
                self.client_notes.add(code)
                trust = "untrusted"
            origin = provenance if provenance in ("manual", "inferred", "extracted") else "notes"
            self.add("notes", code, dt, trust, rev, origin)
            self.targets[code] = key
        for i, dt, trust, rev, name, identity, kind in self.rows("entities"):
            code = ref("E", i)
            self.add("entities", code, dt, trust, rev)
            if code in self.nodes:
                self.review.entity(code, kind, identity, name)
            if code in self.nodes and kind in ENTITY_LABELS:
                self.nodes[code]["category"] = kind
            self.entities.setdefault((identity, name), []).append(code)
            self.qualified.setdefault((identity, f"{kind}:{name}"), []).append(code)
        for i, dt, outcome in self.rows("records"):
            self.add("records", ref("R", i), dt, outcome)
        now = datetime.now(timezone.utc).isoformat()
        for i, fid, dt, state, expiry in self.rows("marks"):
            code = ref("B", i)
            self.add("marks", code, dt, _effective_status(state, expiry, now))
            self.flags[fid] = code

    def compare_keys(
        self, code: str, raw: str | None, *, current_note: bool = False
    ) -> dict | None:
        """Assign per-record equality classes, never send hashes or text to readers."""
        try:
            entry = json.loads(raw or "")
        except (ValueError, RecursionError, TypeError):
            return None
        if not isinstance(entry, dict):
            return None
        fields = {}
        for name in ("title", "body", "tags", "kind", "source", "name", "attrs", "provenance"):
            if name in entry:
                value = entry[name]
                if value is not None and not isinstance(value, str):
                    return None
                digest = hashlib.sha256(json.dumps(value).encode()).digest()
                key = (code, name, digest)
                fields[name] = self.fields.setdefault(key, len(self.fields) + 1)
        if current_note:
            self.review.note(code, entry)
        return fields

    def history(self) -> None:
        for _, table, i, rev, dt, trust, accepted, raw in self.rows("revisions"):
            prefix = {"memory": "M", "entities": "E"}.get(table)
            code = ref(prefix, i) if prefix else ""
            if code not in self.nodes or type(rev) is not int or rev < 1:
                self.gap("revisions")
                continue
            if code in self.client_notes:
                trust = "untrusted"
            fields = self.compare_keys(
                code,
                raw,
                current_note=(
                    table == "memory" and accepted == 1 and rev == self.nodes[code]["current"]
                ),
            )
            when = stamp(dt)
            if fields is None or not when:
                self.gap("revisions")
            self.nodes[code]["versions"].append(
                dict(n=rev, at=when, state=status(trust), accepted=accepted == 1, fields=fields)
            )
            self.events.append(
                dict(node=code, at=when, kind="revision", n=rev, state=status(trust))
            )
        for code, node in self.nodes.items():
            versions = node["versions"]
            versions.sort(key=lambda item: item["n"])
            if code[0] in "ME" and not any(
                v["n"] == node["current"] and v["accepted"] for v in versions
            ):
                self.gap("revisions")
        for _, flag_id, dt, kind, detail in self.rows("activity"):
            flag = self.flags.get(flag_id, "")
            if flag not in self.nodes:
                self.gap("activity")
                continue
            when = stamp(dt)
            if not when:
                self.gap("activity")
            state = previous = ""
            if kind == "review":
                try:
                    record = json.loads(detail or "")
                    if not isinstance(record, dict):
                        raise ValueError
                    state, previous = status(record.get("status")), status(record.get("before"))
                except (ValueError, RecursionError, TypeError):
                    self.gap("activity")
            self.events.append(dict(node=flag, at=when, kind=kind, state=state, before=previous))
        for group in ("decisions", "reviews", "history", "external"):
            for rid, i, dt, value, *before in self.rows(group):
                code = self.reviews.get(i, "") if group == "external" else ref("R", i)
                if code not in self.nodes:
                    self.gap(group)
                    continue
                if group == "reviews":
                    self.reviews[rid] = code
                when = stamp(dt)
                if not when:
                    self.gap(group)
                self.events.append(
                    dict(
                        node=code,
                        at=when,
                        kind=group,
                        state="" if group == "history" else status(value),
                        before=status(before[0]) if before and before[0] else "",
                    )
                )

    def edge(self, key: str, a: str, b: str, relation: str = "", identity: str = "") -> None:
        if a not in self.nodes or b not in self.nodes:
            self.gap(key)
            self.unresolved.append(
                [key, a if a in self.nodes else "", b if b in self.nodes else ""]
            )
            for code in (a, b):
                if code in self.nodes:
                    self.review.unresolved(code)
        else:
            if key == "relations":
                self.review.relation(len(self.edges), a, b, relation, identity)
            if relation in RELATION_LABELS:
                self.edge_labels[len(self.edges)] = relation
            self.edges.append([a, b, key])

    def resolve(self, value: str, identity: str, target: str) -> str:
        # Legacy graph finding:N refers to a memory ID, unlike flag marks.
        if isinstance(value, str) and re.fullmatch(r"finding:[1-9][0-9]{0,18}", value):
            code = "M" + value[8:]
            return code if not target or self.targets.get(code) == target else ""
        hits = self.qualified.get((identity, value)) or self.entities.get((identity, value), [])
        return hits[0] if len(hits) == 1 else ""

    def links(self) -> None:
        for finding, memory in self.rows("copies"):
            self.edge("copies", ref("R", finding), ref("M", memory))
        for flag, subject in self.rows("tags"):
            match = re.fullmatch(r"(memory|finding):([1-9][0-9]{0,18})", subject or "")
            code = ("M" if match[1] == "memory" else "R") + match[2] if match else ""
            self.edge("tags", self.flags.get(flag, ""), code)
        for src, dst in self.rows("connections"):
            self.edge("connections", self.flags.get(src, ""), self.flags.get(dst, ""))
        for src, dst, identity, target, relation in self.rows("relations"):
            self.edge(
                "relations",
                self.resolve(src, identity, target),
                self.resolve(dst, identity, target),
                relation,
                identity,
            )

    def build(self) -> dict:
        self.records()
        self.history()
        self.links()
        for section in self.sections.values():
            section["coverage"] = (
                "unavailable"
                if section["error"]
                else check_status.window(
                    section["count"], limited=section["limited"], skipped_files=section["missing"]
                )["coverage"]
            )
        states = {part["coverage"] for part in self.sections.values()}
        overall = (
            "unavailable"
            if states == {"unavailable"}
            else "partial"
            if states & {"unavailable", "partial"}
            else "complete"
            if self.nodes
            else "empty"
        )
        return {
            "coverage": overall,
            "graph_review": self.review.result(
                self.nodes, self.edges, complete=overall == "complete"
            ),
            "sections": self.sections,
            "nodes": list(self.nodes.values()),
            "edges": self.edges,
            "edge_labels": self.edge_labels,
            "unresolved": self.unresolved,
            "events": sorted(self.events, key=lambda e: e["at"], reverse=True),
        }


def snapshot(root: Path, *, owner: bool = False, anchors: dict[str, str] | None = None) -> dict:
    check_location(str(root))
    with journal_reader(root, preserve_idle=True) as db:
        deadline = time.monotonic() + 3
        db.set_progress_handler(lambda: int(time.monotonic() > deadline), 5000)
        projection = Projection(db, owner=owner)
        data = projection.build()
        if owner and anchors is not None:
            # Visible B numbers are SQLite rowids. Derive their identity from the original
            # flag ID instead. Never expose raw flag IDs outside this process.
            marks = {code: str(fid) for fid, code in projection.flags.items()}
            for code, node in projection.nodes.items():
                logical = json.dumps([code[0], marks.get(code, code), node["at"]])
                anchors[code] = hashlib.sha256(logical.encode()).hexdigest()
    data["location"] = state_info(str(root))["location_id"]
    return data
