"""Persistent observations and evidence-backed hypotheses, without automatic findings.

The tables may share memory.db, but never inherit trust from the legacy memory
upsert path. Facts and their original evidence are immutable; reviews are events.
Project boundaries are mandatory, including when two projects share a hostname.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from .report.references import SourceChecks, selector

MarkPurpose = Literal["legacy", "bookmark", "evidence", "contradiction"]
PURPOSES = {"legacy", "bookmark", "evidence", "contradiction"}
FLAG_STATES = {"new", "reviewed", "refuted", "stale"}
HYPOTHESIS_STATES = {"proposed", "testing", "supported", "refuted", "inconclusive", "stale"}
IMPORTANCE = {"unknown", "low", "medium", "high"}


class EvidenceRef(BaseModel):
    """A source locator, not an instruction or an assertion of independent proof."""

    ref: str = Field(min_length=1, max_length=2000)
    source_group: str = Field(min_length=1, max_length=300)
    description: str = Field(default="", max_length=2000)
    content_hash: str = Field(default="", max_length=64)
    role: Literal["fact", "template"] = "fact"


def _text(value: str, name: str, limit: int = 4000, *, required: bool = True) -> str:
    value = value.strip()
    if (required and not value) or len(value) > limit:
        raise ValueError(f"{name} must contain {'1' if required else '0'}..{limit} characters")
    return value


def parse_subject(subject: str) -> tuple[str, int]:
    """Local record references have a namespace and a positive SQLite primary key."""
    match = re.fullmatch(r"(finding|memory|artifact):([1-9][0-9]{0,18})", subject)
    if not match or int(match[2]) > 2**63 - 1:
        raise ValueError("use finding:<id>, memory:<id> or artifact:<id>")
    return match[1], int(match[2])


def _effective_status(status: str, expires_at: str, now: str = "") -> str:
    if expires_at and expires_at <= (now or _now()) and status != "refuted":
        return "stale"
    return status


def target_key(target: str) -> str:
    """Exact host identity; paths and role context remain on the observation.

    An **explicit non-default port** is part of the host identity: two services
    on one box (e.g. ``:8080`` auth surface and ``:8443`` API) are different
    observation scopes and must not share a ``target_key`` bucket in the
    memory store (default ports 80/443 stay host-only)."""
    target = _text(target, "target", 2000)
    try:
        return ipaddress.ip_address(target.strip("[]")).compressed
    except ValueError:
        pass
    parsed = urlsplit(target if "://" in target else "//" + target)
    if parsed.username or parsed.password or not parsed.hostname:
        raise ValueError("target must be a hostname, IP, or URL without credentials")
    if parsed.scheme and parsed.scheme not in {"http", "https"}:
        raise ValueError("target URL must use http or https")
    host = parsed.hostname.rstrip(".")
    port = parsed.port  # None unless explicitly written in the URL
    try:
        canonical_host = ipaddress.ip_address(host).compressed
    except ValueError:
        try:
            canonical_host = host.encode("idna").decode("ascii").casefold()
        except UnicodeError as exc:
            raise ValueError("invalid target hostname") from exc
        if len(canonical_host) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in canonical_host.split(".")
        ):
            raise ValueError("invalid target hostname") from None
    if port is not None:
        scheme = parsed.scheme or ("https" if port == 443 else "http")
        default_port = {"http": 80, "https": 443}.get(scheme)
        if default_port is None or port != default_port:
            return f"{canonical_host}:{port}"
    return canonical_host


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _date(value: str, name: str) -> str:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{name} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat()


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _evidence(values: list[EvidenceRef | dict], *, required: bool = True) -> list[dict]:
    if len(values) > 50 or (required and not values):
        raise ValueError("provide 1..50 evidence references" if required else "at most 50 evidence references")
    result = []
    for item in values:
        ref = item if isinstance(item, EvidenceRef) else EvidenceRef.model_validate(item)
        data = ref.model_dump()
        data["ref"] = _text(data["ref"], "evidence ref", 2000)
        data["source_group"] = _text(data["source_group"], "source_group", 300)
        digest = data["content_hash"]
        if digest and (len(digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in digest)):
            raise ValueError("content_hash must be a SHA-256 hex digest")
        data["content_hash"] = digest.lower()
        if ref.role == "fact":
            data.pop("role")  # Keep pre-role fingerprints stable across upgrades.
        elif not digest or "prompt" not in (selector(data["ref"]) or {}):
            raise ValueError("A template needs a report_reference prompt and content_hash")
        if data not in result:
            result.append(data)
    return result


def _strings(values: list[str] | None, name: str, *, fold: bool = False) -> list[str]:
    if values is None:
        return []
    if len(values) > 50:
        raise ValueError(f"{name} accepts at most 50 entries")
    normalized = [_text(v, name, 300) for v in values]
    return sorted({v.casefold() if fold else v for v in normalized})


_SCHEMA = """
CREATE TABLE IF NOT EXISTS observation_flags (
    id TEXT PRIMARY KEY, project TEXT NOT NULL, target TEXT NOT NULL,
    target_key TEXT NOT NULL, observation TEXT NOT NULL, evidence TEXT NOT NULL,
    observation_kind TEXT NOT NULL, importance TEXT NOT NULL, auth_context TEXT NOT NULL,
    entities TEXT NOT NULL, tags TEXT NOT NULL, run_id TEXT NOT NULL,
    next_check TEXT NOT NULL, status TEXT NOT NULL, observed_at TEXT NOT NULL,
    expires_at TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    fingerprint TEXT NOT NULL, search_text TEXT NOT NULL,
    UNIQUE(project, fingerprint)
);
CREATE INDEX IF NOT EXISTS flags_target ON observation_flags(project,target_key,created_at);
CREATE TABLE IF NOT EXISTS flag_context_terms (
    flag_id TEXT NOT NULL REFERENCES observation_flags(id), project TEXT NOT NULL,
    term TEXT NOT NULL, PRIMARY KEY(flag_id,term)
);
CREATE INDEX IF NOT EXISTS flag_context_lookup ON flag_context_terms(project,term);
CREATE TABLE IF NOT EXISTS flag_marks (
    flag_id TEXT NOT NULL REFERENCES observation_flags(id),
    subject TEXT NOT NULL, reason TEXT NOT NULL, active INTEGER NOT NULL,
    PRIMARY KEY(flag_id,subject)
);
CREATE INDEX IF NOT EXISTS marks_subject ON flag_marks(subject,active,flag_id);
CREATE TABLE IF NOT EXISTS flag_relations (
    src TEXT NOT NULL REFERENCES observation_flags(id),
    dst TEXT NOT NULL REFERENCES observation_flags(id),
    relation TEXT NOT NULL, reason TEXT NOT NULL, created_at TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY(src,dst,relation)
);
CREATE TABLE IF NOT EXISTS analysis_hypotheses (
    id TEXT PRIMARY KEY, project TEXT NOT NULL, target TEXT NOT NULL, target_key TEXT NOT NULL,
    claim TEXT NOT NULL, alternatives TEXT NOT NULL, test_plan TEXT NOT NULL,
    expected_observation TEXT NOT NULL, run_id TEXT NOT NULL, status TEXT NOT NULL,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hypothesis_target ON analysis_hypotheses(project,target_key,created_at);
CREATE TABLE IF NOT EXISTS hypothesis_requests (
    project TEXT NOT NULL, run_id TEXT NOT NULL, key_hash TEXT NOT NULL,
    input_hash TEXT NOT NULL, hypothesis_id TEXT NOT NULL REFERENCES analysis_hypotheses(id),
    PRIMARY KEY(project,run_id,key_hash)
);
CREATE TABLE IF NOT EXISTS hypothesis_flags (
    hypothesis_id TEXT NOT NULL REFERENCES analysis_hypotheses(id),
    flag_id TEXT NOT NULL REFERENCES observation_flags(id),
    relation TEXT NOT NULL, reason TEXT NOT NULL, created_at TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY(hypothesis_id,flag_id,relation)
);
CREATE TABLE IF NOT EXISTS run_projects (
    run_id TEXT PRIMARY KEY, project TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS report_reviews (
    project TEXT NOT NULL, scope TEXT NOT NULL, revision TEXT NOT NULL,
    checks TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(project,scope)
);
CREATE TABLE IF NOT EXISTS analysis_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL,
    object_id TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS analysis_event_object ON analysis_events(project,object_id,id);
CREATE INDEX IF NOT EXISTS analysis_event_project ON analysis_events(project,id);
CREATE INDEX IF NOT EXISTS flags_run ON observation_flags(project,run_id);
CREATE INDEX IF NOT EXISTS hypotheses_run ON analysis_hypotheses(project,run_id);
CREATE INDEX IF NOT EXISTS flags_expiration ON observation_flags(project,expires_at);
"""


class FlagStore:
    def __init__(self, db_path: str | None = None) -> None:
        self.db_path = db_path or ":memory:"
        self._db = sqlite3.connect(self.db_path, timeout=10, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys=ON")
        self._lock = threading.RLock()
        self.references_enabled: Callable[[], bool] = lambda: True
        self.notes_enabled: Callable[[], bool] = lambda: True
        self._checks: SourceChecks | None = None
        self._source_version: str | None = None
        self._db.executescript(_SCHEMA)
        self._reviews: dict[str, dict] = {}
        self._prefetched: dict[str, dict] = {}
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            if "purpose" not in {r[1] for r in self._db.execute("PRAGMA table_info(flag_marks)")}:
                self._db.execute("ALTER TABLE flag_marks ADD COLUMN purpose TEXT NOT NULL DEFAULT 'legacy'")

    def project_scope(self, run_id: str, project: str, *, bind: bool = False) -> str:
        """Prefer the explicit binding. Infer historical scopes from existing analysis."""
        if not (run_id and project.strip()):
            return "required"
        project = _text(project, "project", 300)
        with self._lock:
            if bind:
                with self._db:
                    self._db.execute("BEGIN IMMEDIATE")
                    status = self.project_scope(run_id, project)
                    if status == "unbound":
                        self._db.execute("INSERT INTO run_projects VALUES(?,?)", (run_id, project))
                        return "bound"
                    return status
            bound = self._db.execute("SELECT project FROM run_projects WHERE run_id=?", (run_id,)).fetchone()
            if bound:
                return "bound" if project == bound[0] else "mismatch"
            projects = {r[0] for r in self._db.execute(
                "SELECT project FROM observation_flags WHERE run_id=? UNION "
                "SELECT project FROM analysis_hypotheses WHERE run_id=?", (run_id, run_id))}
            if not projects:
                return "unbound"
            return "inferred" if project in projects else "mismatch"


    def bind_inferred(self, run_id: str, project: str) -> None:
        """Explicit local operation only. Refuse ambiguous historical ownership."""
        project = _text(project, "project", 300)
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            if self.project_scope(run_id, project) == "bound":
                return
            projects = {r[0] for r in self._db.execute(
                "SELECT project FROM observation_flags WHERE run_id=? UNION "
                "SELECT project FROM analysis_hypotheses WHERE run_id=?", (run_id, run_id))}
            if projects != {project} or self.project_scope(run_id, project) != "inferred":
                raise ValueError("a single matching inferred project is required")
            self._db.execute("INSERT INTO run_projects VALUES(?,?)", (run_id, project))
            self._event(project, run_id, "project_bound", {"origin": "inferred"})

    def note_version(self, project: str, run_id: str, finding_id: int, note_id: int) -> list | None:
        """Only explicit evidence marks shared in the same project and run qualify."""
        with self._lock:
            if not self._db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                    "AND name='memory_revisions'").fetchone():
                return None
            row = self._db.execute("""
                SELECT m.revision,r.content_hash FROM memory m JOIN memory_revisions r
                  ON r.item_type='memory' AND r.item_id=m.id AND r.revision=m.revision AND r.accepted=1
                WHERE m.id=? AND m.kind='note' AND m.finding_id IS NULL AND m.run_id=?
                AND EXISTS (SELECT 1 FROM flag_marks a JOIN flag_marks b USING(flag_id)
                    JOIN observation_flags f ON f.id=a.flag_id
                    WHERE f.project=? AND f.run_id=? AND a.active=1 AND b.active=1
                    AND a.purpose='evidence' AND b.purpose='evidence'
                    AND a.subject=? AND b.subject=?)
                """, (note_id, run_id, project, run_id, f"finding:{finding_id}", f"memory:{note_id}")).fetchone()
            return list(row) if row else None

    def _check_binding(self, project: str, run_id: str) -> None:
        if run_id and self._db.execute(
                "SELECT 1 FROM run_projects WHERE run_id=? AND project<>?", (run_id, project)).fetchone():
            raise ValueError("project does not match the saved run binding")

    def marked_findings(self) -> set[int]:
        with self._lock:
            return {int(r[0].split(":")[1]) for r in self._db.execute(
                "SELECT DISTINCT subject FROM flag_marks WHERE subject LIKE 'finding:%'")}

    def close(self) -> None:
        self._db.close()

    def _event(self, project: str, object_id: str, kind: str, detail: dict) -> None:
        self._db.execute(
            "INSERT INTO analysis_events(project,object_id,kind,detail,created_at) VALUES(?,?,?,?,?)",
            (project, object_id, kind, _json(detail), _now()),
        )

    def _prefetch_flags(self, project: str, ids: list[str], now: str) -> None:
        """Load a page of shared observations and active marks exactly once per view."""
        if self._checks is None:
            return
        missing = sorted(set(ids).difference(self._prefetched))
        for start in range(0, len(missing), 400):
            page = missing[start:start + 400]
            slots = ",".join("?" for _ in page)
            marks: dict[str, dict[str, str]] = {}
            for fid, subject, purpose in self._db.execute(
                    f"SELECT flag_id,subject,purpose FROM flag_marks WHERE active=1 "
                    f"AND flag_id IN ({slots}) ORDER BY subject", page):
                marks.setdefault(fid, {})[subject] = purpose
            for row in self._db.execute(
                    f"SELECT * FROM observation_flags WHERE project=? AND id IN ({slots})",
                    (project, *page)):
                self._prefetched[row["id"]] = self._decode(dict(row), now, self._checks,
                                                             marks.get(row["id"], {}))

    def _new_checks(self) -> SourceChecks:
        return SourceChecks(self.references_enabled(), notes_enabled=self.notes_enabled())

    def _source_checks(self, object_id: str, refs: list[dict], checks: SourceChecks) -> dict:
        return self._combine_checks(checks.review(refs), self._reviews.get(object_id))

    @staticmethod
    def _combine_checks(result: dict, latest: dict | None) -> dict:
        if latest is not None:
            result["review_id"] = latest["id"]
            review = latest["checks"]
            if review:
                result["review_source_checks"] = review["source_checks"]
                for key in ("needs_review", "report_needs_review"):
                    result[key] = result.get(key, False) or review[key]
        return result

    def _row(self, table: str, project: str, object_id: str, *, now: str = "",
             checks: SourceChecks | None = None) -> dict:
        if table not in {"observation_flags", "analysis_hypotheses"}:
            raise ValueError("unknown object type")
        if table == "observation_flags" and object_id in self._prefetched:
            cached = self._prefetched[object_id]
            if cached["project"] == project:
                return cached.copy()
        row = self._db.execute(f"SELECT * FROM {table} WHERE project=? AND id=?",  # noqa: S608
                               (_text(project, "project", 300), object_id)).fetchone()
        if row is None:
            raise ValueError("unknown analysis object in this project")
        marks = None
        if table == "observation_flags":
            marks = dict(self._db.execute(
                "SELECT subject,purpose FROM flag_marks WHERE flag_id=? AND active=1 ORDER BY subject",
                (object_id,)))
        return self._decode(dict(row), now, self._checks or checks, marks)

    def _decode(self, result: dict, now: str, checks: SourceChecks | None,
                marks: dict[str, str] | None) -> dict:
        for field in ("evidence", "entities", "tags", "alternatives"):
            if field in result:
                result[field] = json.loads(result[field])
        result.pop("search_text", None)
        result.pop("fingerprint", None)
        if marks is not None:
            result["effective_status"] = _effective_status(result["status"], result["expires_at"], now)
            result["subjects"] = list(marks)
            result["mark_purposes"] = marks
            result["trust"] = "untrusted"
        if checks:
            result.update(self._source_checks(result["id"], result.get("evidence", []), checks))
            if "source_checks" in result or "review_source_checks" in result:
                result["check_scope"] = "batch"
        return result

    def record(self, project: str, target: str, observation: str,
               evidence: list[EvidenceRef | dict], *, observation_kind: str = "direct",
               importance: str = "unknown", auth_context: str = "",
               entities: list[str] | None = None, tags: list[str] | None = None,
               run_id: str = "", next_check: str = "", observed_at: str = "",
               expires_at: str = "", subject: str = "", purpose: MarkPurpose = "legacy") -> dict:
        project = _text(project, "project", 300)
        target = _text(target, "target", 2000)
        observation = _text(observation, "observation")
        host = target_key(target)
        if observation_kind not in {"direct", "inferred", "reported"}:
            raise ValueError("observation_kind must be direct, inferred or reported")
        if importance not in IMPORTANCE:
            raise ValueError("importance must be unknown, low, medium or high")
        refs = _evidence(evidence)
        entity_list, tag_list = _strings(entities, "entities"), _strings(tags, "tags", fold=True)
        auth_context = _text(auth_context, "auth_context", 300, required=False)
        run_id = _text(run_id, "run_id", 100, required=False)
        next_check = _text(next_check, "next_check", required=False)
        observed = _date(observed_at, "observed_at") if observed_at else _now()
        expires = _date(expires_at, "expires_at") if expires_at else ""
        if expires and expires <= observed:
            raise ValueError("expires_at must be later than observed_at")
        # Identical retries reuse an observation. A new source or explicit time
        # creates a new flag, preserving repeated observations over time.
        signature = [target, observation, refs, observation_kind, auth_context,
                     entity_list, tag_list, run_id, observed if observed_at else "", expires]
        if subject:
            parse_subject(subject)
            signature.append(subject)
        if purpose != "legacy":
            if not subject or purpose not in PURPOSES:
                raise ValueError("mark purpose requires a subject and a valid purpose")
            signature.append(purpose)
        fingerprint = hashlib.sha256(_json(signature).encode()).hexdigest()
        now, flag_id = _now(), "flag_" + uuid.uuid4().hex
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            self._check_binding(project, run_id)
            existing = self._db.execute(
                "SELECT id FROM observation_flags WHERE project=? AND fingerprint=?",
                (project, fingerprint),
            ).fetchone()
            if existing:
                return {"flag": self.get(project, existing["id"]),
                        "created": False, "related": self.related(project, existing["id"])}
            self._db.execute(
                "INSERT INTO observation_flags VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (flag_id, project, target, host, observation, _json(refs), observation_kind,
                 importance, auth_context, _json(entity_list), _json(tag_list), run_id,
                 next_check, "new", observed, expires, now, now, fingerprint,
                 " ".join([observation, *entity_list, *tag_list, next_check]).casefold()),
            )
            self._event(project, flag_id, "recorded", {"evidence": refs})
            if subject:
                self._mark(project, flag_id, subject, observation, True, purpose)
            self._db.executemany("INSERT INTO flag_context_terms VALUES(?,?,?)",
                                 [(flag_id, project, term) for term in self._terms(
                                     {"target_key": host, "entities": entity_list,
                                      "tags": tag_list, "evidence": refs})])
        return {"flag": self.get(project, flag_id), "created": True,
                "related": self.related(project, flag_id)}

    def get(self, project: str, flag_id: str, *, include_history: bool = False) -> dict:
        project = _text(project, "project", 300)
        with self._page_read():
            result = self._row("observation_flags", project, flag_id)
            # A focused read has its own budget. No unrelated reference is reopened.
            checks = self._new_checks()
            original = checks.review(result["evidence"])
            event = self._db.execute("""SELECT id,detail FROM analysis_events
                WHERE project=? AND object_id=? AND kind='review' ORDER BY id DESC LIMIT 1""",
                (project, flag_id)).fetchone()
            latest = None
            if event:
                latest = {"id": event[0], "checks": checks.review(json.loads(event[1]).get("evidence", []))}
            result.update(self._combine_checks(original, latest))
            if "source_checks" in result or "review_source_checks" in result:
                result["check_scope"] = "flag"
            result["links"] = [dict(r) for r in self._db.execute(
                "SELECT src,dst,relation,reason,active FROM flag_relations WHERE src=? OR dst=?",
                (flag_id, flag_id))]
            result["hypotheses"] = [dict(r) for r in self._db.execute(
                "SELECT hypothesis_id,relation,reason,active FROM hypothesis_flags WHERE flag_id=?", (flag_id,))]
            if include_history:
                result["history"] = self.history(project, flag_id)
            return result

    def history(self, project: str, object_id: str) -> list[dict]:
        project = _text(project, "project", 300)
        with self._lock:
            return [{**dict(r), "detail": json.loads(r["detail"])} for r in self._db.execute(
                "SELECT id,kind,detail,created_at FROM analysis_events WHERE project=? AND object_id=? ORDER BY id",
                (project, object_id))]

    @contextmanager
    def _page_read(self) -> Iterator[None]:
        """Pin related SELECTs, including both pages of a brief, to one SQLite view."""
        with self._lock:
            if self._db.in_transaction:
                yield
            else:
                with self._db:
                    self._db.execute("BEGIN")
                    yield

    @contextmanager
    def source_view(self, project: str, run_id: str = "") -> Iterator[None]:
        """Sample tracked versions once, including support outside the first page."""
        with self._page_read():
            if self._checks is not None or not project:
                yield
                return
            project = _text(project, "project", 300)
            checks = self._new_checks()
            rows = self._db.execute("""
                SELECT id,evidence FROM observation_flags WHERE project=?
                AND id IN (SELECT flag_id FROM flag_context_terms WHERE project=?
                           AND (term GLOB 'r:prompts/*' OR term GLOB 'r:nuclei_index.sqlite3#*'
                                OR term GLOB 'r:writeups/*' OR term GLOB 'r:obsidian/*'))
                AND (?='' OR run_id=? OR id IN (
                    SELECT l.flag_id FROM hypothesis_flags l JOIN analysis_hypotheses h
                    ON h.id=l.hypothesis_id WHERE h.project=? AND h.run_id=? AND l.active=1))
                ORDER BY id""", (project, project, run_id, run_id, project, run_id))
            digest = hashlib.sha256()
            tracked = False
            for row in rows:
                review = checks.review(json.loads(row["evidence"]))
                if review:
                    tracked = True
                    digest.update(_json([row["id"], review]).encode())
            # The most recent review replaces the prior review, never the original
            # observation. Include dependencies attached only to a review event.
            reviews = {}
            for event_id, oid, detail in self._db.execute("""
                WITH selected(id) AS (
                    SELECT id FROM observation_flags WHERE project=? AND (?='' OR run_id=?)
                    UNION SELECT id FROM analysis_hypotheses WHERE project=? AND (?='' OR run_id=?)
                    UNION SELECT l.flag_id FROM hypothesis_flags l JOIN analysis_hypotheses h
                    ON h.id=l.hypothesis_id WHERE h.project=? AND h.run_id=? AND l.active=1)
                SELECT id,object_id,detail FROM analysis_events WHERE id IN (
                    SELECT MAX(id) FROM analysis_events WHERE project=? AND kind='review'
                    AND object_id IN (SELECT id FROM selected) GROUP BY object_id)
                ORDER BY object_id""", (project, run_id, run_id, project, run_id, run_id,
                                        project, run_id, project)):
                review = checks.review(json.loads(detail).get("evidence", []))
                reviews[oid] = {"id": event_id, "checks": review}
                if review:
                    tracked = True
                    digest.update(_json([oid, event_id, review]).encode())
            self._reviews = reviews
            self._source_version = digest.hexdigest() if tracked else None
            self._checks = checks
            try:
                yield
            finally:
                self._source_version = self._checks = None
                self._reviews.clear()
                self._prefetched.clear()

    def save_report_review(self, project: str, scope: str, revision: str, checks: dict) -> dict:
        """Remember the last successful selection. No report text or source paths."""
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            previous = self._db.execute(
                "SELECT revision,checks FROM report_reviews WHERE project=? AND scope=?",
                (project, scope)).fetchone()
            if not previous or previous[0] != revision:
                self._db.execute("INSERT OR REPLACE INTO report_reviews VALUES(?,?,?,?,?)",
                                 (project, scope, revision, _json(checks), _now()))
            if not previous:
                return {"revision": revision, "status": "baseline", "changed_source_flags": 0}
            prior = json.loads(previous[1])
            changed = sum(prior.get(key) != checks.get(key) for key in prior.keys() | checks.keys())
            return {"revision": revision, "status": "unchanged" if previous[0] == revision else "changed",
                    "changed_source_flags": changed}

    def _snapshot(self, project: str, now: str, filters: list) -> str:
        latest = self._db.execute(
            "SELECT id,object_id FROM analysis_events WHERE project=? ORDER BY id DESC LIMIT 1",
            (project,)).fetchone()
        expired = self._db.execute(
            "SELECT MAX(expires_at) FROM observation_flags WHERE project=? AND expires_at<=?",
            (project, now)).fetchone()[0]
        version = [project, *filters, list(latest) if latest else None, expired]
        if self._source_version:
            version.append(self._source_version)
        return hashlib.sha256(_json(version).encode()).hexdigest()

    @staticmethod
    def _stale_snapshot() -> dict:
        return {"error": "stale_snapshot", "detail": "Project data or filters changed.",
                "recovery": "Discard previous pages and restart at offset 0 without snapshot."}

    def _activity(self, project: str, run_id: str, now: str) -> tuple:
        """Events and expired observations that affect this run, including linked support."""
        row = self._db.execute("""
            WITH selected(id) AS (
                SELECT id FROM analysis_hypotheses WHERE project=? AND run_id=?
            ), tracked(id) AS (
                SELECT id FROM observation_flags WHERE project=? AND run_id=?
                UNION SELECT flag_id FROM hypothesis_flags WHERE hypothesis_id IN selected
                UNION SELECT id FROM selected
            )
            SELECT (SELECT MAX(id) FROM analysis_events WHERE project=? AND object_id IN tracked),
                   (SELECT MAX(expires_at) FROM observation_flags
                    WHERE id IN tracked AND expires_at<>'' AND expires_at<=?)
        """, (project, run_id, project, run_id, project, now)).fetchone()
        return (*row, self._source_version, self.project_scope(run_id, project))

    def query(self, project: str, *, target: str = "", query: str = "", status: str = "",
              run_id: str = "", limit: int = 20, offset: int = 0, subject: str = "",
              exact_target: bool = False, snapshot: str = "", _at: str = "") -> dict:
        """One consistent page. A changed project or filter invalidates a supplied token."""
        project = _text(project, "project", 300)
        now = _at or _now()
        if status and status not in FLAG_STATES:
            raise ValueError("invalid flag status")
        if not 1 <= limit <= 100 or not 0 <= offset <= 100000:
            raise ValueError("limit must be 1..100; offset must be 0..100000")
        conditions, args = ["project=?"], [project]
        if subject:
            parse_subject(subject)
            conditions.append("id IN (SELECT flag_id FROM flag_marks WHERE subject=? AND active=1)")
            args.append(subject)
        if exact_target:
            conditions.append("target=?")
            args.append(_text(target, "target", 2000))
        elif target:
            conditions.append("target_key=?")
            args.append(target_key(target))
        if run_id:
            conditions.append("run_id=?")
            args.append(run_id)
        # Filtering and temporal status are evaluated before pagination.
        if status == "stale":
            conditions.append("(status='stale' OR (expires_at<>'' AND expires_at<=? AND status<>'refuted'))")
            args.append(now)
        elif status:
            conditions.append("status=?")
            args.append(status)
            if status != "refuted":
                conditions.append("(expires_at='' OR expires_at>?)")
                args.append(now)
        for term in _text(query, "query", 1000, required=False).casefold().split():
            conditions.append("search_text LIKE ? ESCAPE '\\'")
            args.append("%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
        where = " AND ".join(conditions)
        with self.source_view(project, run_id):
            token = self._snapshot(project, now, [target, query, status, run_id, subject, exact_target])
            if snapshot and snapshot != token:
                return self._stale_snapshot()
            total = self._db.execute(f"SELECT COUNT(*) FROM observation_flags WHERE {where}", args).fetchone()[0]
            rows = self._db.execute(
                f"SELECT id FROM observation_flags WHERE {where} ORDER BY created_at DESC,id LIMIT ? OFFSET ?",
                [*args, limit, offset],
            ).fetchall()
            self._prefetch_flags(project, [r["id"] for r in rows], now)
            items = [self._row("observation_flags", project, r["id"], now=now) for r in rows]
        end = offset + len(items)
        return {"flags": items, "total": total, "next_offset": end if end < total else None,
                "snapshot": token, "offset": offset,
                "page_status": "first" if not offset else ("verified" if snapshot else "unchecked")}

    def update(self, project: str, flag_id: str, status: str, reason: str,
               evidence: list[EvidenceRef | dict] | None = None) -> dict:
        project = _text(project, "project", 300)
        if status not in FLAG_STATES:
            raise ValueError("invalid flag status")
        reason = _text(reason, "reason")
        refs = _evidence(evidence or [], required=status in {"reviewed", "refuted"})
        with self._lock, self._db:
            before = self._row("observation_flags", project, flag_id)
            if status in {"new", "reviewed"} and before["expires_at"] and before["expires_at"] <= _now():
                raise ValueError("expired observations require a new observation with fresh evidence")
            self._db.execute("UPDATE observation_flags SET status=?,updated_at=? WHERE id=?",
                             (status, _now(), flag_id))
            self._event(project, flag_id, "review", {"before": before["status"], "status": status,
                                                     "reason": reason, "evidence": refs})
        return self.get(project, flag_id, include_history=True)

    def _mark(self, project: str, flag_id: str, subject: str, reason: str, active: bool,
              purpose: MarkPurpose | None = None) -> str:
        """Reclassifications require an explicit purpose and retain their history."""
        previous = self._db.execute(
            "SELECT reason,active,purpose FROM flag_marks WHERE flag_id=? AND subject=?",
            (flag_id, subject)).fetchone()
        if not active and previous is None:
            raise ValueError("cannot retire a mark that does not exist")
        chosen = purpose if purpose is not None and active else (previous["purpose"] if previous else "legacy")
        if chosen not in PURPOSES:
            raise ValueError("invalid mark purpose")
        if previous and tuple(previous) == (reason, int(active), chosen):
            return chosen
        self._db.execute(
            "INSERT INTO flag_marks(flag_id,subject,reason,active,purpose) VALUES(?,?,?,?,?) "
            "ON CONFLICT(flag_id,subject) DO UPDATE SET reason=excluded.reason,"
            "active=excluded.active,purpose=excluded.purpose", (flag_id, subject, reason, int(active), chosen))
        self._event(project, flag_id, "marked" if active else "unmarked",
                    {"subject": subject, "reason": reason, "purpose": chosen})
        return chosen

    def annotate(self, project: str, kind: str, items: list[dict], *, run_id: str = "") -> None:
        """Attach current project-local bookmark metadata, never raw evidence."""
        if not project or not items:
            return
        project = _text(project, "project", 300)
        by_subject = {}
        for item in items:
            # A memory mirror and its finding represent the same saved object.
            if kind == "memory" and item.get("finding_id"):
                subject = f"finding:{item['finding_id']}"
            else:
                subject = f"{kind}:{item['id']}"
            item["subject"] = subject
            item["flags"] = []
            by_subject[subject] = item
        subjects = list(by_subject)
        with self.source_view(project, run_id):
            assert self._checks is not None
            for start in range(0, len(subjects), 500):
                page = subjects[start:start + 500]
                slots = ",".join("?" for _ in page)
                rows = self._db.execute(
                    "SELECT m.subject,m.purpose,f.id,f.importance,f.status,f.expires_at,f.evidence FROM flag_marks m "
                    "JOIN observation_flags f ON f.id=m.flag_id "
                    f"WHERE m.active=1 AND m.subject IN ({slots}) AND f.project=? "
                    "AND (?='' OR f.run_id=?) ORDER BY f.created_at DESC,f.id",
                    (*page, project, run_id, run_id))
                if kind == "finding" and run_id:
                    # Historical runs may span projects. Never lose a dependency
                    # by changing the requested project. Do not expose foreign data.
                    blocked = self._db.execute(
                        "SELECT DISTINCT m.subject FROM flag_marks m JOIN observation_flags f "
                        f"ON f.id=m.flag_id WHERE m.subject IN ({slots}) AND f.project<>? "
                        "AND f.run_id=? AND m.active=1 AND m.purpose!='bookmark'", (*page, project, run_id))
                    for other in blocked:
                        foreign_record = by_subject[other[0]]
                        if "review" in foreign_record:
                            foreign_record["review"]["other_project_dependency"] = True
                for row in rows:
                    by_subject[row["subject"]]["flags"].append({
                        "id": row["id"], "importance": row["importance"],
                        "effective_status": _effective_status(row["status"], row["expires_at"]),
                        **({"purpose": row["purpose"]} if row["purpose"] != "legacy" else {}),
                        **self._source_checks(row["id"], json.loads(row["evidence"]), self._checks),
                    })

    def link(self, project: str, src: str, dst: str, relation: str, reason: str,
             *, active: bool = True, purpose: MarkPurpose | None = None) -> dict:
        project = _text(project, "project", 300)
        reason = _text(reason, "reason")
        if src == dst:
            raise ValueError("cannot link a flag to itself")
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            self._row("observation_flags", project, src)
            if relation == "marks":
                parse_subject(dst)
                chosen = self._mark(project, src, dst, reason, active, purpose)
                return {"src": src, "dst": dst, "relation": relation, "reason": reason, "active": active,
                        **({"purpose": chosen} if chosen != "legacy" else {})}
            if purpose is not None:
                raise ValueError("purpose applies only to marks")
            if dst.startswith("hyp_"):
                self._row("analysis_hypotheses", project, dst)
                if relation not in {"supports", "contradicts"}:
                    raise ValueError("hypothesis relation must be supports or contradicts")
                table, left, right, values = "hypothesis_flags", "hypothesis_id", "flag_id", (dst, src)
            else:
                self._row("observation_flags", project, dst)
                if relation not in {"supports", "contradicts", "related", "derived_from"}:
                    raise ValueError("invalid flag relation")
                table, left, right, values = "flag_relations", "src", "dst", (src, dst)
            existing = self._db.execute(
                f"SELECT * FROM {table} WHERE {left}=? AND {right}=? AND relation=?",
                (*values, relation)).fetchone()
            if not active and existing is None:
                raise ValueError("cannot retire a relation that does not exist")
            if existing and existing["reason"] == reason and bool(existing["active"]) == active:
                return {"src": src, "dst": dst, "relation": relation, "reason": reason, "active": active}
            self._db.execute(
                f"INSERT INTO {table} VALUES(?,?,?,?,?,?) ON CONFLICT({left},{right},relation) "
                "DO UPDATE SET reason=excluded.reason,active=excluded.active",
                (*values, relation, reason, _now(), int(active)))
            self._event(project, dst, "linked" if active else "relation_retired",
                        {"src": src, "relation": relation, "reason": reason,
                         "before": dict(existing) if existing else None, "active": active})
        return {"src": src, "dst": dst, "relation": relation, "reason": reason, "active": active}

    @staticmethod
    def _terms(item: dict) -> set[str]:
        return {"h:" + item["target_key"],
                *("e:" + value for value in item["entities"]),
                *("t:" + value for value in item["tags"]),
                *("r:" + ref["ref"] for ref in item["evidence"]),
                *("g:" + ref["source_group"] for ref in item["evidence"])}

    def related(self, project: str, flag_id: str, *, limit: int = 5, run_id: str = "") -> list[dict]:
        project = _text(project, "project", 300)
        if not 1 <= limit <= 20:
            raise ValueError("limit must be 1..20")
        with self._lock:
            item = self._row("observation_flags", project, flag_id)
            terms = sorted(self._terms(item))
            slots = ",".join("?" for _ in terms)
            # Indexed context lookup/ranking precedes LIMIT. No scan/deserialization
            # of every project flag, and no recent-history window hiding old clues.
            candidates = self._db.execute(
                "SELECT f.id,SUM(CASE substr(t.term,1,2) WHEN 'e:' THEN 5 WHEN 't:' THEN 2 "
                "WHEN 'h:' THEN 1 ELSE 3 END) AS relevance FROM flag_context_terms t "
                "JOIN observation_flags f ON f.id=t.flag_id "
                f"WHERE t.project=? AND f.id<>? AND t.term IN ({slots}) "
                "AND (?='' OR f.run_id=?) GROUP BY f.id ORDER BY relevance DESC,f.created_at DESC,f.id LIMIT ?",
                (project, flag_id, *terms, run_id, run_id, limit),
            ).fetchall()
            matches = []
            for candidate in candidates:
                other = self._row("observation_flags", project, candidate["id"])
                shared_entities = set(item["entities"]) & set(other["entities"])
                shared_tags = set(item["tags"]) & set(other["tags"])
                shared_refs = {r["ref"] for r in item["evidence"]} & {r["ref"] for r in other["evidence"]}
                shared_groups = {r["source_group"] for r in item["evidence"]} & {r["source_group"] for r in other["evidence"]}
                same_host = item["target_key"] == other["target_key"]
                score = 5 * bool(shared_entities) + 2 * bool(shared_tags) + 3 * bool(shared_refs or shared_groups) + int(same_host)
                if not score:
                    continue
                matches.append({"flag_id": other["id"], "observation": other["observation"],
                                "target": other["target"], "auth_context": other["auth_context"],
                                "effective_status": other["effective_status"],
                                "same_host": same_host, "shared_entities": sorted(shared_entities),
                                "shared_tags": sorted(shared_tags), "shared_source": bool(shared_refs or shared_groups),
                                "different_auth_context": item["auth_context"] != other["auth_context"],
                                "rank": candidate["relevance"]})
            return [{k: v for k, v in match.items() if k != "rank"} for match in matches[:limit]]

    def propose(self, project: str, target: str, claim: str, flag_ids: list[str],
                test_plan: str, expected_observation: str, *, alternatives: list[str] | None = None,
                contradicting_flags: list[str] | None = None, run_id: str = "",
                idempotency_key: str = "") -> dict:
        project = _text(project, "project", 300)
        claim = _text(claim, "claim")
        if not flag_ids or len(flag_ids) > 50 or len(contradicting_flags or []) > 50:
            raise ValueError("provide 1..50 supporting flags and at most 50 contradicting flags")
        tests = _text(test_plan, "test_plan")
        expected = _text(expected_observation, "expected_observation")
        alternatives = _strings(alternatives, "alternatives")
        run_id = _text(run_id, "run_id", 100, required=False)
        target = _text(target, "target", 2000)
        hypothesis_id, now = "hyp_" + uuid.uuid4().hex, _now()
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            self._check_binding(project, run_id)
            if idempotency_key:
                key = _text(idempotency_key, "idempotency_key", 200)
                identity = (project, run_id, hashlib.sha256(key.encode()).hexdigest())
                inputs = [target, claim, sorted(set(flag_ids)), tests, expected, alternatives,
                          sorted(set(contradicting_flags or []))]
                fingerprint = hashlib.sha256(_json(inputs).encode()).hexdigest()
                prior = self._db.execute(
                    "SELECT input_hash,hypothesis_id FROM hypothesis_requests "
                    "WHERE project=? AND run_id=? AND key_hash=?", identity).fetchone()
                if prior:
                    if prior["input_hash"] != fingerprint:
                        raise ValueError("idempotency_key already used for a different hypothesis")
                    return self.hypothesis(project, prior["hypothesis_id"])
            for flag_id in set(flag_ids + (contradicting_flags or [])):
                self._row("observation_flags", project, flag_id)
            self._db.execute("INSERT INTO analysis_hypotheses VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                             (hypothesis_id, project, target, target_key(target), claim,
                              _json(alternatives), tests, expected, run_id,
                              "proposed", now, now))
            for relation, ids in [("supports", flag_ids), ("contradicts", contradicting_flags or [])]:
                for flag_id in set(ids):
                    self._db.execute("INSERT INTO hypothesis_flags VALUES(?,?,?,?,?,?)",
                                     (hypothesis_id, flag_id, relation, "Provided with hypothesis", now, 1))
            if idempotency_key:
                self._db.execute("INSERT INTO hypothesis_requests VALUES(?,?,?,?,?)",
                                 (*identity, fingerprint, hypothesis_id))
            self._event(project, hypothesis_id, "proposed", {"claim": claim})
        return self.hypothesis(project, hypothesis_id)

    def hypothesis(self, project: str, hypothesis_id: str, *, include_history: bool = False,
                   _at: str = "") -> dict:
        project = _text(project, "project", 300)
        with self._page_read():
            item = self._row("analysis_hypotheses", project, hypothesis_id)
            if self._checks is None:
                with self.source_view(project, item["run_id"]):
                    return self.hypothesis(project, hypothesis_id, include_history=include_history, _at=_at)
            linked = [dict(r) for r in self._db.execute(
                "SELECT flag_id,relation,reason,active FROM hypothesis_flags WHERE hypothesis_id=? ORDER BY flag_id,relation",
                (hypothesis_id,))]
            self._prefetch_flags(project, [r["flag_id"] for r in linked], _at)
            refs: list[dict] = []
            stale_support, contradictions = [], []
            checks = self._checks or self._new_checks()
            for row in linked:
                flag = self._row("observation_flags", project, row["flag_id"], now=_at,
                                 checks=checks if row["active"] else None)
                row["effective_status"] = flag["effective_status"]
                row["observation"] = flag["observation"]
                row["auth_context"] = flag["auth_context"]
                if not row["active"]:
                    continue
                for key in ("source_checks", "review_source_checks", "review_id"):
                    if key in flag:
                        row[key] = flag[key]
                if flag.get("report_needs_review"):
                    item["report_needs_review"] = True
                if row["relation"] == "supports":
                    refs.extend(r for r in flag["evidence"] if r.get("role") != "template")
                    if flag["effective_status"] in {"stale", "refuted"} or flag.get("needs_review"):
                        stale_support.append(row["flag_id"])
                elif flag["effective_status"] not in {"refuted", "stale"}:
                    contradictions.append(row["flag_id"])
            item["flags"] = linked
            item["support_source_groups"] = sorted({ref["source_group"] for ref in refs})
            item["support_evidence_refs"] = sorted({ref["ref"] for ref in refs})
            item["source_note"] = "Source groups are declared provenance, not proof of independent evidence."
            item["invalid_support"] = stale_support
            item["contradicting_flags"] = contradictions
            item["missing_support"] = not refs
            item["needs_review"] = bool(item.get("needs_review") or stale_support or contradictions
                                        or item["missing_support"])
            item["effective_status"] = "stale" if item["needs_review"] and item["status"] == "supported" else item["status"]
            item["finding_promoted"] = False
            if include_history:
                item["history"] = self.history(project, hypothesis_id)
            return item

    def hypotheses(self, project: str, *, target: str = "", run_id: str = "",
                   limit: int = 20, offset: int = 0, snapshot: str = "",
                   _at: str = "") -> dict:
        project = _text(project, "project", 300)
        now = _at or _now()
        conditions, args = ["project=?"], [project]
        if not 1 <= limit <= 100 or not 0 <= offset <= 100000:
            raise ValueError("limit must be 1..100; offset must be 0..100000")
        if target:
            conditions.append("target_key=?")
            args.append(target_key(target))
        if run_id:
            conditions.append("run_id=?")
            args.append(run_id)
        where = " AND ".join(conditions)
        with self.source_view(project, run_id):
            token = self._snapshot(project, now, ["hypotheses", target, run_id])
            if snapshot and snapshot != token:
                return self._stale_snapshot()
            total = self._db.execute(f"SELECT COUNT(*) FROM analysis_hypotheses WHERE {where}", args).fetchone()[0]
            rows = self._db.execute(
                f"SELECT id FROM analysis_hypotheses WHERE {where} ORDER BY created_at DESC,id LIMIT ? OFFSET ?",
                [*args, limit, offset]).fetchall()
            if rows:
                slots = ",".join("?" for _ in rows)
                ids = self._db.execute(
                    f"SELECT DISTINCT flag_id FROM hypothesis_flags WHERE hypothesis_id IN ({slots})",
                    [r["id"] for r in rows])
                self._prefetch_flags(project, [r[0] for r in ids], now)
            items = [self.hypothesis(project, r["id"], _at=now) for r in rows]
        return {"hypotheses": items, "total": total, "snapshot": token, "offset": offset,
                "page_status": "first" if not offset else ("verified" if snapshot else "unchecked"),
                "next_offset": offset + len(items) if offset + len(items) < total else None}

    def review_hypothesis(self, project: str, hypothesis_id: str, status: str, reason: str,
                          evidence: list[EvidenceRef | dict] | None = None,
                          test_outcome: str = "not_run") -> dict:
        project = _text(project, "project", 300)
        if status not in HYPOTHESIS_STATES:
            raise ValueError("invalid hypothesis status")
        if test_outcome not in {"not_run", "completed", "failed", "blocked"}:
            raise ValueError("invalid test_outcome")
        if status in {"supported", "refuted"} and test_outcome != "completed":
            raise ValueError("support/refutation requires a completed check; a failed check is inconclusive")
        reason = _text(reason, "reason")
        refs = _evidence(evidence or [], required=status in {"supported", "refuted", "inconclusive"})
        with self._lock, self._db:
            before = self.hypothesis(project, hypothesis_id)
            if status == "supported" and (before["invalid_support"] or before["contradicting_flags"]
                                          or before["missing_support"]):
                raise ValueError("resolve contradicting flags and retire stale/refuted support links before supporting the hypothesis")
            if status == "supported" and not any(f["active"] and f["relation"] == "supports" for f in before["flags"]):
                raise ValueError("hypothesis requires active supporting flags")
            self._db.execute("UPDATE analysis_hypotheses SET status=?,updated_at=? WHERE id=?",
                             (status, _now(), hypothesis_id))
            self._event(project, hypothesis_id, "review", {"before": before["status"], "status": status,
                        "reason": reason, "evidence": refs, "test_outcome": test_outcome})
        return self.hypothesis(project, hypothesis_id, include_history=True)

    def brief(self, project: str, *, target: str = "", run_id: str = "", limit: int = 10) -> dict:
        project = _text(project, "project", 300)
        now = _now()
        with self.source_view(project, run_id):
            flags = self.query(project, target=target, run_id=run_id, limit=limit, _at=now)
            hypotheses = self.hypotheses(project, target=target, run_id=run_id, limit=limit, _at=now)
            activity = self._activity(project, run_id, now) if run_id else None
        return {"project": project, "target": target or None, "flags": flags,
                "revision": hashlib.sha256(_json(activity).encode()).hexdigest() if activity else None,
                "hypotheses": hypotheses,
                "hint": "Flags are observations. Correlations suggest checks; they never confirm a vulnerability."}
