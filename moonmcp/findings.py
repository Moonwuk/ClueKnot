"""Bounded findings with optional durable SQLite storage and stable identifiers."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from .report import editorial
from .report.review import fingerprint

_LOG = logging.getLogger(__name__)

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _sev_rank(sev: str) -> int:
    return _SEV_ORDER.get(str(sev).lower(), 5)


def _norm(s: str) -> str:
    return " ".join(str(s).lower().split()).strip(" .:-")


def _signature(f: Finding) -> tuple[str, str, str, str]:
    """Dedup identity includes the run so separate assessments retain their evidence."""

    return (f.run_id, _norm(f.type), _norm(f.target), _norm(f.title))


# Operator verdicts on whether a recorded finding/lead was real (drives precision).
OUTCOMES = ("true_positive", "false_positive", "duplicate", "wont_fix", "unknown")


@dataclass
class Finding:
    id: int
    target: str
    severity: str
    title: str
    type: str = "manual"
    detail: str = ""
    evidence: str = ""
    source: str = ""
    created_at: str = ""
    outcome: str = ""  # set by label_finding once triaged (see OUTCOMES)
    run_id: str = ""  # empty for historical/unassociated findings
    cwe: str = ""
    confidence: str = ""
    confidence_reason: str = ""
    source_tool: str = ""  # attribution supplied by the reporter, not an execution receipt


class StaleDecisionError(ValueError):
    """The supplied decision reference no longer identifies the current verdict."""


class FindingsStore:
    """Keep the legacy collection API while persisting every mutation atomically.

    Omit ``db_path`` for an isolated in-memory store. IDs never recycle after
    pruning, deduplication or clearing, including across process restarts.
    """

    def __init__(self, cap: int = 2000, *, db_path: str | None = None,
                 run_id_provider: Callable[[], str | None] | None = None,
                 on_record: Callable[[Finding], None] | None = None) -> None:
        if not isinstance(cap, int) or isinstance(cap, bool) or cap < 1:
            raise ValueError("cap must be a positive integer")
        self.cap = cap
        self.run_id_provider = run_id_provider
        self.on_record = on_record
        self.db_path = db_path or ":memory:"
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("""CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL,
            severity TEXT NOT NULL, title TEXT NOT NULL, type TEXT NOT NULL,
            detail TEXT NOT NULL, evidence TEXT NOT NULL, source TEXT NOT NULL,
            created_at TEXT NOT NULL, outcome TEXT NOT NULL DEFAULT '')""")
        if self.db_path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            columns = {row[1] for row in self._db.execute("PRAGMA table_info(findings)")}
            for field in ("cwe", "confidence", "confidence_reason", "source_tool"):
                if field not in columns:
                    self._db.execute(f"ALTER TABLE findings ADD COLUMN {field} TEXT NOT NULL DEFAULT ''")
            if "run_id" not in columns:
                self._db.execute("ALTER TABLE findings ADD COLUMN run_id TEXT NOT NULL DEFAULT ''")
            self._db.execute("CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id,id)")
            self._db.execute("""CREATE TABLE IF NOT EXISTS finding_decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
                previous TEXT NOT NULL, outcome TEXT NOT NULL, changed_at TEXT NOT NULL,
                actor TEXT, reason TEXT)""")
            self._db.execute("""CREATE INDEX IF NOT EXISTS idx_finding_decisions
                ON finding_decisions(finding_id,id)""")

            editorial.install(self._db)
            self._db.execute("""CREATE TABLE IF NOT EXISTS finding_mirrors (
                finding_id INTEGER PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
                request_hash TEXT UNIQUE, payload_hash TEXT NOT NULL, memory_id INTEGER)""")
            self._db.execute("""CREATE INDEX IF NOT EXISTS pending_mirrors
                ON finding_mirrors(payload_hash) WHERE memory_id IS NULL""")
            self._db.execute("""CREATE TABLE IF NOT EXISTS archived_drafts (
                finding_id INTEGER PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
                grouped_under INTEGER REFERENCES findings(id) ON DELETE SET NULL)""")
            self._db.execute("""CREATE INDEX IF NOT EXISTS drafts_by_group
                ON archived_drafts(grouped_under)""")
            self._db.execute("""CREATE VIEW IF NOT EXISTS current_findings AS
                SELECT * FROM findings WHERE id NOT IN (SELECT finding_id FROM archived_drafts)""")

    @classmethod
    def from_env(cls, state_dir: str | None, *,
                 run_id_provider: Callable[[], str | None] | None = None,
                 on_record: Callable[[Finding], None] | None = None) -> FindingsStore:
        return cls(db_path=str(Path(state_dir) / "findings.db") if state_dir else None,
                   run_id_provider=run_id_provider, on_record=on_record)

    @property
    def _items(self) -> list[Finding]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM current_findings ORDER BY id").fetchall()
        return [Finding(**dict(row)) for row in rows]

    def add(self, *, target: str, severity: str, title: str, type: str = "manual",
            detail: str = "", evidence: str = "", source: str = "", created_at: str = "",
            run_id: str | None = None, mirror: bool = False, idempotency_key: str = "",
            cwe: str = "", confidence: str = "", confidence_reason: str = "", source_tool: str = "") -> Finding:
        """Record evidence, inferring run association only when not explicitly supplied."""
        if run_id is None:
            run_id = self.run_id_provider() if self.run_id_provider is not None else ""
            if run_id is None:
                run_id = ""
        if not isinstance(run_id, str):
            raise ValueError("run_id must be a string")
        sev = str(severity).lower()
        if sev not in _SEV_ORDER:
            sev = "info"
        if len(idempotency_key) > 200 or (idempotency_key and not idempotency_key.strip()):
            raise ValueError("use a nonblank idempotency key of at most 200 characters")
        cwe = cwe.strip().upper()
        if cwe and not re.fullmatch(r"CWE-[1-9][0-9]{0,5}", cwe):
            raise ValueError("invalid CWE identifier")
        confidence_reason = confidence_reason.strip()
        if confidence not in ("", "low", "medium", "high") or len(confidence_reason) > 1000:
            raise ValueError("invalid confidence or reason")
        if bool(confidence) != bool(confidence_reason):
            raise ValueError("supply confidence and its reason together")
        if source_tool and not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", source_tool):
            raise ValueError("invalid source tool label")
        extra = (cwe, confidence, confidence_reason, source_tool)
        values = (target, sev, title, type, detail, evidence, source, run_id)
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            if mirror:
                # Keep retries against legacy records stable when no metadata was supplied.
                payload = hashlib.sha256(json.dumps((*values, *extra) if any(extra) else values).encode()).hexdigest()
                key = (hashlib.sha256(json.dumps([run_id, idempotency_key]).encode()).hexdigest()
                       if idempotency_key else None)
                previous = self._db.execute("""
                    SELECT finding_id,payload_hash FROM finding_mirrors
                    WHERE request_hash=? OR (? IS NULL AND request_hash IS NULL
                        AND memory_id IS NULL AND payload_hash=?)""", (key, key, payload)).fetchone()
                if previous:
                    if previous["payload_hash"] != payload:
                        raise ValueError("idempotency key already used for a different finding")
                    existing = self.get(previous["finding_id"])
                    assert existing is not None
                    return existing
            cur = self._db.execute(
                """INSERT INTO findings(target,severity,title,type,detail,evidence,source,run_id,created_at,
                   cwe,confidence,confidence_reason,source_tool)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""", (*values, created_at, *extra))
            assert cur.lastrowid is not None
            finding = Finding(id=int(cur.lastrowid), target=target, severity=sev, title=title,
                              type=type, detail=detail, evidence=evidence, source=source,
                              created_at=created_at, run_id=run_id, cwe=cwe, confidence=confidence,
                              confidence_reason=confidence_reason, source_tool=source_tool)
            if mirror:
                self._db.execute("""INSERT INTO finding_mirrors(finding_id,request_hash,payload_hash)
                    VALUES(?,?,?)""", (finding.id, key, payload))
            elif not run_id and source != "manual":
                # Cap the inbox of standalone drafts only. Never cascade-delete history.
                self._db.execute("""INSERT INTO archived_drafts(finding_id)
                    SELECT id FROM current_findings WHERE run_id='' AND outcome=''
                    AND source!='manual' AND id NOT IN (SELECT finding_id FROM finding_mirrors)
                    AND NOT EXISTS (SELECT 1 FROM finding_decisions WHERE finding_id=current_findings.id)
                    ORDER BY id DESC LIMIT -1 OFFSET ?""", (self.cap,))
        if self.on_record is not None:
            try:
                self.on_record(finding)
            except Exception as exc:
                # Observability failure must not make a durable write look failed,
                # tempting callers to retry and create a second finding.
                _LOG.warning("Finding observer failed: %s", exc.__class__.__name__)
        return finding

    def pending_mirrors(self) -> list[int]:
        with self._lock:
            return [r[0] for r in self._db.execute(
                "SELECT finding_id FROM finding_mirrors WHERE memory_id IS NULL ORDER BY finding_id")]

    def mirror_id(self, finding_id: int) -> int | None:
        with self._lock:
            row = self._db.execute("SELECT memory_id FROM finding_mirrors WHERE finding_id=?",
                                   (finding_id,)).fetchone()
            return row[0] if row else None

    def mirror_done(self, finding_id: int, memory_id: int) -> None:
        with self._lock, self._db:
            self._db.execute("UPDATE finding_mirrors SET memory_id=? WHERE finding_id=?",
                             (memory_id, finding_id))

    def set_outcome(self, finding_id: int, outcome: str, *, actor: str = "",
                    reason: str = "", expected_decision_id: int | None = None) -> Finding | None:
        """Record a transition atomically. An identical retry is a no-op."""
        oc = str(outcome).strip().lower()
        if oc not in OUTCOMES:
            oc = "unknown"
        actor, reason = actor.strip(), reason.strip()
        if len(actor) > 200 or len(reason) > 4000:
            raise ValueError("actor and reason accept at most 200 and 4000 characters respectively")
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            finding = self.get(finding_id)
            if finding is None:
                return None
            if expected_decision_id is not None:
                current = self._db.execute("""SELECT COALESCE(MAX(id),0) FROM finding_decisions
                    WHERE finding_id=?""", (finding_id,)).fetchone()[0]
                if type(expected_decision_id) is not int or current != expected_decision_id:
                    raise StaleDecisionError("stale decision, refresh finding_history before updating")
            # A verdict always applies to the original row, never to a grouped preview.
            self._db.execute("DELETE FROM archived_drafts WHERE finding_id=? OR grouped_under=?",
                             (finding_id, finding_id))
            if finding.outcome == oc:
                # A complete attribution can supplement an incomplete verdict once.
                latest = self._db.execute("""SELECT actor,reason FROM finding_decisions
                    WHERE finding_id=? ORDER BY id DESC LIMIT 1""", (finding_id,)).fetchone()
                if not (actor and reason) or (latest and all(latest)):
                    return finding
            self._db.execute("""INSERT INTO finding_decisions
                (finding_id,previous,outcome,changed_at,actor,reason) VALUES(?,?,?,?,?,?)""",
                (finding_id, finding.outcome, oc, datetime.now(timezone.utc).isoformat(),
                 actor or None, reason or None))
            self._db.execute("UPDATE findings SET outcome=? WHERE id=?", (oc, finding_id))
            finding.outcome = oc
            return finding

    def history(self, finding_id: int, *, before_id: int | None = None,
                limit: int = 20, current_only: bool = False) -> dict:
        """Read one verdict timeline. Never infer earlier decisions from flag reviews."""
        if not 1 <= limit <= 100 or (before_id is not None and not 0 < before_id < 2**63):
            raise ValueError("use limit 1..100 and a positive decision ID")
        with self._lock, self._db:
            self._db.execute("BEGIN")
            finding = self.get(finding_id)
            if finding is None:
                return {"error": "not_found", "finding_id": finding_id}
            if current_only:
                if before_id is not None:
                    return {"error": "invalid_input", "detail": "current_only cannot use a cursor"}
                latest = self._db.execute("""SELECT COALESCE(MAX(id),0) FROM finding_decisions
                    WHERE finding_id=?""", (finding_id,)).fetchone()[0]
                return {"finding_id": finding_id, "decision_id": latest,
                        "outcome": finding.outcome if finding.outcome in OUTCOMES else ""}
            rows = self._db.execute("""SELECT id,previous,outcome,changed_at,actor,reason
                FROM finding_decisions WHERE finding_id=? AND id<?
                ORDER BY id DESC LIMIT ?""", (finding_id, before_id or 2**63 - 1, limit + 1)).fetchall()
            first = self._db.execute("""SELECT previous FROM finding_decisions
                WHERE finding_id=? ORDER BY id LIMIT 1""", (finding_id,)).fetchone()
        return {"finding_id": finding_id, "subject": f"finding:{finding_id}",
                "run_id": finding.run_id, "outcome": finding.outcome,
                "earlier_history_unknown": bool(first[0] if first else finding.outcome),
                "decisions": [dict(row) for row in rows[:limit]],
                "next_before_id": rows[limit - 1]["id"] if len(rows) > limit else None}

    def get(self, finding_id: int) -> Finding | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        return Finding(**dict(row)) if row is not None else None

    def outcomes(self, ids: list[int]) -> dict[int, str]:
        """Read current verdicts for one page of memory mirrors in a single snapshot."""
        if not ids:
            return {}
        placeholders = ",".join("?" for _ in ids)
        with self._lock:
            return dict(self._db.execute(
                f"SELECT id,outcome FROM findings WHERE id IN ({placeholders})", ids))

    def unique(self, items: Sequence[Finding] | None = None) -> list[Finding]:
        """Deduplicated findings — one representative per type+target+title,
        severity-ranked. Non-mutating (used by the report/graph exporters)."""

        seen: dict[tuple, Finding] = {}
        for f in sorted(self._items if items is None else items, key=lambda x: x.id):
            # Never collapse a reviewed row in a read-only exporter either.
            key = (*_signature(f), f.id if f.outcome else None)
            seen.setdefault(key, f)
        return sorted(seen.values(), key=lambda f: (_sev_rank(f.severity), f.id))

    def list(self, target: str | None = None, severity: str | None = None, *,
             run_id: str | None = None) -> list[Finding]:
        if run_id is None:
            items = self._items
        else:
            with self._lock:
                rows = self._db.execute("SELECT * FROM current_findings WHERE run_id=? ORDER BY id",
                                        (run_id,)).fetchall()
            items = [Finding(**dict(row)) for row in rows]
        if not run_id:
            # Combine only the display of standalone drafts. Originals remain addressable.
            by_id = {f.id: f for f in items if not f.run_id}
            with self._lock:
                for group, proof, source in self._db.execute("""
                        SELECT a.grouped_under,f.evidence,f.source FROM archived_drafts a
                        JOIN findings f ON f.id=a.finding_id WHERE a.grouped_under IS NOT NULL
                        ORDER BY f.id"""):
                    first = by_id.get(group)
                    if first:
                        if proof and proof not in first.evidence.split(" | "):
                            first.evidence = " | ".join(filter(None, (first.evidence, proof)))
                        if source and source not in first.source.split(","):
                            first.source = ",".join(filter(None, (first.source, source)))
        if target:
            t = target.lower().lstrip("*.")
            items = [f for f in items if f.target.lower() == t or f.target.lower().endswith("." + t)]
        if severity:
            items = [f for f in items if f.severity == severity.lower()]
        return sorted(items, key=lambda f: (_sev_rank(f.severity), f.id))

    def clear(self, target: str | None = None) -> int:
        with self._lock, self._db:
            if target is None:
                cur = self._db.execute("DELETE FROM findings")
            else:
                cur = self._db.execute("DELETE FROM findings WHERE lower(target)=?",
                                       (target.lower(),))
            return cur.rowcount

    def summary(self, *, run_id: str | None = None) -> dict:
        query = "SELECT severity,COUNT(*) FROM current_findings"
        if run_id is not None:
            query += " WHERE run_id=?"
        with self._lock:
            counts = dict(self._db.execute(query + " GROUP BY severity",
                                           (run_id,) if run_id is not None else ()))
        return {"total": sum(counts.values()),
                "by_severity": dict(sorted(counts.items(), key=lambda kv: _sev_rank(kv[0])))}

    @staticmethod
    def _summary(items: Sequence[Finding]) -> dict:
        counts: dict[str, int] = {}
        for f in items:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return {"total": len(items),
                "by_severity": dict(sorted(counts.items(), key=lambda kv: _sev_rank(kv[0])))}

    def dedupe(self, *, run_id: str | None = None, protected: set[int] | None = None) -> dict:
        """Only group unreviewed standalone drafts. Keep all original IDs and text."""
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            items = self.list(run_id=run_id)
            reserved = set(protected or ())
            reserved.update(r[0] for r in self._db.execute(
                "SELECT finding_id FROM finding_mirrors UNION SELECT finding_id FROM finding_decisions"))
            groups: dict[tuple, list[Finding]] = {}
            for f in items:
                groups.setdefault(_signature(f), []).append(f)
            removed = skipped = 0
            for group in groups.values():
                if len(group) < 2:
                    continue
                first = group[0]
                if any(f.run_id or f.outcome or f.source == "manual" or f.id in reserved
                       or f.cwe or f.source_tool or f.confidence
                       or (f.severity, f.detail, f.target) != (first.severity, first.detail, first.target)
                       for f in group):
                    skipped += 1
                    continue
                self._db.executemany("INSERT INTO archived_drafts VALUES(?,?)",
                                     [(f.id, first.id) for f in group[1:]])
                removed += len(group) - 1
            result = {"removed": removed, "remaining": len(items) - removed}
            if skipped:
                result["protected_groups"] = skipped
            return result

    def triage(self, *, run_id: str | None = None) -> dict:
        """A prioritised, deduped VIEW of the findings (does not mutate).

        Collapses duplicates, ranks unique findings by severity then frequency,
        and surfaces *systemic* issues — the same finding across multiple targets.
        """

        items = self.list(run_id=run_id)
        groups: dict[tuple[str, str, str, str], list[Finding]] = {}
        for f in items:
            groups.setdefault(_signature(f), []).append(f)

        # Cross-target systemic clustering: same type + severity + title, any target.
        systemic_groups: dict[tuple[str, str, str], set[str]] = {}
        for f in items:
            key = (_norm(f.type), f.severity, _norm(f.title))
            systemic_groups.setdefault(key, set()).add(f.target)

        unique: list[dict] = []
        for _sig, fs in groups.items():
            rep = min(fs, key=lambda x: x.id)
            targets = sorted({x.target for x in fs})
            key = (_norm(rep.type), rep.severity, _norm(rep.title))
            all_targets = sorted(systemic_groups.get(key, set(targets)))
            unique.append({"finding": asdict(rep), "occurrences": len(fs),
                           "member_ids": [x.id for x in fs],
                           "conflicting_verdicts": len({x.outcome for x in fs if x.outcome}) > 1,
                           "targets": targets, "affected_targets": all_targets})
        unique.sort(key=lambda u: (_sev_rank(u["finding"]["severity"]), -u["occurrences"]))

        by_sev: dict[str, int] = {}
        by_target: dict[str, int] = {}
        for f in items:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_target[f.target] = by_target.get(f.target, 0) + 1
        systemic = [u for u in unique if len(u["affected_targets"]) > 1]
        return {
            "total": len(items),
            "unique": len(unique),
            "duplicates": len(items) - len(unique),
            "by_severity": dict(sorted(by_sev.items(), key=lambda kv: _sev_rank(kv[0]))),
            "top_targets": dict(sorted(by_target.items(), key=lambda kv: -kv[1])[:10]),
            "systemic": systemic[:20],
            "prioritized": unique[:100],
        }

    def as_dict(self, target: str | None = None, severity: str | None = None, *,
                run_id: str | None = None) -> dict:
        items = self.list(target, severity, run_id=run_id)
        return {"summary": self._summary(items),
                "findings": [{**asdict(f), "subject": f"finding:{f.id}"} for f in items]}

    @contextmanager
    def review_transaction(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        """Keep local decisions and their selected record in one findings snapshot."""
        with self._lock:
            if self._db.in_transaction:
                yield self._db
            else:
                with self._db:
                    self._db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                    yield self._db

    def report_quality(self, run_id: str | None = None) -> dict:
        with self.review_transaction() as db:
            return editorial.quality(db, run_id)

    def review_view(self, target: str | None, severity: str | None, run_id: str | None,
                    *, project: str = "") -> dict:
        """Read rows and latest attribution together without copying decision text."""
        with self.review_transaction():
            data = self.as_dict(target, severity, run_id=run_id)
            records = data["findings"]
            for start in range(0, len(records), 500):
                batch = records[start:start + 500]
                params = [row["id"] for row in batch]
                slots = ",".join("?" for _ in params)
                rows = self._db.execute(f"""
                    SELECT id,finding_id,outcome,actor IS NOT NULL,reason IS NOT NULL
                    FROM finding_decisions WHERE id IN (
                        SELECT MAX(id) FROM finding_decisions WHERE finding_id IN ({slots})
                        GROUP BY finding_id)""", params)
                latest = {(r[1], r[2]): r for r in rows}
                for record in batch:
                    decision = latest.get((record["id"], record["outcome"]))
                    record["review"] = {
                        "decision_id": decision[0] if decision else None,
                        "has_actor": bool(decision and decision[3]),
                        "has_reason": bool(decision and decision[4]),
                    }
            if run_id and project and records:
                self._review_groups(records, run_id, project)
        return data

    def _review_groups(self, records: Sequence[dict], run_id: str, project: str) -> None:
        # Use the entire run, not the current export filter or the top 100 triage rows.
        groups: dict[tuple, list[tuple[int, str, int | None]]] = {}
        decision_ids = dict(self._db.execute("""
            SELECT f.id, MAX(d.id) FROM current_findings f
            LEFT JOIN finding_decisions d ON d.finding_id=f.id WHERE f.run_id=? GROUP BY f.id
        """, (run_id,)))
        for item in self.list(run_id=run_id):
            groups.setdefault(_signature(item), []).append(
                (item.id, item.outcome, decision_ids[item.id]))
        by_id = {}
        for members in groups.values():
            conflict = len({v for _, v, _ in members if v}) > 1
            digest = fingerprint(sorted(members))
            for fid, _, _ in members:
                by_id[fid] = (conflict, digest)
        reviews = editorial.metadata(self._db, project, run_id)
        for record in records:
            fid = record["id"]
            record["review"]["conflicting_verdicts"], record["_group"] = by_id[fid]
            record["_editorial"] = reviews.get(fid)

    def close(self) -> None:
        with self._lock:
            self._db.close()
