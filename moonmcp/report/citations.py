"""Resolve a saved note citation identically for live reviews and read-only handoffs."""

from __future__ import annotations

import hashlib
import json
import sqlite3


def note_version(
    db: sqlite3.Connection,
    project: str,
    run_id: str,
    finding_id: int,
    note_id: int,
    *,
    attached: bool = False,
) -> list | None:
    """Check the shared evidence mark and the active, accepted revision in one view."""
    schema = "mem" if attached else "main"
    if not db.execute(
        f"SELECT 1 FROM {schema}.sqlite_master WHERE type='table' AND name='memory_revisions'"
    ).fetchone():
        return None
    cursor = db.execute(
        f"""
        SELECT m.*, r.content, r.content_hash, r.trust
        FROM {schema}.memory m JOIN {schema}.memory_revisions r
          ON r.item_type='memory' AND r.item_id=m.id AND r.revision=m.revision AND r.accepted=1
        WHERE m.id=? AND m.kind='note' AND m.finding_id IS NULL AND m.run_id=?
        AND NOT EXISTS (SELECT 1 FROM {schema}.memory_revisions newer
            WHERE newer.item_type='memory' AND newer.item_id=m.id AND newer.accepted=1
              AND newer.revision>m.revision)
        AND EXISTS (SELECT 1 FROM {schema}.flag_marks a JOIN {schema}.flag_marks b USING(flag_id)
            JOIN {schema}.observation_flags f ON f.id=a.flag_id
            WHERE f.project=? AND f.run_id=? AND a.active=1 AND b.active=1
            AND a.purpose='evidence' AND b.purpose='evidence'
            AND a.subject=? AND b.subject=?)
        """,
        (note_id, run_id, project, run_id, f"finding:{finding_id}", f"memory:{note_id}"),
    )
    row = cursor.fetchone()
    if row is None:
        return None
    encoded, checksum, trust = row[-3:]
    if not isinstance(encoded, str) or hashlib.sha256(encoded.encode()).hexdigest() != checksum:
        return None
    try:
        stored = json.loads(encoded)
    except (ValueError, RecursionError):
        return None
    if not isinstance(stored, dict):
        return None
    # Match MemoryStore._record_revision. Backfilled rows also include a null finding_id.
    live = dict(zip((col[0] for col in cursor.description[:-3]), row[:-3], strict=True))
    revision = live.pop("revision")
    live.pop("id")
    if "finding_id" not in stored:
        live.pop("finding_id")
    if stored != live or trust != live["trust"] or type(revision) is not int or revision < 1:
        return None
    return [revision, checksum]
