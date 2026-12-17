"""Recoverable manual finding projections. SQLite retains the authoritative record."""
from __future__ import annotations

import logging
from collections.abc import Callable
from urllib.parse import urlsplit

from ..findings import Finding, FindingsStore
from ..memory import MemoryStore
from ..scope import normalize_target

_LOG = logging.getLogger(__name__)


def host_key(target: str) -> str:
    """Normalise any target (URL / host:port / bare host) to a bare lower-cased
    host — the key the knowledge graph uses for `host:` entity nodes. Falls back
    to a trimmed lower-cased string if the input isn't host-shaped."""

    try:
        return normalize_target(target)
    except Exception:  # noqa: BLE001 - never let graph-keying raise
        return (target or "").strip().lower()


def sync_finding(store: FindingsStore, memory: MemoryStore, finding: Finding,
                 host_for: Callable[[str], str] = host_key) -> int | None:
    """Each step upserts by stable identity. A failure leaves the job pending."""
    try:
        existing = store.mirror_id(finding.id)
        if existing is not None:
            return existing
        mid = memory.add(kind="finding", title=finding.title, body=finding.detail or finding.evidence,
                         target=finding.target, severity=finding.severity, source=finding.type,
                         trust="untrusted", provenance="manual", tags="finding",
                         created_at=finding.created_at, finding=finding)
        host = host_for(finding.target)
        if host:
            memory.add_entity(kind="host", name=host, target=host, trust="untrusted")
            memory.add_relation(f"finding:{mid}", "affects", f"host:{host}", target=host)
            if "://" in finding.target:
                path = urlsplit(finding.target).path or "/"
                memory.add_entity(kind="endpoint", name=path, target=host, trust="untrusted")
                memory.add_relation(f"finding:{mid}", "on", f"endpoint:{path}", target=host)
        store.mirror_done(finding.id, mid)
        return mid
    except Exception as exc:
        _LOG.warning("Finding %d projection pending (%s)", finding.id, type(exc).__name__)
        return None


def recover_mirrors(store: FindingsStore, memory: MemoryStore) -> None:
    """Only replay explicitly queued operations, never restore intentional deletions."""
    for fid in store.pending_mirrors():
        finding = store.get(fid)
        if finding:
            sync_finding(store, memory, finding)
