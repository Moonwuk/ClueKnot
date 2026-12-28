"""Measure offline Dashboard reads on disposable SQLite data. Output one JSON object."""

from __future__ import annotations

import argparse
import json
import math
import os
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

FORMAT = "clueknot.dashboard-benchmark.1"
MARKER = "PRIVATE_SYNTHETIC_NODE_"


class InvariantError(Exception):
    """Only fixed, non-sensitive failure labels may reach the caller."""


def _check(ok: bool, label: str) -> None:
    if not ok:
        raise InvariantError(label)


def _distribution(values: list[int], scale: int = 1) -> dict:
    ordered = sorted(values)

    def percentile(p: int) -> float:
        return round(ordered[math.ceil(p * len(ordered) / 100) - 1] / scale, 4)

    return {"samples": len(values), "p50": percentile(50), "p95": percentile(95)}


def _bytes(data: dict) -> int:
    body = json.dumps(data, separators=(",", ":"), allow_nan=False).encode()
    _check(MARKER.encode() not in body, "unexpected_source_text")
    return len(body)


def _exercise(base: Path, size: int, repeats: int) -> dict:
    from moonmcp.dashboard import health, ledger
    from moonmcp.dashboard.demo import example

    app = example(base)
    app.access.issue("owner", "owner", 10)
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        start = db.execute("SELECT max(id) FROM entities").fetchone()[0] + 1
        existing = db.execute("SELECT count(*) FROM relations").fetchone()[0]
        db.executemany(
            "INSERT INTO entities VALUES (?, '2026-01-01', 'curated', 1, ?, '', 'module')",
            ((i, f"{MARKER}{i}") for i in range(start, size + 1)),
        )
        db.executemany(
            """INSERT INTO memory_revisions
               VALUES (NULL, 'entities', ?, 1, '2026-01-01', 'curated', 1, '{}')""",
            ((i,) for i in range(start, size + 1)),
        )
        # End the chain at the newest entity and keep exactly 'size' relation rows.
        db.executemany(
            "INSERT INTO relations VALUES (?, ?, '', '', 'uses')",
            (
                (f"module:{MARKER}{i - 1}", f"module:{MARKER}{i}")
                for i in range(existing + 1, size + 1)
            ),
        )

    health_check = app.request("owner", "diagnose", {})
    _check(health_check["ok"], "sqlite_check")
    _check(
        all(health_check["counts"][key] == size for key in ("entities", "relations")),
        "fixture_size",
    )
    app.request("owner", "view", {})  # Untimed warm-up.
    view_ns, view_bytes = [], []
    expected = {f"E{i}" for i in range(size - ledger.LIMIT + 1, size + 1)}
    for _ in range(repeats):
        begin = time.perf_counter_ns()
        view = app.request("owner", "view", {})
        view_ns.append(time.perf_counter_ns() - begin)
        view_bytes.append(_bytes(view))
        journal = view["journal"]
        _check(journal["coverage"] == "partial", "coverage")
        for key in ("entities", "relations"):
            part = journal["sections"][key]
            _check(part["limited"] and part["count"] == ledger.LIMIT, "projection_limit")
        visible = {n["id"] for n in journal["nodes"] if n["id"].startswith("E")}
        _check(visible == expected, "projection_entities")
        links = [(a, b) for a, b, k in journal["edges"] if k == "relations"]
        _check(
            len(links) == ledger.LIMIT - 1
            and set(links)
            == {(f"E{i - 1}", f"E{i}") for i in range(size - ledger.LIMIT + 2, size + 1)},
            "projection_edges",
        )
    _check(max(view_bytes) <= 2 * 1024 * 1024, "projection_bytes")

    page_ns, page_bytes = [], []
    seen = 0
    before = ""
    while seen < size:
        body = {"section": "entities", "before": before}
        begin = time.perf_counter_ns()
        part = app.request("owner", "page", body)
        page_ns.append(time.perf_counter_ns() - begin)
        page_bytes.append(_bytes(part))
        _check(len(part["rows"]) == min(health.PAGE, size - seen), "page_size")
        for code, _, _ in part["rows"]:
            _check(code == f"E{size - seen}", "page_order")
            seen += 1
        before = part["next"]
        _check(bool(before) == (seen < size), "page_cursor")
    return {
        "entities": size,
        "relations": size,
        "projection_entities": ledger.LIMIT,
        "projection_relations": ledger.LIMIT - 1,
        "verified_rows": seen,
        "page_limit": health.PAGE,
        "projection_ms": _distribution(view_ns, 1_000_000),
        "projection_bytes": _distribution(view_bytes),
        "page_ms": _distribution(page_ns, 1_000_000),
        "page_bytes": _distribution(page_bytes),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="Only 10k rows and five samples")
    parser.add_argument("--installed", action="store_true", help="Use the installed distribution")
    args = parser.parse_args()
    if not args.installed:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    report = {"format": FORMAT, "quick": args.quick, "installed": args.installed}
    results = []
    try:
        for size in [10_000] if args.quick else [10_000, 100_000]:
            with (
                TemporaryDirectory() as folder,
                patch.dict(os.environ, {"HOME": folder, "TMPDIR": folder}, clear=True),
            ):
                results.append(_exercise(Path(folder).resolve(), size, 5 if args.quick else 25))
    except InvariantError as exc:
        print(json.dumps({**report, "ok": False, "reason": str(exc)}))
        return 1
    except Exception:
        print(json.dumps({**report, "ok": False, "reason": "benchmark_unavailable"}))
        return 1
    print(json.dumps({**report, "ok": True, "runs": results}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
