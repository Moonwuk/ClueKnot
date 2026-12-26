"""Disposable synthetic metadata. Never import or mutate the installed journal."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .. import osi_map
from .server import Dashboard


def example(base: Path) -> Dashboard:
    root = base / "journal"
    root.mkdir(mode=0o700)
    folder = base / "archives"
    folder.mkdir(mode=0o700)
    now = datetime.now(timezone.utc)

    def dt(hours: int) -> str:
        return (now - timedelta(hours=hours)).isoformat()

    with closing(sqlite3.connect(root / "memory.db")) as db, db:
        db.executescript("""
        CREATE TABLE memory(id INTEGER PRIMARY KEY, created_at, trust, revision, target_key, provenance, finding_id, source);
        CREATE TABLE entities(id INTEGER PRIMARY KEY, created_at, trust, revision, name, target_identity, kind);
        CREATE TABLE memory_revisions(id INTEGER PRIMARY KEY, item_type, item_id, revision,
                                      recorded_at, trust, accepted, content);
        CREATE TABLE observation_flags(id, created_at, status, expires_at);
        CREATE TABLE analysis_events(id INTEGER PRIMARY KEY,object_id,created_at,kind,detail);
        CREATE TABLE flag_marks(flag_id,subject,active);
        CREATE TABLE flag_relations(src,dst,active);
        CREATE TABLE relations(src,dst,target_identity,target_key,rel);
        """)
        for i in range(1, 13):
            count = 4 if i == 1 else 1 + i % 3
            db.execute(
                "INSERT INTO memory VALUES (?,?,?,?, '', 'manual',NULL,'')",
                (i, dt(22 + i * 6), "curated", count),
            )
            for n in range(1, count + 1):
                # Two separate notes share their current text for the review example.
                content = {
                    "title": str(8 if i == 11 else i),
                    "body": "revision " + str(n),
                    "tags": str(n // 3),
                    "kind": "note",
                    "target_identity": "",
                }
                db.execute(
                    "INSERT INTO memory_revisions VALUES(NULL,'memory',?,?,?,?,?,?)",
                    (
                        i,
                        n,
                        dt((count - n) * 7 + i),
                        "curated" if n > 1 or count == 1 else "untrusted",
                        1,
                        json.dumps(content),
                    ),
                )
        categories = (
            "project",
            "module",
            "library",
            "document",
            "service",
            "dataset",
            "team",
            "browser",
            "sqlite",
            "database",
            "application",
            "component",
        )
        for i, category in enumerate(categories, 1):
            db.execute(
                "INSERT INTO entities VALUES (?,?,'curated',1,?,'',?)",
                (i, dt(i * 35), str(i), category),
            )
            db.execute(
                "INSERT INTO memory_revisions VALUES(NULL,'entities',?,1,?,'curated',1,'{}')",
                (i, dt(i * 35)),
            )
        db.executemany(
            "INSERT INTO relations VALUES (?,?,'','',?)",
            [
                ("browser:8", "service:5", "uses"),
                ("service:5", "sqlite:9", "depends_on"),
                ("application:11", "service:5", "uses"),
                ("service:5", "database:10", "uses"),
                ("module:2", "library:3", "depends_on"),
            ],
        )
        for i in range(1, 9):
            db.execute(
                "INSERT INTO observation_flags VALUES (?,?,?,'')",
                (str(i), dt(i * 28), "new" if i % 2 else "reviewed"),
            )
            db.execute(
                "INSERT INTO analysis_events VALUES(NULL,?,?,'marked',NULL)", (str(i), dt(i * 26))
            )
            db.execute("INSERT INTO flag_marks VALUES (?,?,1)", (str(i), f"memory:{i}"))
        for a, b in [(1, 2), (1, 3), (3, 4), (5, 6), (7, 8)]:
            db.execute("INSERT INTO flag_relations VALUES (?,?,1)", (str(a), str(b)))
        for a, b in [
            (1, 1),
            (2, 1),
            (3, 1),
            (4, 2),
            (5, 2),
            (6, 3),
            (7, 3),
            (8, 4),
            (9, 4),
            (10, 5),
            (11, 6),
            (12, 7),
            (1, 3),
            (1, 4),
            (1, 5),
            (12, 1),
        ]:
            db.execute(
                "INSERT INTO relations VALUES (?,?,'','',?)",
                (
                    f"finding:{a}",
                    f"{categories[b - 1]}:{b}",
                    "describes" if b % 2 else "references",
                ),
            )
    with closing(sqlite3.connect(root / "findings.db")) as db, db:
        db.executescript("""
        CREATE TABLE findings(id INTEGER PRIMARY KEY, created_at, outcome);
        CREATE TABLE finding_mirrors(finding_id, memory_id);
        CREATE TABLE finding_decisions(id INTEGER PRIMARY KEY,finding_id,changed_at,outcome,previous);
        CREATE TABLE historical_reviews(id INTEGER PRIMARY KEY,finding_id,recorded_at);
        CREATE TABLE editorial_reviews(id INTEGER PRIMARY KEY,finding_id,recorded_at,verdict);
        CREATE TABLE editorial_platform(id INTEGER PRIMARY KEY,review_id,recorded_at,status);
        """)
        db.execute("INSERT INTO finding_decisions VALUES(NULL,1,?,'duplicate','')", (dt(31),))
        for i in range(1, 7):
            db.execute("INSERT INTO findings VALUES (?,?, 'unknown')", (i, dt(i * 40)))
            db.execute("INSERT INTO finding_mirrors VALUES (?,?)", (i, i))
            db.execute(
                "INSERT INTO finding_decisions VALUES (NULL,?,?,'unknown',?)",
                (i, dt(i * 24), "duplicate" if i == 1 else ""),
            )
            db.execute(
                "INSERT INTO editorial_reviews VALUES (?,?,?,'insufficient')", (i, i, dt(i * 18))
            )
            db.execute(
                "INSERT INTO editorial_platform VALUES (NULL,?,?,'submitted')", (i, dt(i * 13))
            )
    with closing(sqlite3.connect(root / "runs.db")) as db:
        db.execute("CREATE TABLE runs(id INTEGER PRIMARY KEY)")
    path = base / "usage.json"
    path.write_text(
        json.dumps(
            [
                {
                    "day": dt(24 * i)[:10],
                    "input": 3100 + (i * 1703) % 9413,
                    "output": 850 + (i * 911) % 4243,
                }
                for i in range(14)
            ]
        )
    )
    for item in (path, root / "memory.db", root / "runs.db", root / "findings.db"):
        item.chmod(0o600)
    annotations = osi_map.parse(
        [
            {
                "from": "E8",
                "to": "E5",
                "kind": "network",
                "layers": {
                    "L7": "http11",
                    "L6": "json",
                    "L5": "integrated",
                    "L4": "tcp",
                    "L3": "ip",
                },
                "notes": {"L7": ["M1"], "L6": ["M1"], "L4": ["M10"]},
            },
            {
                "from": "E5",
                "to": "E9",
                "relation": "depends_on",
                "kind": "local",
                "notes": {"local": ["M10"]},
            },
        ]
    )
    return Dashboard(root, folder, path, demo=True, osi=annotations)
