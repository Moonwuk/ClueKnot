"""Offline tests for local dashboards. Only synthetic journal state and loopback HTTP."""

import argparse
import json
import os
import sqlite3
import threading
from contextlib import closing
from http.client import HTTPConnection

import pytest

from moonmcp import dashboard, osi_map, owner_config
from moonmcp.config import Settings
from moonmcp.context import build_context
from moonmcp.dashboard import ledger, storage
from moonmcp.dashboard.demo import example
from moonmcp.dashboard.server import Access, Dashboard, server

PRIVATE = "synthetic-private-value"


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    for k in os.environ.copy():
        if k.startswith("MOONMCP_"):
            monkeypatch.delenv(k)


def test_current_schema_versions_and_provenance(tmp_path):
    root = tmp_path / "live"
    ctx = build_context(Settings(state_dir=str(root)))
    try:
        for text in ("First", "Second"):
            ctx.memory.add(kind="note", title=PRIVATE, body=text, provenance="inferred")
        for n in ("alpha", "beta"):
            ctx.memory.add_entity(kind="example", name=n)
        ctx.memory.add_relation("alpha", "pair", "beta")
    finally:
        for store in (ctx.flags, ctx.memory, ctx.runs, ctx.findings):
            store.close()
    with closing(sqlite3.connect(root / "memory.db")) as db, db:
        db.execute("UPDATE memory SET trust='curated', source='memory_add'")
        db.execute("UPDATE memory_revisions SET trust='curated' WHERE item_type='memory'")
    before = (root / "memory.db").read_bytes()
    data = ledger.snapshot(root)
    assert (root / "memory.db").read_bytes() == before
    assert not any(v["error"] for v in data["sections"].values())
    assert data["sections"]["entities"]["missing"] == 2  # no created_at on these objects
    assert data["coverage"] == "partial"
    assert ["E1", "E2", "relations"] in data["edges"]
    note = next(n for n in data["nodes"] if n["id"] == "M1")
    assert note["origin"] == "inferred"
    a, b = note["versions"]
    assert a["fields"]["title"] == b["fields"]["title"]
    assert a["fields"]["body"] != b["fields"]["body"]
    assert a["state"] == b["state"] == note["state"] == "untrusted"
    for marker in (PRIVATE, "alpha", "beta", "First", "Second", str(root)):
        assert marker not in json.dumps(data)


def test_snapshot_is_bounded_and_reports_gaps(tmp_path):
    app = example(tmp_path)
    data = ledger.snapshot(app.root)
    assert data["coverage"] == "complete"
    assert {e["kind"] for e in data["events"]} >= {
        "created",
        "revision",
        "external",
        "reviews",
        "decisions",
        "marked",
    }
    assert len(data["nodes"]) == 38 and len(data["edges"]) == 40
    assert ["R1", "M1", "copies"] in data["edges"] and ["B1", "M1", "tags"] in data["edges"]
    assert sum(e["kind"] == "decisions" and e["node"] == "R1" for e in data["events"]) == 2
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.executemany(
            "INSERT INTO relations VALUES (?,?,'','','related_to')",
            [(PRIVATE, PRIVATE)] * (ledger.LIMIT + 1),
        )
        db.execute(
            "UPDATE memory_revisions SET content=? WHERE item_type='memory' AND item_id=1",
            (PRIVATE,),
        )
        db.execute(
            "UPDATE memory SET provenance=?,trust=?,created_at=? WHERE id=2",
            (PRIVATE, PRIVATE, PRIVATE),
        )
        db.execute("DROP TABLE flag_relations")
        db.execute(
            "INSERT INTO analysis_events VALUES(NULL,'1','2026-02-01','review',?)",
            (json.dumps({"before": "new", "status": "refuted", "reason": PRIVATE}),),
        )
    data = ledger.snapshot(app.root)
    assert any(e.get("before") == "new" and e["state"] == "refuted" for e in data["events"])
    assert data["coverage"] == "partial"
    assert data["sections"]["connections"]["coverage"] == "unavailable"
    assert data["sections"]["relations"]["count"] == ledger.LIMIT
    assert data["sections"]["relations"]["limited"]
    assert data["sections"]["relations"]["missing"] == ledger.LIMIT
    assert data["sections"]["revisions"]["missing"] == 4
    assert PRIVATE not in json.dumps(data)


def test_missing_empty_and_wrong_location(tmp_path, monkeypatch):
    root = tmp_path / "absent"
    app = Dashboard(root, None, None)
    assert app.view("owner")["journal"]["totals"] == {}
    assert not root.exists()
    ctx = build_context(Settings(state_dir=str(root)))
    for store in (ctx.flags, ctx.memory, ctx.runs, ctx.findings):
        store.close()
    assert app.view("reader")["journal"]["coverage"] == "empty"
    monkeypatch.setenv("MOONMCP_EXPECTED_LOCATION_ID", "unexpected")
    assert app.view("reader")["journal"]["coverage"] == "unavailable"


def test_usage_input(tmp_path):
    assert storage.usage(None)["reason"] == "unset"
    f = tmp_path / "usage.json"
    assert storage.usage(f)["reason"] == "invalid"
    row = {"day": "2026-01-03", "input": 42, "output": 7}
    for data in (
        [row, row],
        [dict(row, input=True)],
        [dict(row, output=-1)],
        [dict(row, message=PRIVATE)],
        [dict(row, day="2026-02-30")],
        {"days": [row]},
    ):
        f.write_text(json.dumps(data))
        assert storage.usage(f) == {"coverage": "unavailable", "reason": "invalid", "rows": []}
    f.write_text('[{"day":"2026-03-04","input":1,"input":2,"output":3}]')
    assert storage.usage(f)["reason"] == "invalid"
    f.write_text("[]")
    assert storage.usage(f)["coverage"] == "empty"
    f.write_text(json.dumps([row, dict(row, day="2026-01-02")]))
    assert storage.usage(f)["rows"][1] == row
    link = tmp_path / "link"
    link.symlink_to(f)
    assert storage.usage(link)["reason"] == "invalid"
    f.write_bytes(b" " * (storage.MAX_BYTES + 1))
    assert storage.usage(f)["reason"] == "invalid"


def test_owner_only_cold_archive(tmp_path):
    if os.name != "posix":
        pytest.skip("cold archives require POSIX")
    app = example(tmp_path)
    archives = app.archives
    before = ledger.snapshot(app.root)
    assert archives.inventory()["total"] == 0
    assert storage.Archives(app.root, None).inventory()["status"] == "disabled"
    assert storage.Archives(app.root, app.root).inventory()["status"] == "unavailable"
    for invalid in ({}, {"closed": False}, {"closed": 1}, {"closed": True, "path": str(tmp_path)}):
        with pytest.raises(ValueError):
            archives.action("backup", invalid)
    saved = archives.action("backup", {"closed": True})
    assert archives.inventory()["copies"] == [saved["name"]]
    args = {"copy": saved["name"], "pin": saved["sha256"]}
    for invalid in (dict(args, copy=".."), dict(args, pin="a" * 64), dict(args, path=".")):
        with pytest.raises(ValueError):
            archives.action("restore", invalid)
    assert archives.action("verify", args)["ok"]
    restored = archives.action("restore", args)
    assert restored["name"].startswith("restored-")
    assert restored["readback"]["ok"]
    assert restored["readback"]["counts"]["notes"] == 12
    target = archives.folder / restored["name"]
    assert ledger.snapshot(target)["nodes"] == before["nodes"]
    assert ledger.snapshot(app.root) == before
    (archives.folder / saved["name"] / "memory.db.snapshot").write_bytes(b"changed")
    with pytest.raises(ValueError):
        archives.action("verify", args)
    archives.folder.chmod(0o755)
    assert archives.inventory()["status"] == "unavailable"


def test_lifetimes_and_revocation(monkeypatch):
    monkeypatch.setattr("moonmcp.dashboard.server.time.monotonic", lambda: 100)
    users = Access()
    owner = users.issue("owner", "owner", 5)
    key = users.issue("desk", "reader", 480)
    for args in (
        ("desk", "billing", 8),
        ("a", "owner", 8),
        ("b", "reader", True),
        ("c", "summary", 0),
    ):
        with pytest.raises(ValueError):
            users.issue(*args)
    assert users.authenticate("Bearer " + owner) == "owner"
    assert users.authenticate("Bearer " + key) == "desk"
    with pytest.raises(ValueError):
        users.revoke("owner")
    users.revoke("desk")
    assert users.authenticate("Bearer " + key) is None
    other = users.issue("guest", "summary", 480)
    monkeypatch.setattr("moonmcp.dashboard.server.time.monotonic", lambda: 400)
    assert users.authenticate("Bearer " + other) is None
    assert users.authenticate("Bearer " + owner) is None


def test_http_roles_and_local_origin(tmp_path):
    app = example(tmp_path)
    owner = app.access.issue("owner", "owner", 10)
    with server(app) as http:
        assert http.server_address[0] == "127.0.0.1"
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()

        def send(action="view", token=owner, body=None, expect=200, **extra):
            headers = {
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
                "Origin": f"http://127.0.0.1:{http.server_port}",
                **extra,
            }
            with closing(HTTPConnection("127.0.0.1", http.server_port, timeout=5)) as client:
                client.request("POST", "/api/" + action, json.dumps(body or {}), headers)
                r = client.getresponse()
                assert r.status == expect
                assert r.getheader("Cache-Control") == "no-store"
                assert not r.getheader("Access-Control-Allow-Origin")
                return json.loads(r.read())

        try:
            for path in (
                "/",
                "/ui.css",
                "/ui.js",
                "/studio.css",
                "/studio.js",
                "/snapshots.js",
                "/review.js",
                "/workspace.css",
                "/workspace.js",
                "/board.js",
                "/notebook.js",
                "/activity.js",
                "/health.js",
                "/evolution.css",
                "/evolution.js",
                "/lab.css",
                "/lab.js",
                "/activity.css",
                "/saved.js",
                "/pages.js",
                "/review.css",
                "/graph.js",
                "/osi-layout.js",
                "/osi.js",
                "/osi.css",
            ):
                with closing(HTTPConnection("127.0.0.1", http.server_port, timeout=5)) as c:
                    c.request("GET", path)
                    response = c.getresponse()
                    assert (
                        response.status == 200
                        and "frame-ancestors 'none'"
                        in response.getheader("Content-Security-Policy")
                    )
                    assert owner.encode() not in response.read()
            send(token="", expect=401)
            send(Host="other.invalid", expect=403)
            send(Origin="null", expect=403)
            send(body={"path": "other"}, expect=400)
            assert send()["archives"]["status"] in ("ready", "unavailable")
            assert send("diagnose")["ok"]
            assert len(send("page", body={"section": "notes", "before": ""})["rows"]) == 12
            assert send()["journal"]["graph_review"]["matches"] == [["M8", "M11"]]
            for role in ("reader", "summary", "billing"):
                key = send("grant", body={"name": role, "role": role, "minutes": 10})["key"]
                data = send(token=key)
                assert ("osi" in data) == (role == "reader")
                if role == "reader":
                    assert set(data["journal"]["graph_review"]) == {"isolation"}
                else:
                    assert "graph_review" not in data.get("journal", {})
                assert ("tokens" in data) == (role == "billing")
                assert ("journal" in data) == (role != "billing")
                assert ("nodes" in data.get("journal", {})) == (role == "reader")
                assert "users" not in data and "archives" not in data
                if role == "summary":
                    assert set(data["journal"]) == {"totals", "coverage", "sections"}
                for action in (
                    "grant",
                    "backup",
                    "verify",
                    "restore",
                    "revoke",
                    "diagnose",
                    "page",
                ):
                    send(action, key, expect=403)
                assert send("alive", key) == {"role": role}
                send("revoke", body={"name": role})
                send(token=key, expect=401)
                assert key not in json.dumps(send())
        finally:
            http.shutdown()
            thread.join(timeout=3)


def test_owner_config_and_demo_isolation(tmp_path, monkeypatch):
    app = example(tmp_path)
    archive = app.archives.folder
    raw = (
        f'version=1\n[journal]\nstate_dir="{app.root}"\n[scope]\nallow=[]\ndeny=[]\n'
        f'[dashboard]\narchive_dir="{archive}"\nusage_file="{app.totals}"\n'
    ).encode()
    assert not owner_config.parse(raw).osi
    raw += (
        b'[[dashboard.osi]]\nfrom="E-008"\nto="E5"\nkind="network"\n'
        b'layers={ L7="http2" }\nnotes={ L7=["M-001"] }\n'
    )
    with pytest.raises(owner_config.ConfigError, match=r"^dashboard\.osi$"):
        owner_config.parse(raw.replace(b"http2", b"private-text"))
    snapshot = owner_config.parse(raw)
    assert snapshot.environment["MOONMCP_DASHBOARD_USAGE"] == str(app.totals)
    with pytest.raises(ValueError):
        owner_config.parse(raw.replace(str(app.totals).encode(), str(archive).encode()))
    with pytest.raises(ValueError):
        owner_config.parse(raw.replace(str(archive).encode(), str(app.root).encode()))
    monkeypatch.setattr(owner_config, "installed", lambda: snapshot)

    def inspect(instance, port):
        assert port == 0
        first, second, *rest = instance.view("reader")["osi"]["routes"]
        assert len(rest) == 3 and all(edge["kind"] == "unknown" for edge in rest)
        assert first["notes"]["L7"] == ["M1"]
        if instance.demo:
            assert first["layers"]["L7"] == "http11" and second["kind"] == "local"
            assert instance.root != app.root
        else:
            assert instance.root == app.root and instance.totals == app.totals
            assert first["layers"] == {"L7": "http2"} and second["kind"] == "unknown"
        assert instance.view("reader")["journal"]["coverage"] == "complete"
        return 0

    monkeypatch.setattr(dashboard, "_serve", inspect)
    assert dashboard.main(argparse.Namespace(demo=False, port=0)) == 0
    monkeypatch.setenv("MOONMCP_EXPECTED_LOCATION_ID", "pin")
    assert dashboard.main(argparse.Namespace(demo=True, port=0)) == 0
    assert os.environ["MOONMCP_EXPECTED_LOCATION_ID"] == "pin"
    assert dashboard.main(argparse.Namespace(port=65536)) == 2


def test_effective_bookmark_status(tmp_path):
    app = example(tmp_path)
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute(
            "UPDATE observation_flags SET expires_at='2001-01-01T00:00:00+00:00' WHERE rowid<=3"
        )
        db.execute("UPDATE observation_flags SET status='refuted' WHERE rowid=3")
        db.execute(
            "UPDATE observation_flags SET expires_at='2999-01-01T00:00:00+00:00' WHERE rowid=4"
        )
    states = {n["id"]: n["state"] for n in ledger.snapshot(app.root)["nodes"]}
    assert [states[f"B{i}"] for i in range(1, 6)] == [
        "stale",
        "stale",
        "refuted",
        "reviewed",
        "new",
    ]


def test_qualified_entities_keep_identity_and_reject_ambiguous_names(tmp_path):
    root = tmp_path / "store"
    ctx = build_context(Settings(state_dir=str(root)))
    try:
        for kind, name, group in [
            ("book", "one", "group1"),
            ("chapter", "one", "group1"),
            ("book", "one", "group2"),
        ]:
            ctx.memory.add_entity(kind=kind, name=name, target=group)
        ctx.memory.add_relation("book:one", "pair", "chapter:one", target="group1")
        ctx.memory.add_relation("book:one", "pair", "chapter:one", target="group2")
        ctx.memory.add_relation("one", "pair", "chapter:one", target="group1")
    finally:
        for store in (ctx.flags, ctx.memory, ctx.runs, ctx.findings):
            store.close()
    data = ledger.snapshot(root)
    assert data["edges"] == [["E1", "E2", "relations"]]
    assert data["sections"]["relations"]["missing"] == 2


@pytest.mark.skipif(os.name != "posix", reason="POSIX cold copies")
def test_owner_can_archive_after_viewing_closed_wal_journal(tmp_path):
    root = tmp_path / "live"
    folder = tmp_path / "copies"
    folder.mkdir(mode=0o700)
    app = Dashboard(root, folder, None)
    app.access.issue("owner", "owner", 5)
    ctx = build_context(Settings(state_dir=str(root)))
    try:
        ctx.memory.add(kind="note", title=PRIVATE)
    finally:
        for store in (ctx.flags, ctx.memory, ctx.runs, ctx.findings):
            store.close()
    assert not list(root.glob("*-wal"))
    assert app.request("owner", "view", {})["journal"]["totals"]["nodes"] == 1
    assert not list(root.glob("*-wal")) and not list(root.glob("*-shm"))
    saved = app.request("owner", "backup", {"closed": True})
    copied = app.request("owner", "restore", {"copy": saved["name"], "pin": saved["sha256"]})
    assert ledger.snapshot(folder / copied["name"])["nodes"] == ledger.snapshot(root)["nodes"]


def test_live_wal_visible_and_copy_stays_blocked(tmp_path):
    app = example(tmp_path)
    with closing(sqlite3.connect(app.root / "memory.db")) as db:
        assert db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        db.execute("UPDATE memory SET trust='untrusted' WHERE id=1")
        db.commit()
        assert (app.root / "memory.db-wal").exists()
        data = app.view("reader")["journal"]
        assert next(n for n in data["nodes"] if n["id"] == "M1")["state"] == "untrusted"
        with pytest.raises(ValueError):
            app.archives.action("backup", {"closed": True})
        assert (app.root / "memory.db-wal").exists()


def test_writer_appearing_mid_snapshot_discards_results(tmp_path, monkeypatch):
    app = example(tmp_path)
    build = ledger.Projection.build

    def changed(self):
        data = build(self)
        (app.root / "memory.db-wal").touch()
        return data

    monkeypatch.setattr(ledger.Projection, "build", changed)
    assert app.view("owner")["journal"]["coverage"] == "unavailable"
    assert (app.root / "memory.db-wal").exists()


def test_graph_categories_and_predicates_are_closed(tmp_path):
    app = example(tmp_path)
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute("UPDATE entities SET kind=? WHERE id=2", (PRIVATE,))
        db.execute("UPDATE relations SET rel=? WHERE dst='project:1'", (PRIVATE,))
        db.execute("INSERT INTO relations VALUES ('missing','missing','','','contains')")
    data = app.view("reader")["journal"]
    assert PRIVATE not in json.dumps(data)
    assert next(n for n in data["nodes"] if n["id"] == "E1")["category"] == "project"
    assert "category" not in next(n for n in data["nodes"] if n["id"] == "E2")
    assert set(data["edge_labels"].values()) == {"describes", "references", "uses", "depends_on"}
    for index, (_, dst, source) in enumerate(data["edges"]):
        if source != "relations" or dst == "E1":
            assert index not in data["edge_labels"]
        else:
            assert index in data["edge_labels"]
    assert "edge_labels" not in app.view("summary")["journal"]


def test_osi_projection_uses_only_visible_directed_links_and_adjacent_notes(tmp_path):
    app = example(tmp_path)
    journal = app.view("owner")["journal"]
    network = {"from": "E8", "to": "E5", "kind": "network"}
    rows = [
        {**network, "layers": {"L7": "http"}, "notes": {"L7": ["M1", "M999", "M3"]}},
        {**network, "from": "E5", "to": "E8"},
        {**network, "relation": "depends_on"},
        {**network, "to": "E999"},
    ]
    info = osi_map.project(journal, osi_map.parse(rows))
    assert info["skipped"] == 5
    assert "999" not in json.dumps(info)
    annotated, *others = info["routes"]
    assert annotated == dict(
        src="E8",
        dst="E5",
        verb="uses",
        kind="network",
        layers={"L7": "http"},
        notes={"L7": ["M1"]},
    )
    assert len(others) == 4 and all(e["kind"] == "unknown" and not e["layers"] for e in others)
    assert info["components"] == ["E2", "E3", "E5", "E8", "E9", "E10", "E11", "E12"]
    assert osi_map.project({**journal, "edges": []}, app.osi) == {
        "routes": [],
        "skipped": 2,
        "components": info["components"],
    }


@pytest.mark.parametrize(
    "change",
    [
        {"kind": "unknown"},
        {"kind": "local", "layers": {"L4": "tcp"}},
        {"from": "M1"},
        {"to": "E-008"},
        {"to": "E0"},
        {"to": "E9223372036854775808"},
        {"relation": "describes"},
        {"name": PRIVATE},
        {"layers": {"L8": "http"}},
        {"layers": {"L4": "ip"}},
        {"notes": {"L7": ["M1"]}},
        {"notes": {"local": ["M1"]}},
        {"kind": "local", "notes": {"local": ["M1", "M-001"]}},
        {"kind": "local", "notes": {"local": ["M1"] * 17}},
    ],
)
def test_osi_annotations_are_closed(change):
    row = {"from": "E8", "to": "E5", "kind": "network"}
    with pytest.raises(ValueError):
        osi_map.parse([{**row, **change}])


def test_osi_annotations_have_bounded_unique_keys():
    row = {"from": "E8", "to": "E5", "kind": "network"}
    with pytest.raises(ValueError):
        osi_map.parse([row, {**row, "from": "E-008", "relation": "uses"}])
    with pytest.raises(ValueError):
        osi_map.parse([{**row, "to": f"E{i + 20}"} for i in range(129)])


def test_graph_review_roles_and_read_only_projection(tmp_path):
    app = example(tmp_path)

    def contents():
        return {p.name: p.read_bytes() for p in app.root.glob("*.db")}

    before = contents()
    owner = app.view("owner")["journal"]
    assert owner["graph_review"] == {
        "isolation": {"E12": "isolated"},
        "compared": {"M": 12, "E": 12},
        "matches": [["M8", "M11"]],
        "relations_checked": 21,
        "repeated": [],
    }
    reader = app.view("reader")["journal"]
    assert reader["graph_review"] == {"isolation": {"E12": "isolated"}}
    assert reader == {**owner, "graph_review": reader["graph_review"]}
    for role in ("summary", "billing"):
        assert "graph_review" not in app.view(role).get("journal", {})
    assert contents() == before


def test_graph_review_real_schema_and_private_keys(tmp_path):
    root = tmp_path / "local"
    ctx = build_context(Settings(state_dir=str(root)))
    try:
        # Distinct spellings in SQLite can represent the same Unicode label.
        for title in ("План  работ", "план работ"):
            ctx.memory.add(kind="note", title=title, body=PRIVATE)
            ctx.memory.add_entity(kind="document", name=title)
        # Three spaces preserve a third ID. A single space updates note 2 in place.
        assert ctx.memory.add(kind="note", title="ПЛАН   работ", body=PRIVATE + " changed") == 3
        ctx.memory.add_entity(kind="module", name="ПЛАН работ")
    finally:
        for store in (ctx.flags, ctx.memory, ctx.runs, ctx.findings):
            store.close()
    data = ledger.snapshot(root, owner=True)
    assert data["graph_review"]["matches"] == [["E1", "E2"], ["M1", "M2"]]
    assert data["graph_review"]["compared"] == {"E": 3, "M": 3}
    shown = json.dumps(data, ensure_ascii=False)
    assert PRIVATE not in shown and "работ" not in shown

    # A new current version changes an existing record, not its historical text.
    ctx = build_context(Settings(state_dir=str(root)))
    try:
        assert ctx.memory.add(kind="note", title="ПЛАН работ", body="updated") == 2
    finally:
        for store in (ctx.flags, ctx.memory, ctx.runs, ctx.findings):
            store.close()
    updated = ledger.snapshot(root, owner=True)
    assert updated["graph_review"]["matches"] == [["E1", "E2"]]
    assert updated["graph_review"]["compared"]["M"] == 3


def test_graph_review_orphans_and_incomplete_links(tmp_path):
    app = example(tmp_path)

    def journal():
        return app.view("owner")["journal"]

    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute("INSERT INTO relations VALUES ('component:12','component:12','','','uses')")
        db.execute("UPDATE flag_marks SET active=0 WHERE flag_id='8'")
        db.execute("UPDATE flag_relations SET active=0 WHERE dst='8'")
    data = journal()
    assert data["coverage"] == "complete"
    assert data["graph_review"]["isolation"] == {"B8": "isolated", "E12": "self"}
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute("INSERT INTO relations VALUES ('component:12',?,'','','uses')", (PRIVATE,))
    data = journal()
    assert data["coverage"] == "partial"
    assert data["graph_review"]["isolation"]["E12"] == "unresolved"
    assert PRIVATE not in json.dumps(data)
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute("INSERT INTO relations VALUES ('service:5','component:12','','','uses')")
    assert "E12" not in journal()["graph_review"]["isolation"]


def test_graph_review_relation_direction_predicate_and_context(tmp_path):
    app = example(tmp_path)
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        # Both endpoints resolve in each row. Two different custom predicates
        # and a reversed edge must not become one group of generic arrows.
        db.executemany(
            "INSERT INTO relations VALUES (?,?,'','',?)",
            [
                ("browser:8", "service:5", "uses"),
                ("8", "5", "uses"),
                ("service:5", "browser:8", "uses"),
                ("browser:8", "service:5", "depends_on"),
                ("browser:8", "service:5", PRIVATE),
                ("browser:8", "service:5", PRIVATE + "-other"),
            ],
        )
        db.execute("INSERT INTO relations VALUES ('finding:1','finding:2','','','uses')")
        db.execute("INSERT INTO relations VALUES ('finding:1','finding:2',?,'','uses')", (PRIVATE,))
    data = app.view("owner")["journal"]
    assert data["coverage"] == "complete"
    [match] = data["graph_review"]["repeated"]
    assert match["count"] == 3
    assert data["edges"][match["index"]] == ["E8", "E5", "relations"]
    assert data["edge_labels"][match["index"]] == "uses"
    assert PRIVATE not in json.dumps(data)
    assert data["graph_review"]["relations_checked"] == 29
    assert app.view("reader")["journal"]["graph_review"] == {"isolation": {"E12": "isolated"}}


def test_graph_review_only_matches_comparable_current_revisions(tmp_path):
    app = example(tmp_path)
    note = {"kind": "note", "target_identity": PRIVATE, "title": "CAFÉ résumé", "body": PRIVATE}
    variants = [
        note,
        {**note, "title": "cafe\u0301   RÉSUMÉ "},
        {**note, "target_identity": PRIVATE.upper()},
        {**note, "body": PRIVATE + " "},
        {**note, "kind": "lesson"},
        {**note, "title": "  "},
        {**note, "body": ""},
        {**note, "body": " "},
        {**note, "target_identity": None},
        {**note, "title": "different"},
        note,
        note,
    ]
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        # Identical past and pending revisions do not participate.
        db.execute(
            "UPDATE memory_revisions SET content=? WHERE item_type='memory'", (json.dumps(note),)
        )
        for i, v in enumerate(variants, 1):
            db.execute(
                """UPDATE memory_revisions SET content=? WHERE item_type='memory'
                          AND item_id=? AND revision=(SELECT revision FROM memory WHERE id=?)""",
                (json.dumps(v), i, i),
            )
        db.execute("UPDATE memory_revisions SET accepted=0 WHERE item_type='memory' AND item_id=11")
        db.execute(
            "UPDATE memory_revisions SET content=? WHERE item_type='memory' AND item_id=12",
            (" " * 65537,),
        )
        db.execute("UPDATE entities SET name=? WHERE id=12", (PRIVATE,))
        db.executemany(
            "INSERT INTO entities VALUES (?, '2026-01-02','curated',1,?,?,?)",
            [
                (13, PRIVATE.upper(), "", "component"),
                (14, PRIVATE, "", "module"),
                (15, PRIVATE, PRIVATE, "component"),
                (16, "  ", "", "component"),
                (17, "  ", "", "component"),
                (9007199254740993, PRIVATE, "", "component"),
            ],
        )
    data = app.view("owner")["journal"]
    assert data["coverage"] == "partial"
    assert data["graph_review"]["matches"] == [["E12", "E13", "E9007199254740993"], ["M1", "M2"]]
    assert data["graph_review"]["compared"] == {"M": 6, "E": 16}
    assert PRIVATE not in json.dumps(data)


def test_graph_review_projection_limit_and_missing_sources(tmp_path):
    app = example(tmp_path)
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute("INSERT INTO relations VALUES ('service:5','component:12','','','uses')")
        db.executemany(
            "INSERT INTO relations VALUES ('browser:8','service:5','','','uses')",
            [()] * ledger.LIMIT,
        )
        db.execute("DROP TABLE memory_revisions")
    data = app.view("owner")["journal"]
    assert data["coverage"] == "partial" and data["sections"]["relations"]["limited"]
    assert data["graph_review"]["isolation"]["E12"] == "no_visible_links"
    assert data["graph_review"]["compared"]["M"] == 0
    assert data["graph_review"]["matches"] == []
    [repeated] = data["graph_review"]["repeated"]
    assert repeated["count"] == ledger.LIMIT
    assert data["edges"][repeated["index"]] == ["E8", "E5", "relations"]


def test_graph_review_ambiguous_revision_is_skipped(tmp_path):
    app = example(tmp_path)
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute("""INSERT INTO memory_revisions
          SELECT NULL, item_type, item_id, revision, recorded_at, trust, accepted, 'invalid'
          FROM memory_revisions WHERE item_type='memory' AND item_id=8 AND revision=3""")
    data = app.view("owner")["journal"]
    assert data["coverage"] == "partial"
    assert data["graph_review"]["matches"] == []
    assert data["graph_review"]["compared"]["M"] == 11


@pytest.mark.parametrize("size", [10_000, 100_000])
def test_large_journal_bounded_projection_and_keyset(tmp_path, size):
    app = example(tmp_path)
    app.access.issue("owner", "owner", 2)
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.executemany(
            """INSERT INTO entities VALUES (?, '2026-01-01', 'curated',1,?,'','module')""",
            ((i, str(i)) for i in range(13, size + 1)),
        )
        db.executemany(
            "INSERT INTO relations VALUES (?,?,'','','uses')",
            ((f"module:{i - 1}", f"module:{i}") for i in range(14, size + 1)),
        )
    checks = app.request("owner", "diagnose", {})
    assert checks["ok"] and checks["counts"]["entities"] == size
    data = app.view("owner")["journal"]
    assert data["coverage"] == "partial"
    assert data["sections"]["entities"]["limited"]
    assert len([n for n in data["nodes"] if n["id"].startswith("E")]) == ledger.LIMIT
    assert len([e for e in data["edges"] if e[2] == "relations"]) == ledger.LIMIT - 1
    cursor = ""
    seen = 0
    while True:
        response = app.request("owner", "page", {"section": "entities", "before": cursor})
        assert 0 < len(response["rows"]) <= 200
        for code, _, _ in response["rows"]:
            assert code == f"E{size - seen}"
            seen += 1
        cursor = response["next"]
        if not cursor:
            break
    assert seen == size


def test_restricted_owner_metadata_and_health_failures(tmp_path, monkeypatch):
    app = example(tmp_path)
    app.access.issue("owner", "owner", 2)
    for invalid in (
        {},
        {"section": "other", "before": ""},
        {"section": "notes", "before": False},
        {"section": "notes", "before": str(2**63)},
        {"section": "notes", "before": "", "path": "other"},
    ):
        with pytest.raises(ValueError):
            app.request("owner", "page", invalid)
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute(
            "UPDATE memory SET source='memory_add', trust='curated',provenance=?", (PRIVATE,)
        )
        db.execute("UPDATE memory SET id=9007199254740993 WHERE id=12")
    result = app.request("owner", "page", {"section": "notes", "before": ""})
    assert result["rows"][0][0] == "M9007199254740993"
    assert all(row[2] == "untrusted" for row in result["rows"])
    assert PRIVATE not in json.dumps(result)
    monkeypatch.setenv("MOONMCP_EXPECTED_LOCATION_ID", "0" * 24)
    with pytest.raises(ValueError):
        app.request("owner", "diagnose", {})
    monkeypatch.delenv("MOONMCP_EXPECTED_LOCATION_ID")
    (app.root / "memory.db").write_bytes(b"synthetic unreadable data")
    assert app.request("owner", "diagnose", {}) == {"ok": False, "status": "unavailable"}


def _saved_view(identity):
    return {
        "journal": identity["journal"],
        "revision": identity["revision"],
        "projection": identity["projection"],
        "payload": {"views": [], "frames": [], "labels": [], "history": [], "reviews": []},
    }


def test_dashboard_owner_storage_and_usage(tmp_path, monkeypatch):
    import time

    from moonmcp import usage

    app = example(tmp_path)
    app.access.issue("owner", "owner", 5)
    path = app.root / "dashboard.json"
    initial = app.view("owner")
    assert not path.exists()
    assert initial["usage"] == {"status": "unavailable", "rows": []}
    monkeypatch.setenv("MOONMCP_USAGE", "1")
    usage.record("other", True, time.monotonic(), directory=app.root)
    usage.record("other", False, time.monotonic(), directory=app.root)
    [count] = app.view("owner")["usage"]["rows"]
    assert count["tool"] == "other" and count["calls"] == 2 and count["errors"] == 1
    for role in ("reader", "summary", "billing"):
        app.access.issue(role, role, 5)
        assert not {"identity", "usage", "lab"} & app.view(role).keys()
        with pytest.raises(PermissionError):
            app.request(role, "saveviews", {})
    body = _saved_view(initial["identity"])
    for args in (
        dict(body, path="file"),
        dict(body, revision=True),
        dict(body, projection=""),
        dict(body, payload={}),
        dict(body, payload=dict(body["payload"], labels=[["not a stamp", "fact"]])),
        dict(body, payload=dict(body["payload"], history=[["", {}, "pending", ""]])),
        dict(body, payload=dict(body["payload"], reviews=[[""] * 11 + ["confirm"]])),
    ):
        with pytest.raises(ValueError):
            app.request("owner", "saveviews", args)
    assert not path.exists()
    saved = app.request("owner", "saveviews", body)
    assert saved["revision"] == 1 and len(saved["records"]) == 38
    assert len(set(saved["records"].values())) == 38
    assert app.request("owner", "saveviews", body) == {"conflict": True}
    again = Dashboard(app.root, None, None).view("owner")["identity"]
    assert again["records"] == saved["records"] and again["journal"] == saved["journal"]
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute("UPDATE observation_flags SET rowid=100 WHERE rowid=1")
    moved = app.view("owner")["identity"]
    assert moved["records"]["B100"] == saved["records"]["B1"]
    with pytest.raises(ValueError):
        app.request("owner", "saveviews", _saved_view(again))
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
        archive = app.archives.action("backup", {"closed": True})
        copy = app.archives.action("restore", {"copy": archive["name"], "pin": archive["sha256"]})
        other = Dashboard(app.archives.folder / copy["name"], None, None).view("owner")
        assert other["journal"]["location"] != initial["journal"]["location"]
        assert other["identity"] == moved
    path.write_text('{"broken":true}')
    assert app.view("owner")["identity"]["unavailable"]
    with pytest.raises(ValueError):
        app.request("owner", "saveviews", _saved_view(moved))
    assert path.read_text() == '{"broken":true}'


def test_lab_dataset(tmp_path):
    from pathlib import Path

    from moonmcp import ci_status
    from moonmcp.dashboard import labdata

    reference = Path(__file__).parent / "fixtures" / "clueknot_ci.json"
    cases = json.loads(reference.read_text(encoding="utf-8"))["cases"]
    dataset = labdata.dataset()
    assert dataset["version"] == ci_status.POLICY
    assert dataset["cases"] == [{k: r[k] for k in ("id", "input", "gold")} for r in cases]
    assert (
        dataset["fingerprint"] == "da7d5c33af6baea2988affebbd048f9fd6ec0735a141f4078cfd61bfed1f1429"
    )
    app = example(tmp_path)
    assert app.view("owner")["lab"] == dataset
    for role in ("reader", "summary", "billing"):
        assert "lab" not in app.view(role)


def test_dashboard_benchmark_isolated_json(tmp_path):
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-I", str(root / "scripts/dashboard_benchmark.py"), "--quick"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
        env={
            **os.environ,
            "TMPDIR": str(tmp_path),
            "MOONMCP_STATE_DIR": str(tmp_path / "do-not-read"),
            "MOONMCP_EXPECTED_LOCATION_ID": PRIVATE,
        },
        check=True,
    )
    assert not list(tmp_path.iterdir())
    assert str(tmp_path) not in result.stdout and PRIVATE not in result.stdout
    assert "PRIVATE_SYNTHETIC_NODE_" not in result.stdout
    report = json.loads(result.stdout)
    assert report["format"] == "clueknot.dashboard-benchmark.1"
    assert report["ok"] and report["quick"] and not report["installed"]
    [row] = report["runs"]
    assert row["verified_rows"] == row["relations"] == row["entities"] == 10_000
    assert row["projection_entities"] == ledger.LIMIT
    assert row["projection_relations"] == ledger.LIMIT - 1
    for key in ("projection_ms", "projection_bytes", "page_ms", "page_bytes"):
        summary = row[key]
        assert summary["samples"] == (5 if key.startswith("projection") else 50)
        assert 0 < summary["p50"] <= summary["p95"]
