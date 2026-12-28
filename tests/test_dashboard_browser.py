"""Browser checks for the dashboard's built-in local demo. No real journal required."""

import base64
import json
import os
import shutil
import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from xml.etree import ElementTree

import pytest

from moonmcp.dashboard.demo import example
from moonmcp.dashboard.server import server


def test_local_dashboard(tmp_path, monkeypatch):
    pw = pytest.importorskip("playwright.sync_api")
    for k in os.environ.copy():
        if k.startswith("MOONMCP_"):
            monkeypatch.delenv(k)
    app = example(tmp_path)
    owner = app.access.issue("owner", "owner", 5)
    with pw.sync_playwright() as browser, server(app) as http:
        path = browser.chromium.executable_path
        if not Path(path).exists():
            path = shutil.which("chromium")
            if not path:
                pytest.skip("install Chromium to run local dashboard checks")
        chromium = browser.chromium.launch(executable_path=path)
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{http.server_port}/"
        errors = []
        try:
            page = chromium.new_page()
            page.on("pageerror", lambda e: errors.append(type(e).__name__))
            page.on(
                "request",
                lambda r: errors.append("non-local") if not r.url.startswith(base) else None,
            )
            page.set_default_timeout(5000)
            page.goto(base)
            page.fill("#key", owner)
            page.click("#login button")
            page.wait_for_selector("#network .root")
            assert "M-001" in page.inner_text(".details")
            page.click('[data-do="osi"]')
            assert page.locator("#osi-group option").count() == 2
            assert page.locator(".osi-flow .osi-node").count() == 5
            assert page.locator(".osi-flow .osi-edge").count() == 4
            assert page.locator(".osi-wires path").count() == 8
            assert page.locator(".osi-count b").all_text_contents() == [
                "2 из 5",
                "5 из 7",
                "2 из 5",
            ]
            page.click(".osi-directory summary")
            assert page.locator(".osi-directory .entry").count() == 8
            assert "Без связей на карте · 1" in page.inner_text(".osi-directory")
            page.click(".osi-directory summary")
            page.select_option("#osi-group", index=1)
            assert page.locator(".osi-edge").count() == 1
            assert page.locator(".osi-row.missing").count() == 7
            assert "Библиотека" in page.inner_text(".osi-path")
            _check_osi_reselection(page)
            assert page.locator(".osi-row").count() == 7
            assert page.locator(".osi-row.missing").count() == 2
            assert "HTTP/1.1" in page.inner_text("#osi-detail")
            page.click(".osi-others button")
            assert "JSON" in page.inner_text("#osi-detail")
            assert "M-001" in page.inner_text(".osi-notes")
            page.click('.osi-row[data-id="L2"]')
            assert "Нет данных" in page.inner_text(".osi-row[aria-pressed=true]")
            assert not page.locator(".osi-notes .entry").count()
            page.click('.osi-edge[data-id="1"]')
            assert page.locator(".osi-row.na").count() == 7
            assert "M-010" in page.inner_text(".osi-notes")
            page.select_option("#osi-select", "0")
            page.click(".osi-notes .entry")
            assert "M-001" in page.inner_text(".details")
            page.click('[data-do="plus"]')
            assert page.get_attribute("#network", "viewBox") != "0 0 672 346"
            page.click('[data-do="center"]')
            page.click('.vertex[data-id="E1"] .dot')
            assert "E-001" in page.inner_text(".item")
            assert "Проект" in page.inner_text(".item")
            assert "описывает" in page.inner_text(".neighbors")
            assert page.locator("#network [marker-end]").count() > 0
            page.click('[data-do="back"]')
            assert "M-001" in page.inner_text(".item")
            page.keyboard.press("Alt+ArrowRight")
            assert "E-001" in page.inner_text(".item")
            page.select_option("#trail", "0")
            page.click('[data-do="context"]')
            assert page.locator("#network .vertex").count() > 7
            page.click('[data-do="direct"]')
            assert page.locator("#network .vertex").count() == 7
            page.focus('.vertex[data-id="E3"]')
            page.keyboard.press("Enter")
            assert "Библиотека" in page.inner_text(".item")
            assert page.is_disabled('[data-do="forward"]')
            page.click('[data-do="rename"]')
            alias = "Широкая подпись <b>тест</b>"
            page.fill("#rename input", alias)
            page.click("#rename button")
            assert alias in page.inner_text(".item")
            assert not page.locator(".item h3 b").count()
            assert page.locator(".root .node-name").evaluate("e=>e.getComputedTextLength()<=101")
            page.keyboard.press("/")
            page.fill("#query", "широкая")
            assert page.locator("#matches button").count() == 1
            page.click("#matches button")
            assert alias in page.inner_text(".item")
            page.click('[data-do="record-time"]')
            assert alias in page.inner_text(".origin")
            assert not page.locator(".origin h2 b").count()
            page.click(".origin .jump")
            page.click('[data-do="refresh"]')
            page.wait_for_selector("#notice")
            assert alias not in page.inner_text(".details")
            assert page.is_disabled('[data-do="back"]')
            page.keyboard.press("/")
            page.fill("#query", "R-001")
            page.click("#matches button")
            page.click('[data-do="record-time"]')
            assert "Решение" in page.inner_text(".flow")
            page.select_option("#type", "decisions")
            assert page.locator("tbody tr").count() == 2
            page.click('nav [data-do="diff"]')
            assert "Дубликат" in page.inner_text("#changes")
            page.select_option("#item", "M1")
            assert "Другое значение" in page.inner_text("#changes")
            page.select_option("#from", "4")
            assert "разные версии" in page.inner_text("#changes")
            page.click('nav [data-do="tokens"]')
            page.select_option("#period", "7")
            assert page.locator(".bars g").count() == 7
            page.click('nav [data-do="quality"]')
            assert "Полностью прочитано" in page.inner_text("#work")
            if os.name == "posix":
                page.click('nav [data-do="archives"]')
                page.click('[data-do="backup"]')
                page.check("#action input")
                page.click("#action button")
                pin = page.input_value("#result")
                assert len(pin) == 64
                page.click("#modal .primary")
                page.click('[data-do="restore"]')
                page.fill("#action input", pin)
                page.click("#action button")
                assert page.inner_text("#modal code").startswith("restored-")
                page.click("#modal .primary")
            page.click('nav [data-do="access"]')
            page.click('[data-do="grant"]')
            page.fill('[name="name"]', "team-1")
            page.click("#action button")
            guest = page.input_value("#result")
            page.click("#modal .primary")
            reader = chromium.new_page()
            reader.goto(base)
            reader.fill("#key", guest)
            reader.click("#login button")
            reader.wait_for_selector(".segments")
            assert reader.locator("nav button").count() == 2
            assert not reader.locator("#network").count()
            assert not reader.locator('[data-do="osi"]').count()
            page.click('[data-do="revoke"]')
            page.click("#action button")
            page.wait_for_selector("#modal .primary")
            reader.click('[data-do="refresh"]')
            reader.wait_for_selector("#gate")
            assert not reader.inner_text("#work")
            page.click("#modal .primary")
            page.set_viewport_size({"width": 390, "height": 844})
            for section in (
                "home",
                "graph",
                "quality",
                "diff",
                "tokens",
                "access",
                "time",
                "archives",
            ):
                page.click('nav [data-do="' + section + '"]')
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                assert "undefined" not in page.inner_text("#work")
            with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
                db.executemany(
                    "INSERT INTO relations VALUES (?,?,'','','references')",
                    [("finding:1", key) for key in ("module:2", "team:7", "dataset:6")],
                )
            page.click('nav [data-do="home"]')
            page.click('[data-do="refresh"]')
            page.wait_for_selector("#notice")
            page.keyboard.press("/")
            page.fill("#query", "M-001")
            page.click("#matches button")
            assert page.locator(".mobile-edge").count() == 6
            assert page.locator(".neighbor").count() == 9
            page.click('[data-do="next-set"]')
            assert page.locator(".mobile-edge").count() == 3
            assert page.is_disabled('[data-do="next-set"]')
            page.click('[data-do="prev-set"]')
            assert page.locator(".mobile-edge").count() == 6
            page.click('[data-do="osi"]')
            page.wait_for_selector(".osi-rows")
            assert page.locator(".osi-rows .osi-edge:visible").count() == 4
            page.click('.osi-edge[data-id="1"]')
            assert page.locator(".osi-row.na").count() == 7
            page.select_option("#osi-select", "0")
            page.click('.osi-row[data-id="L4"]')
            assert "TCP" in page.inner_text("#osi-detail")
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            page.click('.osi-node[data-id="E9"]')
            assert "SQLite" in page.inner_text(".details")
            page.click('[data-do="osi"]')
            assert page.input_value("#osi-select") == "1"
            page.set_viewport_size({"width": 1350, "height": 900})
            page.wait_for_selector(".osi-flow")
            assert page.locator(".osi-edge[aria-pressed=true]").get_attribute("data-id") == "1"
            _check_incomplete_map(page, app)
            page.click('[data-do="logout"]')
            assert not page.inner_text("#work")
            assert page.evaluate("localStorage.length+sessionStorage.length") == 0
            assert not errors
        finally:
            chromium.close()
            http.shutdown()
            thread.join(timeout=3)


def _check_osi_reselection(page):
    def open_browser():
        page.click(".osi-directory summary")
        page.click('.osi-directory [data-id="E8"]')
        assert page.locator("#network .root").get_attribute("data-id") == "E8"
        page.click('[data-do="osi"]')

    open_browser()
    assert page.locator('.osi-node.on[data-id="E8"]').is_visible()
    page.click('.osi-row[data-id="L6"]')
    open_browser()
    assert "JSON" in page.inner_text("#osi-detail")

    page.select_option("#osi-group", index=1)
    page.click('.osi-row[data-id="L4"]')
    assert "Библиотека" in page.inner_text(".osi-path")
    assert page.locator(".osi-row[aria-pressed=true]").get_attribute("data-id") == "L4"

    open_browser()
    assert page.locator('.osi-node.on[data-id="E8"]').is_visible()
    assert "HTTP/1.1" in page.inner_text("#osi-detail")


def _check_incomplete_map(page, app):
    # A cycle, two predicates on the same pair and a missing endpoint.
    app.osi = ()
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.executemany(
            "INSERT INTO relations VALUES (?,?,'','',?)",
            [
                ("service:5", "browser:8", "depends_on"),
                ("service:5", "sqlite:9", "uses"),
                ("service:5", "missing", "uses"),
            ],
        )
    page.click('[data-do="refresh"]')
    page.wait_for_selector("#network")
    page.click('[data-do="osi"]')
    assert "Частично" in page.inner_text(".osi-quality")
    assert page.locator(".osi-rows .osi-edge").count() == 6
    assert page.locator(".osi-count b").all_text_contents() == ["0 из 7", "—", "0 из 7"]
    assert page.locator(".osi-count progress").count() == 2
    assert page.locator(".osi-row.missing").count() == 7
    page.click(".osi-quality")
    assert page.locator(".segments").is_visible()
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute("DELETE FROM relations WHERE rel IN ('uses','depends_on')")
    page.click('nav [data-do="graph"]')
    page.click('[data-do="refresh"]')
    page.wait_for_selector("#network")
    page.click('[data-do="osi"]')
    assert "В выборке нет связей" in page.inner_text(".osi")
    assert "Без связей на карте · 8" in page.inner_text(".osi-directory")
    assert page.locator(".osi-count progress").count() == 0


@pytest.fixture
def dashboard_session(tmp_path, monkeypatch):
    pw = pytest.importorskip("playwright.sync_api")
    for k in os.environ.copy():
        if k.startswith("MOONMCP_"):
            monkeypatch.delenv(k)
    app = example(tmp_path)
    owner = app.access.issue("owner", "owner", 5)
    key = app.access.issue("reader", "reader", 5)
    with pw.sync_playwright() as browser, server(app) as http:
        path = browser.chromium.executable_path
        if not Path(path).exists():
            path = shutil.which("chromium")
            if not path:
                pytest.skip("install Chromium to run local dashboard checks")
        chromium = browser.chromium.launch(executable_path=path)
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{http.server_port}/"
        errors = []
        try:
            page = chromium.new_page(viewport={"width": 1360, "height": 940})
            page.on("pageerror", lambda e: errors.append(type(e).__name__))
            page.on(
                "request",
                lambda r: errors.append("non-local") if not r.url.startswith(base) else None,
            )
            page.set_default_timeout(6000)
            page.goto(base)
            page.fill("#key", key)
            page.click("#login button")
            page.wait_for_selector("#network .root")
            yield page, app, owner
            assert not errors
        finally:
            chromium.close()
            http.shutdown()
            thread.join(timeout=3)


@pytest.fixture
def dashboard_reader(dashboard_session):
    return dashboard_session[:2]


def _download(page, selector, suffix):
    with page.expect_download() as download:
        page.locator(selector).first.click()
    assert download.value.suggested_filename.endswith(suffix)
    return download.value.path().read_bytes()


def _drawing(page, label):
    svg = _download(page, "[data-do=svg]", ".svg")
    root = ElementTree.fromstring(svg)
    assert root.tag.endswith("}svg") and label in "".join(root.itertext())
    assert b"<script" not in svg and b"data-do" not in svg
    image = _download(page, "[data-do=png]", ".png")
    assert image.startswith(b"\x89PNG\r\n\x1a\n")
    assert int.from_bytes(image[16:20], "big") > 600
    # Decode the downloaded image in the browser and verify it contains ink.
    assert (
        page.evaluate(
            """async url=>{
        const img=new Image(); img.src=url; await img.decode();
        const canvas=document.createElement("canvas");
        const ctx=canvas.getContext("2d"); ctx.drawImage(img,0,0,300,150);
        return new Set(new Uint32Array(ctx.getImageData(0,0,300,150).data.buffer)).size;
    }""",
            "data:image/png;base64," + base64.b64encode(image).decode(),
        )
        > 12
    )


def test_graph_workspace(dashboard_reader):
    page, _ = dashboard_reader
    page.click("nav [data-do=graph]")
    page.click("[data-do=plus]")
    page.click("#mini-map")
    page.press("#mini-map", "ArrowRight")
    bounds = page.get_attribute("#network", "viewBox")
    page.click("[data-do=record-time]")
    page.select_option("#type", "revision")
    page.click(".origin [data-do=record-osi]")
    page.select_option("#osi-type", "browser")
    page.select_option("#osi-filter", "L4")
    assert page.locator(".osi-edge").count() == 1
    assert "TCP" in page.inner_text("#osi-detail")
    page.click("[data-do=osi-collapse]")
    assert page.locator(".osi-node").count() == 0
    page.click("nav [data-do=time]")
    assert page.input_value("#type") == "revision"
    assert page.input_value("#timeNode") == "M1"
    page.click("nav [data-do=graph]")
    assert page.input_value("#osi-filter") == "L4"
    assert page.input_value("#osi-type") == "browser"
    assert page.locator(".osi-node").count() == 0
    page.click("[data-do=osi-collapse]")
    page.click("[data-do=theme]")
    assert page.get_attribute("html", "data-theme") == "dark"
    _drawing(page, "HTTP/1.1")
    page.select_option("#osi-filter", "L2")
    assert "скрыта фильтрами" in page.inner_text(".osi")
    assert page.is_disabled("[data-do=png]")
    page.click("[data-do=osi-clear]")
    page.click(".osi-directory summary")
    page.click('.osi-directory [data-id="E12"]')
    page.click("[data-do=record-osi]")
    assert "E-012 без связей" in page.inner_text(".osi-warning")
    page.click("[data-do=direct]")
    page.click("nav [data-do=diff]")
    page.click("nav [data-do=graph]")
    assert page.get_attribute("#network .root", "data-id") == "E12"
    assert page.get_attribute("#network", "viewBox") == bounds
    page.click("[data-do=center]")
    page.click("[data-do=back]")
    page.click("[data-do=expand]")
    assert not page.is_visible("#rail")
    page.click("[data-do=expand]")
    page.wait_for_selector("#rail")
    page.click("[data-do=theme]")
    assert page.get_attribute("html", "data-theme") == "light"
    _drawing(page, "M-001")
    page.click("[data-do=context]")
    assert page.is_visible("#mini-map")
    _drawing(page, "M-001")
    for width in (320, 390, 1024):
        page.set_viewport_size({"width": width, "height": 820})
        for mode in ("direct", "context", "osi"):
            page.click(f"[data-do={mode}]")
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


def _load_snapshot(page, data):
    page.set_input_files(
        "#snap-file",
        {
            "name": "sample.json",
            "mimeType": "application/json",
            "buffer": json.dumps(data).encode(),
        },
    )


def test_snapshot_history(dashboard_reader):
    page, app = dashboard_reader
    page.click("[data-do=rename]")
    page.fill("#rename input", "Title only in this tab")
    page.click("#rename button")
    page.click("[data-do=record-snapshots]")
    page.click("[data-do=snap-add]")
    saved = _download(page, "[data-do=snap-save]", ".json")
    assert b"Title only" not in saved and b"fields" not in saved and b"versions" not in saved
    original = json.loads(saved)
    assert len(original["nodes"]) == 38 and len(original["edges"]) == 40
    assert set(original) == {"at", "location", "format", "coverage", "nodes", "edges"}
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute("UPDATE entities SET id=13 WHERE id=12")
        db.execute(
            "UPDATE memory_revisions SET item_id=13 WHERE item_id=12 AND item_type='entities'"
        )
        db.execute("UPDATE relations SET rel='depends_on' WHERE src='application:11'")
    page.click("[data-do=refresh]")
    page.wait_for_selector("#notice")
    page.click("[data-do=snap-add]")
    assert page.locator(".snap-row").count() == 2
    assert "E-013" in page.inner_text(".snap-delta tr:has(.added)")
    assert "E-012" in page.inner_text(".snap-delta tr:has(.removed)")
    assert "зависит от" in page.inner_text(".snap-delta tr:has(.changed)")
    page.click('.snap-id[data-id="E12"]')
    assert "Нет в текущей выборке" in page.inner_text("#snap-history")
    assert "Нет в снимке" in page.inner_text(".snap-steps")
    page.select_option("#snap-node", "E11")
    assert page.locator(".snap-step details").count() == 2
    page.click("#snap-history [data-do=record-osi]")
    assert page.locator(".osi-node.on[data-id=E11]").count() == 1
    page.click("nav [data-do=snapshots]")
    page.select_option("#snap-left", index=1)
    assert "Выберите разные снимки" in page.inner_text("#work")
    page.select_option("#snap-right", index=0)
    assert "E-012" in page.inner_text(".snap-delta tr:has(.added)")
    page.locator("[data-do=snap-remove]").first.click()
    _load_snapshot(page, original)
    page.wait_for_selector(".snap-delta")
    assert "из файла" in page.inner_text(".snap-steps")
    page.set_viewport_size({"width": 320, "height": 820})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.click("[data-do=logout]")
    page.fill("#key", app.access.issue("new-reader", "reader", 5))
    page.click("#login button")
    page.click("nav [data-do=snapshots]")
    assert not page.locator(".snap-row").count()
    assert page.evaluate("localStorage.length+sessionStorage.length") == 0


def test_snapshot_gaps_and_import(dashboard_reader):
    page, app = dashboard_reader
    page.click("nav [data-do=snapshots]")
    page.click("[data-do=snap-add]")
    original = json.loads(_download(page, "[data-do=snap-save]", ".json"))
    for override in [
        {"location": "elsewhere"},
        {"nodes": [["<b>", "service", "unknown", 0]]},
        {"nodes": [*original["nodes"], original["nodes"][0]]},
        {"edges": [["E5", "E8", "uses", "network", [["L4", "invalid"]], []]]},
        {"unexpected": "text"},
        {"edges": [["E5", "E999", "uses", "", [], []]]},
    ]:
        _load_snapshot(page, {**original, **override})
        page.wait_for_selector("#notice")
        assert "не открыт" in page.inner_text("#notice")
        assert page.locator(".snap-row").count() == 1
        page.click("nav [data-do=snapshots]")
    _load_snapshot(
        page,
        {**original, "at": "2000-01-01T00:00:00.000Z", "edges": list(reversed(original["edges"]))},
    )
    page.wait_for_selector("#snap-left")
    assert "различий нет" in page.inner_text("#work")
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute("DELETE FROM entities WHERE id=9")
    page.click("[data-do=refresh]")
    page.wait_for_selector("#notice")
    page.click("[data-do=snap-add]")
    assert "Неполная выборка" in page.inner_text("#work")
    assert not page.locator(".snap-delta .removed").count()
    assert page.locator(".snap-delta .uncertain").count() >= 2


def test_graph_review_navigation_and_privacy(dashboard_session):
    page, app, owner = dashboard_session
    page.click("nav [data-do=inspect]")
    assert page.locator(".review-tile").count() == 1
    assert "E-012" in page.inner_text(".review-item.solo")
    assert not page.locator(".review-item.copies").count()
    page.click(".review-node .entry")
    assert "E-012" in page.inner_text(".details")
    page.click(".review-badge")
    assert page.input_value("#review-query") == "E-012"
    page.click("[data-do=logout]")
    page.fill("#key", owner)
    page.click("#login button")
    page.click("nav [data-do=inspect]")
    assert page.input_value("#review-query") == ""
    assert page.locator(".review-tile strong").all_text_contents() == ["1", "1", "0"]
    page.click(".review-tile.copies")
    assert page.locator(".review-item").count() == 1
    assert page.locator(".review-item .entry small").all_text_contents() == ["M-008", "M-011"]
    page.fill("#review-query", "m8")
    page.select_option("#review-kind", "E")
    assert "По выбранным условиям" in page.inner_text("#review-results")
    page.select_option("#review-kind", "M")
    page.click(".review-item [data-id=M8]")
    assert "M-008" in page.inner_text(".details")
    page.click("nav [data-do=inspect]")
    assert page.input_value("#review-query") == "m8"
    assert page.input_value("#review-kind") == "M"
    page.click("[data-do=review-clear]")
    assert page.locator(".review-item").count() == 2
    page.click("nav [data-do=snapshots]")
    page.click("[data-do=snap-add]")
    data = _download(page, "[data-do=snap-save]", ".json")
    assert b"graph_review" not in data and b"matches" not in data
    page.click("nav [data-do=graph]")
    page.click("[data-do=osi]")
    page.select_option("#osi-type", "browser")
    page.click("nav [data-do=inspect]")
    assert page.locator(".review-tile strong").all_text_contents() == ["1", "1", "0"]
    app.access.revoke("reader")
    page.click("[data-do=logout]")
    page.fill("#key", app.access.issue("second-reader", "reader", 5))
    page.click("#login button")
    page.click("nav [data-do=inspect]")
    assert not page.locator(".copies").count()
    assert page.evaluate("localStorage.length+sessionStorage.length") == 0


def test_graph_review_partial_pagination_and_reload(dashboard_session):
    page, app, owner = dashboard_session
    page.click("[data-do=logout]")
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute("INSERT INTO relations VALUES ('browser:8','service:5','','','uses')")
        db.execute("INSERT INTO relations VALUES ('component:12','missing','','','uses')")
        db.execute("INSERT INTO relations VALUES ('component:12','component:12','','','uses')")
        db.executemany(
            "INSERT INTO entities VALUES (?, '2026-01-02','curated',1,?,'','component')",
            [(i, str(i)) for i in range(13, 40)],
        )
    page.fill("#key", owner)
    page.click("#login button")
    page.click("nav [data-do=inspect]")
    assert "Статус сироты не подтверждён" in page.inner_text(".review-intro")
    assert "Другой конец" in page.inner_text(".review-item.solo")
    assert page.locator(".review-item").count() == 20
    page.click("[data-do=review-more]")
    assert page.locator(".review-item").count() == 30
    page.click(".review-tile.edges")
    assert page.locator(".review-item.edges .entry small").all_text_contents() == ["E-008", "E-005"]
    assert "использует" in page.inner_text(".review-arrow")
    page.click("[data-do=theme]")
    for width in (320, 390, 1024, 1360):
        page.set_viewport_size({"width": width, "height": 920})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        assert "undefined" not in page.inner_text("#work")
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute(
            "DELETE FROM relations WHERE rowid=(SELECT max(rowid) FROM relations WHERE src='browser:8')"
        )
        db.execute("DELETE FROM relations WHERE dst='missing'")
    page.click("[data-do=refresh]")
    page.wait_for_selector("#notice")
    assert page.locator(".review-tile.edges strong").inner_text() == "0"
    assert "Есть только связь с собой" in page.inner_text(".review-item.solo")
    page.click(".review-tile.edges")
    assert "Проверка неполная" in page.inner_text("#review-results")


def _open_owner(session):
    page, app, owner = session
    page.click("[data-do=logout]")
    page.fill("#key", owner)
    page.click("#login button")
    page.wait_for_selector("#network")
    return page, app


def test_integrity_groups_and_decisions(dashboard_session):
    page, app, _ = dashboard_session
    page.click("nav [data-do=inspect]")
    assert "40 / 40" in page.inner_text("#integrity")
    assert not page.locator("#decisions").count()
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute("INSERT INTO relations VALUES ('component:12','missing-secret','','','uses')")
        db.execute("UPDATE entities SET trust='untrusted' WHERE id=12")
    page, app = _open_owner(dashboard_session)
    page.click("nav [data-do=inspect]")
    assert "40 / 41" in page.inner_text("#integrity")
    assert "Метка доверия" in page.text_content("#integrity")
    assert "missing-secret" not in page.content()
    page.click("[data-do=desk-separate]")
    page.click("[data-do=refresh]")
    page.wait_for_selector("[data-do=desk-undo]")
    page.click("[data-do=desk-undo]")
    log = json.loads(_download(page, "[data-do=desk-history]", ".json"))
    assert [row[2] for row in log["history"]] == ["separate", "pending"]
    assert app.view("owner")["journal"]["unresolved"] == [["relations", "E12", ""]]


def _upload_json(page, selector, data):
    page.set_input_files(
        selector,
        {"name": "local.json", "mimeType": "application/json", "buffer": json.dumps(data).encode()},
    )


def test_local_board_layout_path_and_snapshot(dashboard_reader):
    page, _ = dashboard_reader
    page.click("nav [data-do=snapshots]")
    page.click("[data-do=snap-add]")
    page.click("nav [data-do=board]")
    page.select_option("#board-from", "E8")
    page.select_option("#board-to", "E9")
    page.click("[data-do=board-route]")
    assert "E-008 ↔ E-005 ↔ E-009" in page.inner_text("#route")
    card = page.locator("[data-card=E8]")
    before = card.get_attribute("transform")
    area = card.bounding_box()
    page.mouse.move(area["x"] + 20, area["y"] + 12)
    page.mouse.down()
    page.mouse.move(area["x"] + 40, area["y"] + 120, steps=4)
    page.mouse.up()
    moved = card.get_attribute("transform")
    assert before != moved
    card.click()
    page.locator("[data-card=E5]").press("Enter")
    assert page.locator("#board [aria-pressed=true]").count() == 2
    page.fill("#board-name", "Первая схема")
    page.click("[data-do=board-save]")
    data = json.loads(_download(page, "[data-do=board-export]", ".json"))
    assert data["pins"][0][0] == "E8"
    page.click("[data-do=board-free]")
    assert card.get_attribute("transform") == before
    page.click("[data-do=board-open]")
    assert card.get_attribute("transform") == moved
    page.select_option("#board-to", "E12")
    page.click("[data-do=board-route]")
    assert "не найден" in page.inner_text("#route")
    _upload_json(page, "#board-import", dict(data, role="owner"))
    page.locator("#notice").filter(has_text="Файл отклонён").wait_for()
    assert "отклонён" in page.inner_text("#notice")
    _upload_json(page, "#board-import", data)
    page.wait_for_selector("[data-card=E8]")
    assert card.get_attribute("transform") == moved
    page.locator("#board-frame").press("Home")
    assert "UTC · снимок" in page.inner_text("#work")
    page.set_viewport_size({"width": 360, "height": 780})
    assert page.evaluate("document.documentElement.scrollWidth <= 360")


def test_notebook_reversible_decisions_and_reconciliation(dashboard_session):
    assert not dashboard_session[0].locator("nav [data-do=notebook]").count()
    page, app = _open_owner(dashboard_session)
    original = app.view("owner")["journal"]
    page.click("nav [data-do=notebook]")
    page.select_option("#notebook-label-M8", "decision")
    page.select_option("#notebook-kind", "decision")
    assert page.locator("#note-rows article").count() == 1
    page.click("[data-do=desk-group]")
    page.select_option("#primary-node", "M11")
    page.click("[data-do=desk-confirm]")
    page.click("nav [data-do=board]")
    assert "M-008 → M-011" in page.inner_text("#work")
    assert page.locator("#board-from option").count() == 37
    page.click("nav [data-do=notebook]")
    decisions = json.loads(_download(page, "[data-do=notebook-save]", ".json"))
    manifest = json.loads(_download(page, "[data-do=notebook-json]", ".json"))
    md = _download(page, "[data-do=notebook-md]", ".md")
    page.set_input_files(
        "#notebook-Obsidian",
        {"name": "memory.md", "mimeType": "text/markdown", "buffer": md},
    )
    page.wait_for_selector("#reconcile details")
    assert "Совпало · 12" in page.inner_text("#reconcile")
    _upload_json(page, "#notebook-Hermes", dict(manifest, notes=manifest["notes"][:-1]))
    page.wait_for_selector("#reconcile details:nth-of-type(2)")
    assert "расхождений · 1" in page.inner_text("#reconcile")
    _upload_json(page, "#notebook-OpenCode", dict(manifest, location="0" * 24))
    page.get_by_text("Другой журнал.", exact=False).wait_for()
    _open_owner(dashboard_session)
    page.click("nav [data-do=notebook]")
    assert not page.locator("[data-do=desk-undo]").count()
    _upload_json(page, "#notebook-open", decisions)
    page.wait_for_selector("[data-do=desk-undo]")
    assert page.input_value("#notebook-label-M8") == "decision"
    page.click("[data-do=desk-undo]")
    page.click("nav [data-do=board]")
    assert page.locator("#board-from option").count() == 38
    assert app.view("owner")["journal"] == original


def test_operations_distinguish_retries_and_copies(dashboard_session):
    page, _ = _open_owner(dashboard_session)
    page.click("nav [data-do=activity]")
    page.click("[data-do=activity-demo]")
    assert page.locator("#operations strong").all_text_contents() == ["8", "1", "1", "1", "115"]
    assert "ci_skipped 0/1" in page.inner_text("#operations")
    assert "Повторно отмечены 2 из 2" in page.inner_text("#operations")
    data = json.loads(_download(page, "[data-do=activity-template]", ".json"))
    rows = [data[0], data[0], dict(data[0], outcome="error"), data[-1], data[-2]]
    rows.append({"ts": data[0]["ts"], "event": "check", "decision": "deny", "detail": "private-x"})
    page.set_input_files(
        "#activity-file",
        {
            "name": "local.jsonl",
            "mimeType": "text/plain",
            "buffer": "\n".join(map(json.dumps, rows)).encode(),
        },
    )
    page.get_by_text("Данные из файла", exact=True).wait_for()
    assert page.locator("#operations strong").all_text_contents() == ["2", "1", "1", "0", "—"]
    page.click("[data-do=activity-filter]")
    assert page.locator("#activity-list .window-row").count() == 3
    assert "private-x" not in page.content()
    page.click("[data-do=activity-clear]")
    assert not page.locator("#operations").count()
    page.evaluate("""() => {
        const original = File.prototype.text;
        File.prototype.text = function () {
            return new Promise(resolve => {
                window.finishReading = async () => resolve(await original.call(this));
            });
        };
    }""")
    _upload_json(page, "#activity-file", [dict(data[0], model="<img>")])
    assert page.is_hidden("#notice")
    page.evaluate("window.finishReading()")
    page.locator("#notice").filter(has_text="Файл отклонён").wait_for()
    assert "отклонён" in page.inner_text("#notice")
    _upload_json(page, "#activity-file", data)
    assert page.is_hidden("#notice")
    page.click("[data-do=activity-demo]")
    page.click("[data-do=activity-clear]")
    page.evaluate("window.finishReading()")
    assert not page.locator("#operations").count()
    assert page.is_hidden("#notice")


def test_storage_and_virtual_lists(dashboard_session):
    page, app = _open_owner(dashboard_session)
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.executemany(
            "INSERT INTO entities VALUES (?, '2026-01-01', 'curated',1,?,'','module')",
            ((i, str(i)) for i in range(13, 410)),
        )
    page.click("nav [data-do=health]")
    page.click("[data-do=health-check]")
    page.get_by_text("memory.db · в порядке").wait_for()
    page.select_option("#health-section", "entities")
    page.wait_for_selector("#health-list .window-row")
    assert "E-409" in page.inner_text("#health-list")
    page.click("[data-do=health-next]")
    page.get_by_text("E-209", exact=True).wait_for()
    page.click("[data-do=health-back]")
    page.get_by_text("E-409", exact=True).wait_for()
    page.click("nav [data-do=activity]")
    _upload_json(
        page,
        "#activity-file",
        [{"ts": "2026-01-01T00:00:00Z", "event": "row" + str(i)} for i in range(100_000)],
    )
    page.wait_for_selector("#activity-list .window-row")
    assert page.locator("#activity-list .window-row").count() == 20
    page.eval_on_selector("#activity-list", "el=>el.scrollTop=el.scrollHeight")
    page.get_by_text("row99999", exact=True).wait_for()
    assert page.locator("#activity-list .window-row").count() <= 20
    page.set_viewport_size({"width": 360, "height": 780})
    for tab in ["notebook", "health", "activity", "board"]:
        page.click(f"nav [data-do={tab}]")
        assert page.evaluate("document.documentElement.scrollWidth <= 360")


def test_memory_refresh_retires_group_and_dates_only_accepted_revision(dashboard_session):
    page, app = _open_owner(dashboard_session)
    page.click("nav [data-do=notebook]")
    page.click("[data-do=desk-group]")
    page.click("[data-do=desk-confirm]")
    page.wait_for_selector("[data-do=desk-undo]")
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute(
            "UPDATE memory_revisions SET recorded_at='2001-01-01' "
            "WHERE item_type='memory' AND item_id=11"
        )
        db.execute("UPDATE memory SET revision=7 WHERE id=8")
    page.click("[data-do=refresh]")
    page.wait_for_selector("#notice")
    page.click("[data-do=notebook-old]")
    assert page.locator("#note-rows article").count() == 1
    assert "M-011" in page.inner_text("#note-rows")
    assert "другой состав" in page.text_content("#decisions")
    page.click("nav [data-do=board]")
    assert page.locator("#board-from option").count() == 38


def test_owner_workspace_disk_roundtrip_and_conflict(dashboard_session):
    page, app = _open_owner(dashboard_session)
    original = app.view("owner")["journal"]
    page.click("nav [data-do=snapshots]")
    page.click("[data-do=snap-add]")
    page.click("nav [data-do=notebook]")
    page.select_option("#notebook-label-M8", "fact")
    page.click("[data-do=desk-group]")
    page.click("[data-do=desk-confirm]")
    page.click("nav [data-do=evolution]")
    page.select_option("#evolution-node", "E8")
    page.select_option("#evolution-direction", "out")
    page.click("[data-do=evolution-confirm]")
    page.check("#evolution-ack")
    page.click("[data-do=evolution-apply]")
    page.click("nav [data-do=board]")
    page.fill("#board-name", "Вид из журнала")
    page.click("[data-do=board-save]")
    assert not (app.root / "dashboard.json").exists()
    page.click("[data-do=saveviews]")
    page.locator("#notice").filter(has_text="Версия 1").wait_for()
    _open_owner(dashboard_session)
    page.click("nav [data-do=board]")
    assert "Вид из журнала" in page.inner_text("#work")
    assert page.locator("#board-from option").count() == 37
    assert page.locator("#board-frame").count() == 1
    assert len(page.evaluate("evolution.pack()")) == 1
    page.click("nav [data-do=notebook]")
    assert page.input_value("#notebook-label-M8") == "fact"
    current = app.view("owner")["identity"]
    app.request(
        "owner",
        "saveviews",
        {k: current[k] for k in ("projection", "revision", "journal", "payload")},
    )
    page.click("[data-do=saveviews]")
    page.locator("#notice").filter(has_text="не перезаписан").wait_for()
    assert app.view("owner")["identity"]["revision"] == 2
    assert original == app.view("owner")["journal"]


def test_evolution_decisions_follow_versions_and_roles(dashboard_session):
    assert not dashboard_session[0].locator("nav [data-do=evolution]").count()
    page, app = _open_owner(dashboard_session)
    original = app.view("owner")["journal"]
    page.click("nav [data-do=evolution]")
    page.select_option("#evolution-node", "E8")
    page.select_option("#evolution-direction", "out")
    assert "Связи графа" in page.inner_text("#evolution-detail")
    assert "v1 → v1" in page.inner_text("#evolution-detail")
    assert "Неизвестен" in page.inner_text(".evolution-period")
    page.click("[data-do=evolution-confirm]")
    page.fill("#evolution-from", "2024-06-08")
    page.fill("#evolution-until", "2024-06-07")
    page.click("[data-do=evolution-apply]")
    assert "Подтвердите" in page.inner_text("#evolution-error")
    page.check("#evolution-ack")
    page.click("[data-do=evolution-apply]")
    assert "Проверьте даты" in page.inner_text("#evolution-error")
    page.fill("#evolution-until", "2024-06-09")
    page.click("[data-do=evolution-apply]")
    assert "08.06.2024 по 09.06.2024" in page.inner_text(".evolution-period")
    page.select_option("#evolution-scope", "pending")
    assert not page.locator("#evolution-detail").count()
    page.select_option("#evolution-scope", "confirmed")
    saved = page.evaluate("evolution.pack()")
    assert saved[0][:6] == ["E8", "E5", "uses", 1, 1, 1]
    assert saved[0][8:10] == ["2024-06-08", "2024-06-09"]
    for column, value in [(0, "bad_id"), (2, "custom"), (8, "2024-02-31"), (11, "other")]:
        invalid = saved[0].copy()
        invalid[column] = value
        assert page.evaluate(
            "(r)=>{try {evolution.restore([r]);return false;}catch{return true;}}", invalid
        )
        assert page.evaluate("evolution.pack()") == saved
    page.click("[data-do=evolution-revoke]")
    page.check("#evolution-ack")
    page.click("[data-do=evolution-apply]")
    assert not page.locator("#evolution-detail").count()
    assert [r[-1] for r in page.evaluate("evolution.pack()")] == ["confirm", "revoke"]
    assert app.view("owner")["journal"] == original
    _open_owner(dashboard_session)
    assert page.evaluate("evolution.pack()") == []
    page.evaluate("v=>evolution.restore(v)", saved)
    page.click("nav [data-do=evolution]")
    page.select_option("#evolution-node", "E8")
    assert "Подтверждено" in page.inner_text(".evolution-period")
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute("UPDATE entities SET revision=2 WHERE id=8")
    page.click("[data-do=refresh]")
    page.wait_for_selector("#notice")
    assert "Неизвестен" in page.inner_text(".evolution-period")
    assert "другой состав" in page.text_content("#evolution-detail")


def test_evolution_snapshot_gaps_and_neighbours(dashboard_session):
    page, app = _open_owner(dashboard_session)
    page.click("nav [data-do=snapshots]")
    location = app.view("owner")["journal"]["location"]
    frames = []
    for i, edges in enumerate(
        [
            [["E8", "E5", "uses", "", [], []]],
            [],
            [["E5", "E9", "depends_on", "", [], []]],
            [],
        ]
    ):
        data = {
            "format": "clueknot.graph.1",
            "location": location,
            "at": f"2021-01-0{i + 1}T00:00:00.000Z",
            "coverage": "partial" if i == 3 else "complete",
            "nodes": [[key, "service", "curated", 1] for key in ["E5", "E8", "E9"]],
            "edges": edges,
        }
        frames.append(data["at"])
        _upload_json(page, "#snap-file", data)
        page.wait_for_function("(n)=>snapshots.frames().length===n", arg=i + 1)
    page.click("nav [data-do=evolution]")
    page.select_option("#evolution-node", "E8")
    page.select_option("#evolution-before", frames[0])
    page.select_option("#evolution-after", frames[1])
    assert "Исчезла из среза" in page.inner_text("#evolution-neighbours")
    assert "Нет данных" in page.inner_text("#evolution-detail")
    page.select_option("#evolution-depth", "3")
    page.select_option("#evolution-after", frames[2])
    assert page.locator(".evolution-item").count() == 1
    page.select_option("#evolution-after", frames[3])
    assert "Недостаточно данных" in page.inner_text("#evolution-neighbours")
    page.select_option("#evolution-after", "live")
    page.select_option("#evolution-node", "M1")
    assert page.locator(".evolution-item").count() == 8
    page.click("[data-do=evolution-more]")
    assert page.locator(".evolution-item").count() > 8
    page.set_viewport_size({"width": 320, "height": 780})
    assert page.evaluate("document.documentElement.scrollWidth <= 320")


def test_evolution_bookmark_identity_survives_rowid_change(dashboard_session):
    page, app = _open_owner(dashboard_session)
    page.click("nav [data-do=evolution]")
    page.select_option("#evolution-node", "B1")
    page.click('[data-do=evolution-edge][data-id="B1:M1:tags"]')
    page.click("[data-do=evolution-confirm]")
    page.check("#evolution-ack")
    page.click("[data-do=evolution-apply]")
    page.click("[data-do=saveviews]")
    page.locator("#notice").filter(has_text="сохранена").wait_for()
    assert "Подтверждено" in page.inner_text(".evolution-period")
    assert "@" in page.evaluate("evolution.pack()")[0][6]
    page.click("nav [data-do=board]")
    page.select_option("#board-from", "B1")
    page.select_option("#board-to", "M1")
    page.click("[data-do=board-route]")
    page.fill("#board-name", "Маршрут")
    page.click("[data-do=board-save]")
    assert page.evaluate("board.pack()[0].route") == ["B1", "M1"]
    with closing(sqlite3.connect(app.root / "memory.db")) as db, db:
        db.execute("UPDATE observation_flags SET rowid=11 WHERE rowid=1")
        db.execute(
            "INSERT INTO observation_flags SELECT 'new',created_at,status,expires_at "
            "FROM observation_flags WHERE rowid=11"
        )
        db.execute("UPDATE observation_flags SET rowid=1 WHERE id='new'")
        db.execute("INSERT INTO flag_marks VALUES ('new','memory:1',1)")
    page.click("[data-do=refresh]")
    page.locator("#notice").filter(has_text="обновлены").wait_for()
    assert page.evaluate("board.pack()[0].route") == ["B11", "M1"]
    page.click("[data-do=saveviews]")
    page.locator("#notice").filter(has_text="Версия 2").wait_for()
    _open_owner(dashboard_session)
    page.click("nav [data-do=evolution]")
    page.select_option("#evolution-node", "B1")
    page.select_option("#evolution-scope", "confirmed")
    assert not page.locator(".evolution-item").count()
    page.select_option("#evolution-node", "B11")
    assert page.locator(".evolution-item").count() == 1
    assert "B-011" in page.inner_text("#evolution-detail")


def _trace_stage(span, parent, start, duration, trace="build"):
    return {
        "ts": f"2026-01-01T00:00:00.{start:03d}Z",
        "session_id": "work",
        "call_id": f"{trace}-{span}-{start}",
        "tool": "ci_summary",
        "outcome": "no_error",
        "duration_ms": duration,
        "trace_id": trace,
        "span_id": span,
        "parent_id": parent,
    }


def test_operations_merge_timeline_and_trace_siblings(dashboard_session):
    page, _ = _open_owner(dashboard_session)
    page.click("nav [data-do=activity]")
    assert "Журнал" in page.inner_text("#activity-journal-list")
    counters = page.inner_text("#activity-usage")
    rows = [
        _trace_stage("two", "root", 20, 80),
        _trace_stage("root", "", 0, 120),
        _trace_stage("one", "root", 10, 70),
        _trace_stage("tail", "", 150, 5),
        {"ts": "2026-01-01T00:00:00Z", "event": "start", "note": "hidden-body"},
    ]
    _upload_json(page, "#activity-file", rows)
    page.wait_for_selector("#activity-tree .window-row")
    assert page.input_value("#activity-source") == "all"
    assert "hidden-body" not in page.content()
    assert page.inner_text("#activity-usage") == counters
    assert page.locator("#activity-traces strong").all_text_contents() == ["125", "4", "2", "0"]
    assert page.locator("#activity-tree button").all_text_contents() == [
        "root",
        "one",
        "two",
        "tail",
    ]
    page.locator("#activity-tree button").nth(2).click()
    assert "пересечение" in page.inner_text("#modal").lower()
    page.click("#modal [data-do=activity-detail]")
    assert "не указан" in page.inner_text("#modal")
    page.click("#modal [data-do=close]")
    page.select_option("#activity-source", "journal")
    assert page.locator("#activity-list .jump").count()
    page.select_option("#activity-source", "audit")
    assert page.locator("#activity-list .window-row").count() == 1
    page.select_option("#activity-source", "import")
    assert page.locator("#activity-list .window-row").count() == 5
    page.set_viewport_size({"width": 320, "height": 780})
    assert page.evaluate("document.documentElement.scrollWidth <= 320")


def test_operations_trace_gaps_and_rejected_file(dashboard_session):
    page, _ = _open_owner(dashboard_session)
    page.click("nav [data-do=activity]")
    rows = [
        _trace_stage("a", "b", 1, 10),
        _trace_stage("b", "a", 0, 10),
        _trace_stage("gap", "outside", 23, 1),
        _trace_stage("d", "", 30, 1),
        _trace_stage("d", "", 40, 1),
        _trace_stage("leaf", "d", 50, 1),
        _trace_stage("outside", "", 60, 33, "other"),
        dict(_trace_stage("loose", "", 70, 2), retry_of="missing"),
    ]
    del rows[-1]["trace_id"]
    _upload_json(page, "#activity-file", rows)
    page.wait_for_selector("#activity-tree .window-row")
    text = page.inner_text("#activity-traces")
    for term in ("цикл", "нет родителя", "повтор ID этапа", "неоднозначный родитель"):
        assert term in text
    assert "неполные идентификаторы · 1" in text
    assert "повторы без исходного вызова · 1" in text
    page.click("[data-do=activity-next]")
    assert page.locator("#activity-traces strong").all_text_contents() == ["33", "1", "0", "0"]
    _upload_json(page, "#activity-file", [dict(rows[0], parent_id="<bad>")])
    page.locator("#notice").filter(has_text="отклонён").wait_for()
    assert page.input_value("#activity-index") == "2"
    assert page.locator("#activity-tree .window-row").count() == 1
    page.click("[data-do=activity-clear]")
    assert not page.locator("#activity-tree").count()
    assert page.locator("#activity-journal-list").count() == 1


def test_operations_counters_separate_from_import(dashboard_session):
    page, app = _open_owner(dashboard_session)
    page.click("nav [data-do=activity]")
    with closing(sqlite3.connect(app.root / "usage.db")) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS usage(day, tool, calls, errors, elapsed_ms)")
        db.execute("DELETE FROM usage")
    page.click("[data-do=refresh]")
    page.locator("#activity-usage").filter(has_text="Источник доступен").wait_for()
    with closing(sqlite3.connect(app.root / "usage.db")) as db, db:
        db.executemany(
            "INSERT INTO usage VALUES (?,?,?,?,?)",
            [("2026-01-02", "other", 2, 0, 40), ("2026-01-03", "other", 3, 1, 50)],
        )
    page.click("[data-do=refresh]")
    page.wait_for_selector("#activity-usage article")
    assert "5 вызовов" in page.inner_text("#activity-usage")
    assert "90 мс" in page.inner_text("#activity-usage")
    snapshot = page.inner_text("#activity-usage")
    page.click("[data-do=activity-demo]")
    assert page.inner_text("#activity-usage") == snapshot
    with closing(sqlite3.connect(app.root / "usage.db")) as db, db:
        db.execute("UPDATE usage SET errors=99")
    page.click("[data-do=refresh]")
    page.locator("#activity-usage").filter(has_text="Счётчики недоступны").wait_for()
    assert page.locator("#operations strong").first.inner_text() == "8"


def test_ci_lab_review_roundtrip_and_report(dashboard_session):
    assert not dashboard_session[0].locator("nav [data-do=lab]").count()
    page, _ = _open_owner(dashboard_session)
    page.click("nav [data-do=lab]")
    assert page.locator(".lab-task").count() == 16
    inputs = json.loads(_download(page, "[data-do=lab-input]", ".json"))
    assert len(inputs["cases"]) == 16 and all("gold" not in r for r in inputs["cases"])
    page.click("[data-do=lab-example]")
    assert page.locator(".lab .desk-stats strong").all_text_contents() == ["15", "1", "2", "1"]
    page.select_option("#lab-filter", "regressed")
    assert page.locator(".lab-task").count() == 1
    page.select_option("#lab-review-1-10", "reject")
    report = json.loads(_download(page, "[data-do=lab-report]", ".json"))
    assert report["changes"]["regressed"] == [10]
    assert report["changes"]["missing"] == [14]
    assert report["changes"]["improved"] == [13, 15]
    assert report["baseline"]["score"]["false_empty"] == 1
    assert report["baseline"]["score"]["false_pass"] == 1
    assert report["candidate"]["score"]["reviewed"] == 1
    assert report["candidate"]["score"]["partial"] == 11
    retry = json.loads(_download(page, "[data-do=lab-repeat]", ".json"))
    assert [case["id"] for case in retry["cases"]] == [10]
    saved = json.loads(_download(page, "[data-do=lab-save]", ".json"))
    page.select_option("#lab-base", "1")
    assert page.locator(".lab-task").count() == 2
    page.click("[data-do=lab-clear]")
    _upload_json(page, "#lab-file", saved)
    page.wait_for_selector("#lab-review-1-10")
    assert page.input_value("#lab-review-1-10") == "reject"
    assert page.input_value("#lab-base") == "0"
    page.set_viewport_size({"width": 320, "height": 780})
    assert page.evaluate("document.documentElement.scrollWidth <= 320")
    _open_owner(dashboard_session)
    page.click("nav [data-do=lab]")
    assert not page.locator(".lab-run").count()


def test_ci_lab_import_is_atomic_and_versioned(dashboard_session):
    page, _ = _open_owner(dashboard_session)
    page.click("nav [data-do=lab]")
    data = json.loads(_download(page, "[data-do=lab-template]", ".json"))
    answer = {"id": 13, "coverage": "partial", "result": "unknown"}
    run = dict(data["runs"][0], answers=[answer])
    data.update(cases=[13, 15], runs=[run])
    _upload_json(page, "#lab-file", data)
    page.wait_for_selector("#lab-review-0-13")
    for invalid in (
        dict(data, runs=[dict(run, id="B")], fingerprint="new"),
        dict(data, runs=[dict(run, id="B")], version="older"),
        dict(data, runs=[dict(run, id="B")], cases=[13]),
        dict(data, runs=[dict(run, id="B"), dict(run, id="C", answers=[answer, answer])]),
        dict(data, runs=[dict(run, id="B", model="<local>")]),
        dict(data, runs=[dict(run, id="B", answers=[dict(answer, review="other")])]),
        data,
    ):
        _upload_json(page, "#lab-file", invalid)
        page.locator("#notice").filter(has_text="Файл отклонён").wait_for()
        assert page.locator(".lab-run").count() == 1
    _upload_json(page, "#lab-file", dict(data, runs=[dict(run, id="B", answers=[])]))
    page.wait_for_selector("#lab-review-0-13")
    page.wait_for_selector("#lab-next")
    report = json.loads(_download(page, "[data-do=lab-report]", ".json"))
    assert report["changes"]["missing"] == [13, 15]
    assert report["changes"]["regressed"] == []
    assert report["candidate"]["score"]["answered"] == 0
