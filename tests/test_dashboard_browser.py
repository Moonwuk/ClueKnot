"""Browser checks for the dashboard's built-in local demo. No real journal required."""

import os
import shutil
import threading
from pathlib import Path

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
            page.click('[data-do="plus"]')
            assert page.get_attribute("#network", "viewBox") != "0 0 672 346"
            page.click('[data-do="center"]')
            page.click('.vertex[data-id="E1"] .dot')
            assert "E-001" in page.inner_text(".item")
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
            page.click('[data-do="logout"]')
            assert not page.inner_text("#work")
            assert page.evaluate("localStorage.length+sessionStorage.length") == 0
            assert not errors
        finally:
            chromium.close()
            http.shutdown()
            thread.join(timeout=3)
