"""Optional headless checks. Use an installed Edge or Chrome with Playwright."""

import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sentinel_core import workbench


def editor_check(browser, root):
    source = root / "example.json"
    source.write_text(json.dumps(workbench.template()))
    file = root / "editor.html"
    file.write_text(workbench.editor(source), encoding="utf8")
    page = browser.new_page()
    page.goto(file.as_uri())
    page.locator("#draft").fill('{"rules":[]}')
    page.reload()
    assert page.locator("#draft").input_value() == '{"rules":[]}'
    page.get_by_text("Format JSON").click()
    assert "\n" in page.locator("#draft").input_value()
    page.locator("#field").fill("args.amount")
    page.get_by_text("Insert quoted field").click()
    assert "args.amount" in page.locator("#draft").input_value()
    with page.expect_download() as download:
        page.get_by_text("Download draft").click()
    assert "args.amount" in download.value.path().read_text()
    page.close()


def dashboard_check(browser, root):
    from http.server import ThreadingHTTPServer
    from threading import Thread
    from unittest.mock import patch
    from sentinel_core import server, governance, trends

    events = trends.fixture()["rows"]
    for i, event in enumerate(events):
        event["tool_name"] = (
            "<img src=x onerror=alert(1)>" if i == 0 else event["tool_name"]
        )
        event["args_redacted"] = {"canary": "not-for-export"}
    file = root / "sample.json"
    file.write_text(json.dumps({"events": events * 12}))

    def fake_scan():
        return dict(servers=[], summary={"total_servers": 0}, findings=[])

    with (
        patch.dict(os.environ, MCP_SENTINEL_DB=str(root / "browser.db")),
        patch.object(server, "scan_local_clients", fake_scan),
        patch.object(governance, "scan_local_clients", fake_scan),
        ThreadingHTTPServer(("127.0.0.1", 0), server.SentinelAPIHandler) as http,
    ):
        thread = Thread(target=http.serve_forever, daemon=True)
        http.daemon_threads = False
        thread.start()
        try:
            page = browser.new_page(viewport={"width": 1360, "height": 900})
            page.set_default_timeout(6000)
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on(
                "console",
                lambda msg: errors.append(msg.text) if msg.type == "error" else None,
            )
            page.goto(f"http://127.0.0.1:{http.server_port}/")
            for badge in page.locator(".panelTools span").all():
                badge.filter(has_text="Updated").wait_for(state="attached")
            assert all(
                "Updated" in s
                for s in page.locator(".panelTools span").all_text_contents()
            )
            page.locator("#palette").click()
            page.keyboard.press("Escape")
            assert page.locator("#palette").evaluate("el=>el===document.activeElement")
            page.locator("[data-tab=graph]").click()
            page.locator("#graph-svg g").first.focus()
            page.keyboard.press("ArrowRight")
            assert "QuantAI" in page.locator("#graphInfo").inner_text()
            page.keyboard.press("Control+k")
            page.locator("#query").fill("Execution")
            page.keyboard.press("Enter")
            page.locator("#pause").click()
            assert "Resume" in page.locator("#pause").inner_text()
            page.locator("#file").set_input_files(file)
            page.locator("#source").filter(has_text="snapshot").wait_for()
            assert page.locator("#rows tr").count() < 30
            assert (
                page.locator("#events-scroll table").get_attribute("aria-rowcount")
                == "1153"
            )
            page.locator("#events-scroll").evaluate("el=>el.scrollTop=el.scrollHeight")
            page.locator('tr[aria-rowindex="1153"]').wait_for()
            assert page.locator("#rows img").count() == 0
            page.locator("#searchTool").fill("write")
            page.locator("#applyFilter").click()
            assert "372" in page.locator("#summary").inner_text()
            page.locator("#undoFilter").click()
            page.locator("#event-head button").first.click()
            assert (
                page.locator("#event-head th").first.get_attribute("aria-sort")
                == "ascending"
            )
            page.locator("#compare").click()
            page.locator("#leftList li").first.wait_for()
            assert (
                page.locator("#leftList li").count() > 0
                and page.locator("#rightList li").count() > 0
            )
            page.get_by_text("Columns and files").click()
            page.locator('#columns input[value="rule_id"]').uncheck()
            assert page.locator("#event-head button").count() == 6
            with page.expect_download() as d:
                page.locator("#exportEvents").click()
            assert "not-for-export" not in d.value.path().read_text()
            with page.expect_download() as saved:
                page.locator("#saveHtml").click()
            report = root / "report.html"
            saved.value.save_as(report)
            offline = browser.new_page()
            offline.goto(report.as_uri())
            assert offline.locator("tbody tr").count() == 1152
            assert offline.locator("thead th").count() == 6
            assert offline.locator("img,script").count() == 0
            assert "not-for-export" not in report.read_text(encoding="utf8")
            offline.close()
            page.locator("[data-tab=overview]").click()
            assert page.locator("#outcomeList strong").all_text_contents() == [
                "1,116",
                "36",
                "0",
            ]
            page.locator("#inspectSelection").click()
            page.locator("#settings").click()
            page.locator("#density").select_option("dense")
            page.locator("#auditView").click()
            assert "Missing labels: none" in page.locator("#checks").inner_text()
            page.set_viewport_size({"width": 340, "height": 780})
            for mode in ("pseudo", "rtl", "standard"):
                page.locator("#language").select_option(mode)
                assert page.evaluate(
                    "document.documentElement.scrollWidth<=window.innerWidth"
                ), mode
            page.locator("#reset").click()
            page.locator("#live").click()
            page.locator("#themeBtn").click()
            page.locator('main[aria-busy="false"]').wait_for()
            assert page.locator("html").get_attribute("data-theme") == "light"
            page.close()
            assert not errors, errors
        finally:
            http.shutdown()
            thread.join(2)


def site_check(browser, url):
    page = browser.new_page(reduced_motion="reduce")
    page.set_default_timeout(6000)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on(
        "request",
        lambda req: (
            errors.append(req.url) if req.resource_type in ("xhr", "fetch") else None
        ),
    )
    page.goto(url)
    for width in [320, 390, 768, 920, 1280]:
        page.set_viewport_size({"width": width, "height": 840})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (
            width
        )
    assert page.evaluate("Array.from(document.images).every(i=>i.naturalWidth>0)")
    page.locator(".primary").click()
    assert page.locator("#decision").inner_text() == "Review required"
    page.locator("#taint").uncheck()
    assert page.locator("#decision").inner_text() == "Allowed"
    page.locator("#amount").press("End")
    assert page.locator("#rule").inner_text() == "exceeds_notional_cap"
    page.locator("#drift").check()
    assert page.locator("#rule").inner_text() == "manifest_drift_detected"
    page.locator("#reset").click()
    page.locator("#scanner summary").click()
    page.locator("#scan").click()
    assert "No matching" in page.locator("#scan-output").inner_text()
    page.locator("#sample").click()
    assert "UNICODE" in page.locator("#scan-output").inner_text()
    for i, cmd in enumerate(["pins", "proxy", "lineage", "graph", "audit"]):
        page.locator(f'[data-stage="{i}"]').click()
        assert page.locator("#command").inner_text().startswith("sentinel " + cmd)
    assert not errors, errors
    page.close()


def trends_check(browser, root):
    from sentinel_core import trends

    data = trends.fixture()
    data["rows"].pop(-4)
    file = root / "metrics.html"
    file.write_text(trends.render(trends.report(data)), encoding="utf8")
    page = browser.new_page(viewport={"width": 340, "height": 760})
    page.goto(file.as_uri())
    assert page.locator("li").count() == 48
    assert page.locator(".gap").count() == 1
    assert page.locator(".gap").bounding_box()["height"] > 100
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.close()


def plan_check(browser, root):
    from sentinel_core import planner

    source = planner.example()
    file = root / "plan.html"
    file.write_text(planner.render(source, planner.solve(source)), encoding="utf8")
    page = browser.new_page()
    page.set_default_timeout(5000)
    page.goto(file.as_uri())
    page.locator("#budget").focus()
    page.keyboard.press("Home")
    assert page.locator("#amount").inner_text() == "0"
    page.locator("#scenario").select_option("continuity")
    page.locator("#relation").select_option("WRITES")
    assert page.locator("#rows tr").count() == 1
    node = page.locator("#graph g").first
    node.focus()
    initial = node.get_attribute("transform")
    page.keyboard.press("ArrowRight")
    moved = node.get_attribute("transform")
    assert moved != initial
    page.locator("#save").click()
    page.locator("#reset").click()
    assert node.get_attribute("transform") == initial
    page.locator("#restore").click()
    assert node.get_attribute("transform") == moved
    page.close()


if __name__ == "__main__":
    with TemporaryDirectory() as tmp, sync_playwright() as pw:
        browser = pw.chromium.launch(
            channel=os.environ.get("BROWSER_CHANNEL", "msedge"), headless=True
        )
        site_check(
            browser,
            os.environ.get("SENTINEL_SITE_URL", (ROOT / "site/index.html").as_uri()),
        )
        editor_check(browser, Path(tmp))
        trends_check(browser, Path(tmp))
        plan_check(browser, Path(tmp))
        dashboard_check(browser, Path(tmp))
        browser.close()
        print("Browser checks passed")
