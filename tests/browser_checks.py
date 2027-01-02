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
    page.locator("#scenario").select_option(label="small / args.amount = 101")
    assert "REQUIRE_HITL" in page.locator("#verdict").inner_text()
    page.locator("#origin").click()
    assert page.locator("#source-0 pre").is_visible()
    page.locator("#scenario").select_option(label="small / tainted = true")
    assert "Fallback" in page.locator("#verdict").inner_text()
    assert page.locator("#origin").is_hidden()
    assert page.locator("#known option[value='args.amount']").count() == 1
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

    class BrowserHandler(server.SentinelAPIHandler):
        # Idle speculative browser connections should not delay test teardown.
        timeout = 3

    def fake_scan():
        return dict(servers=[], summary={"total_servers": 0}, findings=[])

    with (
        patch.dict(os.environ, MCP_SENTINEL_DB=str(root / "browser.db")),
        patch.object(server, "scan_local_clients", fake_scan),
        patch.object(governance, "scan_local_clients", fake_scan),
        ThreadingHTTPServer(("127.0.0.1", 0), BrowserHandler) as http,
    ):
        from sentinel_core.policy import policy_from_mapping
        from tools.site_model import freeze_example

        examples = freeze_example()
        http.policy_engine = policy_from_mapping(examples["profile"])
        server.AuditLedger()  # Initialize WAL before parallel dashboard requests.
        http.token_file = root / "test-token"
        http.token_file.write_text("b" * 42)
        thread = Thread(target=http.serve_forever, daemon=True)
        http.daemon_threads = False
        thread.start()
        try:
            page = browser.new_page(
                viewport={"width": 1360, "height": 900},
                http_credentials={"username": "sentinel", "password": "b" * 42},
            )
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
            assert page.locator("#serviceWarning").is_hidden()
            page.locator("#tourStart").click()
            assert page.locator("#tourBack").is_disabled()
            page.locator("#tourNext").click()
            page.locator("#tourBack").click()
            for key in ["overview", "intel", "inspector", "graph", "eval", "gov"]:
                assert (
                    page.locator("nav button.active").get_attribute("data-tab") == key
                )
                page.locator("#tourNext").click()
            assert page.locator("#tour").is_hidden()
            assert (
                page.locator("nav button.active").get_attribute("data-tab")
                == "overview"
            )
            page.locator(".skip").focus()
            page.keyboard.press("Enter")
            assert page.evaluate("document.activeElement.id") == "main"
            page.locator("#help").click()
            assert "Escape" in page.locator("#keys").inner_text()
            page.keyboard.press("Escape")
            page.locator("#palette").click()
            page.keyboard.press("Escape")
            assert page.locator("#palette").evaluate("el=>el===document.activeElement")
            page.locator("[data-tab=eval]").click()
            page.locator("#policySample").click()
            page.locator("#policyRun").click()
            page.locator("#policyStatus").filter(
                has_text="2 of 2 cases passed"
            ).wait_for()
            assert "100%" in page.locator("#policyCoverage").inner_text()
            bad_case = examples["cases"][0]
            bad_case.update(id="<img src=x>", expect="DENY")
            page.locator("#policyFile").set_input_files(
                {
                    "name": "fictional.json",
                    "mimeType": "application/json",
                    "buffer": json.dumps(examples["cases"]).encode(),
                }
            )
            page.locator("#policyStatus").filter(has_text="File loaded").wait_for()
            assert page.locator("#policyResults").is_hidden()
            page.locator("#policyRun").click()
            page.locator("#policyStatus").filter(
                has_text="3 of 4 cases passed"
            ).wait_for()
            assert page.locator("#policyRows img").count() == 0
            page.locator("#policyFailures").check()
            assert page.locator("#policyRows tr:visible").count() == 1
            assert "<img src=x>" in page.locator("#policyRows tr:visible").inner_text()
            page.locator("#policyClear").click()
            assert page.locator("#policyCases").input_value() == ""
            assert page.locator("#policyResults").is_hidden()
            page.locator("[data-tab=graph]").click()
            page.locator("#graph-svg g").first.focus()
            page.keyboard.press("ArrowRight")
            assert "QuantAI" in page.locator("#graphInfo").inner_text()
            page.keyboard.press("Control+k")
            page.locator("#query").fill("Execution")
            page.keyboard.press("Enter")
            assert "No events" in page.locator("#summary").inner_text()
            page.locator("#tab-inspector .focusToggle").click()
            assert not page.locator("header").is_visible()
            page.keyboard.press("Escape")
            assert page.locator("header").is_visible()
            page.locator("#timeFrom").fill("2026-05-01T01:00")
            page.locator("#timeTo").fill("2026-01-01T01:00")
            page.locator("#applyFilter").click()
            page.locator("#issues a").click()
            assert page.evaluate("document.activeElement.id") == "timeTo"
            page.locator("#timeFrom").fill("")
            page.locator("#timeTo").fill("")
            page.locator("#pause").click()
            page.route(
                "**/api/events?*",
                lambda route: route.fulfill(json={"events": events[:3]}),
            )
            page.locator("#refreshBtn").click()
            page.locator("#pause").filter(has_text="3 new").wait_for()
            assert "No events" in page.locator("#summary").inner_text()
            page.locator('main[aria-busy="false"]').wait_for()
            page.unroute("**/api/events?*")
            page.locator("#pause").click()
            assert "3 of 3" in page.locator("#summary").inner_text()
            page.locator("#pause").click()
            assert "Resume" in page.locator("#pause").inner_text()
            page.locator("#file").set_input_files(file)
            page.locator("#source").filter(has_text="snapshot").wait_for()
            assert page.locator("#rows tr").count() < 30
            assert (
                page.locator("#events-scroll table").get_attribute("aria-rowcount")
                == "1153"
            )
            assert (
                page.locator("#events-scroll").evaluate(
                    "el=>getComputedStyle(el).resize"
                )
                == "vertical"
            )
            assert (
                page.locator("#rows td").first.evaluate(
                    "el=>getComputedStyle(el).position"
                )
                == "sticky"
            )
            assert "Z" in page.locator("#rows tr").first.inner_text()
            assert "denied" in page.locator("#distributionSummary").text_content()
            page.locator("#events-scroll").evaluate("el=>el.scrollTop=el.scrollHeight")
            page.locator('tr[aria-rowindex="1153"]').wait_for()
            assert page.locator("#rows img").count() == 0
            page.get_by_text("How to read decisions").click()
            assert page.get_by_text("ALLOW passed", exact=False).is_visible()
            page.locator("#queries summary").click()
            expression = "tool:write -decision:deny | decision:deny"
            expected = (
                sum(
                    e["tool_name"] == "write" or e["decision"] == "DENY" for e in events
                )
                * 12
            )
            page.locator("#expression").fill(expression)
            page.locator("#runQuery").click()
            assert page.locator("#summary").inner_text().startswith(f"{expected} of ")
            page.locator("#viewName").fill("Review writes")
            page.locator("#saveView").click()
            page.locator("#expression").fill("tool:invalid |")
            page.locator("#runQuery").click()
            assert "Invalid search" in page.locator("#viewMessage").inner_text()
            assert page.locator("#summary").inner_text().startswith(f"{expected} of ")
            page.locator("#clearQuery").click()
            page.locator("#loadView").click()
            assert page.locator("#expression").input_value() == expression
            page.locator("#timeFrom").fill("2025-01-01T12:30")
            page.locator("#runQuery").click()
            page.locator("#linkView").click()
            link = page.locator("#viewUrl").input_value()
            assert (
                "#events?" in link
                and "not-for-export" not in link
                and "b" * 42 not in link
            )
            page.locator("#clearQuery").click()
            page.locator("#queries summary").click()
            page.locator("#searchTool").fill("write")
            page.locator("#applyFilter").click()
            assert "372" in page.locator("#summary").inner_text()
            page.locator("#undoFilter").click()
            page.locator("#event-head button").first.click()
            assert (
                page.locator("#event-head th").first.get_attribute("aria-sort")
                == "ascending"
            )
            page.locator("#event-head button").first.click()
            page.locator("#statusText").filter(has_text="descending").wait_for()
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
            page.locator("#spacing").press("End")
            assert (
                page.evaluate(
                    "getComputedStyle(document.documentElement).getPropertyValue('--space').trim()"
                )
                == "2"
            )
            assert (
                page.evaluate(
                    "JSON.parse(localStorage.getItem('sentinel-view-v1')).density"
                )
                == "dense"
            )
            page.emulate_media(media="print", reduced_motion="reduce")
            assert page.locator("#workspace").is_hidden()
            page.emulate_media(media="screen", reduced_motion="reduce")
            assert (
                page.evaluate("getComputedStyle(document.body).animationName") == "none"
            )
            page.locator("#auditView").click()
            assert "Missing labels: none" in page.locator("#checks").inner_text()
            page.set_viewport_size({"width": 340, "height": 780})
            page.locator("html").evaluate("el=>el.style.fontSize='125%'")
            for mode in ("pseudo", "rtl", "standard"):
                page.locator("#language").select_option(mode)
                if mode == "rtl":
                    assert page.locator("html").get_attribute("dir") == "rtl"
                if mode == "pseudo":
                    assert page.locator("#settings").inner_text().startswith("[")
                assert page.evaluate(
                    "document.documentElement.scrollWidth<=window.innerWidth"
                ), mode
            page.locator("html").evaluate("el=>el.style.fontSize=''")
            assert "Pairs less than" in page.locator("#checks").inner_text()
            page.locator("#reset").click()
            assert page.locator("#density").input_value() == "normal"
            assert page.locator("#rows tr").count() > 0
            page.locator("#live").click()
            page.locator('main[aria-busy="false"]').wait_for()
            page.locator("#themeBtn").select_option("light")
            page.locator('main[aria-busy="false"]').wait_for()
            assert page.locator("html").get_attribute("data-theme") == "light"
            page.locator("#themeBtn").select_option("contrast")
            page.reload()
            page.locator('main[aria-busy="false"]').wait_for()
            assert page.locator("#themeBtn").input_value() == "contrast"
            assert (
                page.locator("body").evaluate(
                    "el => getComputedStyle(el).backgroundColor"
                )
                == "rgb(0, 0, 0)"
            )
            page.locator("#themeBtn").select_option("dark")
            assert page.locator("html").get_attribute("data-theme") == "dark"
            page.route(
                "**/api/events?*",
                lambda route: route.fulfill(json={"events": "bad-response"}),
            )
            page.locator("#refreshBtn").click()
            page.locator("#fresh-inspector").filter(has_text="Unavailable").wait_for(
                state="attached"
            )
            assert "Execution Inspector" in page.locator("#serviceWarning").inner_text()
            page.unroute("**/api/events?*")
            page.route(
                "**/api/overview",
                lambda r: r.fulfill(
                    json={
                        "audit_intact": False,
                        "scan_summary": {"total_servers": 0},
                        "pins_count": 0,
                        "servers": [],
                    }
                ),
            )
            page.locator("#refreshBtn").click()
            page.locator("#serviceWarning").filter(
                has_text="verification failed"
            ).wait_for()
            page.locator('main[aria-busy="false"]').wait_for()
            assert "Unavailable" not in page.locator("#serviceWarning").inner_text()
            page.unroute("**/api/overview")
            page.locator("#refreshBtn").click()
            page.locator("#serviceWarning").wait_for(state="hidden")
            assert "bad-response" not in page.locator("#fresh-inspector").text_content()
            page.locator('main[aria-busy="false"]').wait_for()
            page.goto(link)
            page.reload()
            page.locator("#viewMessage").filter(has_text="Linked filters").wait_for()
            assert page.locator("#expression").input_value() == expression
            assert page.locator("#timeFrom").input_value() == "2025-01-01T12:30"
            assert page.locator("#viewList option").inner_text() == "Review writes"
            page.locator("#deleteView").click()
            assert page.locator("#viewList").is_disabled()
            # Let the reloaded dashboard finish its SQLite-backed HTTP requests.
            page.locator('main[aria-busy="false"]').wait_for()
            page.close()
            assert not errors, errors
        finally:
            if not page.is_closed():
                page.close()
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
    from tools.site_model import manifest_examples

    for index, expected in enumerate(manifest_examples()):
        page.locator("#changeText").set_checked(bool(index & 1))
        page.locator("#changeInput").set_checked(bool(index & 2))
        assert page.locator("#pinRule").inner_text() == expected["rule"]
        assert page.locator("#pinNext code").last.inner_text() == expected["hash"]
        assert page.locator("#pinNext .changed").count() == index.bit_count() + int(
            index != 0
        )
        assert page.locator("#pinStatus").inner_text() == (
            "Denied" if index else "Allowed"
        )
    from tools.site_model import freeze_example
    from sentinel_core.policy import parse_policy

    for index, cases in enumerate(freeze_example()["samples"]):
        page.locator("#freezeSwitch").set_checked(bool(index))
        assert page.locator("#freezeCalls strong").all_text_contents() == [
            r["decision"] for r in cases
        ]
        assert page.locator("#freezeCalls code").all_text_contents() == [
            r["rule"] for r in cases
        ]
    page.locator("#freezeSwitch").uncheck()
    page.locator("#freeze summary").click()
    with page.expect_download() as saving:
        page.locator("#freezeDownload").click()
    raw = saving.value.path().read_text(encoding="utf8")
    assert parse_policy(raw).config.emergency_read_only
    assert json.loads(raw) == freeze_example()["profile"]
    with page.expect_download() as cases_download:
        page.locator("#caseDownload").click()
    from sentinel_core.policy_checks import check_policy
    from sentinel_core.policy_fixtures import parse_cases

    checked = check_policy(
        parse_policy(raw), parse_cases(cases_download.value.path().read_bytes())
    )
    assert checked["ok"] and len(checked["results"]) == 4
    command = page.locator("#checkCommand").inner_text()
    assert saving.value.suggested_filename in command
    assert cases_download.value.suggested_filename in command
    page.locator("#budget").press("Home")
    assert page.locator("#score").inner_text() == "2.2547"
    assert page.locator("#edges li").count() == 7
    page.locator("#budget").press("End")
    assert page.locator("#score").inner_text() == "0.0000"
    assert page.locator("#interventions li").count() == 2
    for i, cmd in enumerate(["pins", "proxy", "lineage", "graph", "audit"]):
        page.locator(f'[data-stage="{i}"]').click()
        assert page.locator("#command").inner_text().startswith("sentinel " + cmd)
    for mode, expected in [
        ("monitor", "sentinel audit-monitor audit.db --save-checkpoint baseline.json\nsentinel audit-monitor audit.db --checkpoint baseline.json --daily"),
        ("desktop", "sentinel-desktop --demo"),
        ("ipv4", "sentinel http-proxy --server-id local --upstream http://127.0.0.1:9000/mcp"),
        ("ipv6", "sentinel http-proxy --server-id local --host ::1 --upstream http://127.0.0.1:9000/mcp"),
        ("cli", "sentinel learn"),
        ("web", "sentinel ui"),
    ]:
        button = page.locator(f'[data-launch="{mode}"]')
        button.press("Enter")
        assert button.get_attribute("aria-pressed") == "true"
        assert page.locator("#install").text_content().splitlines()[2:] == [
            "python -m pip install .",
            *expected.splitlines(),
        ]
        assert page.locator(".launch [aria-pressed=true]").count() == 1
    page.locator('a[href="decisions.html"]').click()
    page.locator("summary").first.click()
    assert page.locator("details[open] b").all_text_contents() == ["78", "18", "4", "0"]
    page.go_back()
    page.locator('a[href="latency.html"]').click()
    assert page.locator(".f1:visible b").nth(1).inner_text() == "300,000"
    page.locator("#v2").check()
    assert page.locator(".f2:visible b").nth(1).inner_text() == "3,000,000"
    assert page.locator(".g1").is_visible()
    page.locator("#goal2").check()
    assert page.locator(".g2 .stats b").all_text_contents() == ["7", "3", "4"]
    assert "Finance" in page.locator(".g2 li").inner_text()
    page.locator("#goal0").check()
    assert page.locator(".g0").is_visible()
    assert page.locator(".p95:visible").count() == 35
    assert page.locator(".p95.l3:visible").count() == 1
    page.locator("#p50").check()
    assert page.locator(".p95:visible").count() == 0
    assert page.locator(".p50:visible").count() == 35
    page.locator("#p99").check()
    assert page.locator(".p99:visible").count() == 35
    page.set_viewport_size({"width": 320, "height": 740})
    assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
    page.go_back()
    page.locator('a[href="alerts.html"]').click()
    assert page.locator("details").count() == 11
    page.locator("#review").check()
    assert page.locator("details:visible").count() == 1
    page.locator("details:visible summary").click()
    assert page.locator("li:visible").count() == 2
    page.locator("#deny").check()
    assert page.locator("details:visible").count() == 10
    page.get_by_text("Launch approval failed").click()
    assert page.get_by_text("Compare the server ID", exact=False).is_visible()
    page.get_by_text("Local server could not start").click()
    assert page.get_by_text("Run proxy --preflight", exact=False).is_visible()
    page.get_by_text("Failure details withheld").click()
    assert page.get_by_text("The upstream reported an error.", exact=False).is_visible()
    page.get_by_text("Upstream timed out").click()
    assert page.get_by_text("Check whether the operation completed", exact=False).is_visible()
    page.get_by_text("Upstream outcome unknown").click()
    assert page.get_by_text("The response could not be delivered.", exact=False).is_visible()
    assert not errors, errors
    page.close()


def report_check(browser, root):
    from cli.desktop import incident_report
    from sentinel_core.trends import fixture

    report = root / "review.html"
    row = fixture()["rows"][0]
    report.write_text(incident_report([row], demo=True), encoding="utf8")
    page = browser.new_page()
    page.goto(report.as_uri())
    page.get_by_label("Impact and root cause").fill("Investigating")
    page.get_by_label("Remediation and owner").fill("Contact duty team")
    page.emulate_media(media="print")
    assert page.locator(".help").is_hidden()
    assert "Contact duty team" in page.locator("body").inner_text()
    assert page.pdf(format="A4").startswith(b"%PDF")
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


def history_check(browser, root):
    from sentinel_core import graph_review, archive_review, trends

    first = graph_review.fixture("node a Tool")
    second = graph_review.fixture("node a Tool\nnode b Credential\nedge a Uses b")
    page = browser.new_page()
    page.set_default_timeout(5000)
    path = root / "timeline.html"
    path.write_text(graph_review.timeline([first, second]), encoding="utf8")
    page.goto(path.as_uri())
    assert page.locator("section:visible strong").count() == 3
    page.locator("input").press("Home")
    assert page.locator("section:visible h2").inner_text() == "Snapshot 1"
    assert page.locator("section:visible strong").count() == 0
    folder = root / "audit"
    archive_review.case_folder(
        {
            "rows": trends.fixture()["rows"][:6],
            "handoff": {"events": [], "questions": []},
            "traces": {},
        },
        folder,
    )
    page.goto((folder / "timeline.html").as_uri())
    page.locator("#list button").filter(has_text="write").first.click()
    assert page.locator("#list tr").count() == 2
    page.locator("#chips button").click()
    assert page.locator("#list tr").count() == 6
    page.close()


def plan_check(browser, root):
    from sentinel_core import planner

    source = planner.example()
    file = root / "plan.html"
    file.write_text(planner.render(source, planner.solve(source)), encoding="utf8")
    page = browser.new_page()
    page.set_default_timeout(5000)
    page.goto(file.as_uri())
    assert page.locator("#map g").count() > 0
    assert page.locator("#plot circle").count() == 5
    assert "Credential" in page.locator("#graph").text_content()
    page.set_viewport_size({"width": 700, "height": 750})
    page.locator("#map").click(position={"x": 160, "y": 30})
    page.wait_for_function("document.getElementById('canvas').scrollLeft>0")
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
        report_check(browser, Path(tmp))
        editor_check(browser, Path(tmp))
        trends_check(browser, Path(tmp))
        history_check(browser, Path(tmp))
        plan_check(browser, Path(tmp))
        dashboard_check(browser, Path(tmp))
        browser.close()
        print("Browser checks passed")
