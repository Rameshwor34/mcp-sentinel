"""Optional headless checks. Use an installed Edge or Chrome with Playwright."""
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from sentinel_core import workbench


def editor_check(browser,root):
    source=root/"example.json"
    source.write_text(json.dumps(workbench.template()))
    file=root/"editor.html"
    file.write_text(workbench.editor(source),encoding="utf8")
    page=browser.new_page()
    page.goto(file.as_uri())
    page.locator("#draft").fill('{"rules":[]}')
    page.reload()
    assert page.locator("#draft").input_value()=='{"rules":[]}'
    page.get_by_text("Format JSON").click()
    assert "\n" in page.locator("#draft").input_value()
    page.locator("#field").fill("args.amount")
    page.get_by_text("Insert quoted field").click()
    assert "args.amount" in page.locator("#draft").input_value()
    with page.expect_download() as download:
        page.get_by_text("Download draft").click()
    assert "args.amount" in download.value.path().read_text()
    page.close()


if __name__=="__main__":
    with TemporaryDirectory() as tmp,sync_playwright() as pw:
        browser=pw.chromium.launch(channel=os.environ.get("BROWSER_CHANNEL","msedge"),headless=True)
        editor_check(browser,Path(tmp))
        browser.close()
        print("Browser checks passed")
