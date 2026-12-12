"""Offline operator checks for identification-demo, in Chromium."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import sync_playwright


def exercise(browser, folder, width, height):
    root = folder.resolve(strict=True)
    snap = json.loads((root / "snapshot.json").read_bytes())
    target = (root / "report.html").as_uri()
    page = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    page.set_default_timeout(6500)
    calls = []
    errors = []
    page.on("request", lambda req: calls.append(req.url))
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.goto(target)
    table = page.locator("#table")
    rows = table.locator("tbody tr")
    detail = page.locator("#detail")

    def select(key):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        page.locator(f'#views [data-view="{key}"]').click()
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    page.locator("#extra").get_by_text("Review profiles →", exact=True).click()
    assert page.locator("#title").inner_text() == "Profile identification"
    assert rows.count() == 9
    assert "14" in page.locator("#metrics").inner_text()
    page.locator("#filter").select_option("withheld")
    assert rows.count() == 1
    with page.expect_download() as event:
        page.locator("#export").click()
    values = list(
        csv.DictReader(io.StringIO(event.value.path().read_text(encoding="utf-8-sig")))
    )
    assert len(values) == 1 and values[0]["Device"] == "mixed-01"
    assert values[0]["Active profile"] == "" and values[0]["Follow-ups"] == "0"
    table.get_by_text("mixed-01", exact=True).click()
    assert "No active branch" in detail.inner_text()
    assert "Cisco NX-OS · line 2" in detail.inner_text()
    assert "Arista EOS · line 11" in detail.inner_text()
    assert detail.locator(".branchList details").count() == 8
    assert "Parsed" in detail.locator(".branchList details").first.inner_text()
    assert "Withheld" in detail.locator(".branchList details").first.inner_text()
    detail.get_by_text("Version evidence →", exact=True).click()
    assert snap["devices"][-1]["results"][0]["sha256"] in detail.inner_text()
    assert "ambiguous_platform" in detail.inner_text()
    page.keyboard.press("Escape")
    page.locator("#filter").select_option("selected")
    assert rows.count() == 8
    for entry in snap["devices"][:-1]:
        table.get_by_text(entry["name"], exact=True).click()
        assert detail.locator(".branchList details").count() == 8
        first = detail.locator(".branchList details").first
        assert "Selected" in first.inner_text()
        first.locator("summary").click()
        expected = [r["command"] for r in entry["results"][1:]]
        assert first.locator("ol code").all_inner_texts() == expected
        assert detail.locator("tbody tr").count() == len(expected)
        detail.get_by_text("Inspect →", exact=True).first.click()
        assert entry["results"][1]["sha256"] in detail.inner_text()
        page.keyboard.press("Escape")
    select("gaps")
    assert rows.count() == 1 and "mixed-01" in table.inner_text()
    select("identification")
    assert rows.count() == 9 and not errors, errors
    assert calls == [target], calls
    page.close()
    print(
        f"{width}x{height} passed. Eight branch decisions, two conflicting headings, command order, CSV and hashes."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        for width, height in ((1460, 1010), (1024, 768), (390, 844)):
            exercise(browser, args.folder, width, height)
        browser.close()
