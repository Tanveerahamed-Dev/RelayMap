"""Offline browser acceptance for the selective change lab. Run lab --refresh first."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import sync_playwright

if __package__:
    from .browser_views import check_device_views
else:
    from browser_views import check_device_views


def exercise(browser, root, width, height):
    folder = root.resolve(strict=True)
    target = (folder / "report.html").as_uri()
    receipt = json.loads((folder / "workspace.json").read_bytes())
    page = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    page.set_default_timeout(5500)
    errors = []
    requests = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda req: requests.append(req.url))
    page.goto(target)

    def select(view):
        if width <= 900:
            page.locator("#mobileMenu").click()
        item = page.locator(f'#views [data-view="{view}"]')
        item.click()
        assert item.get_attribute("aria-pressed") == "true"
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), view

    def csv_rows():
        with page.expect_download() as saved:
            page.locator("#export").click()
        return list(csv.reader(io.StringIO(saved.value.path().read_text("utf-8-sig"))))

    assert page.locator("#snapshotId").inner_text() == receipt["current"]["id"]
    check_device_views(page, "freshness")
    assert page.locator("#summary").inner_text() == "Mixed collection times"
    assert "2 selected" in page.locator("#ageNotice").inner_text()
    assert "4 retained" in page.locator("#ageNotice").inner_text()
    assert "19 / 19" in page.locator("#metrics").inner_text()
    for item in page.locator("#views button").all():
        select(item.get_attribute("data-view"))
    select("freshness")
    table = page.locator("#table")
    page.locator("#filter").select_option("retained")
    assert table.locator("tbody tr").count() == 4
    records = csv_rows()
    assert len(records) == 5 and records[0][1] == "Basis"
    assert all(row[1] == "retained" for row in records[1:])
    table.get_by_text("Details", exact=False).first.click()
    assert receipt["baseline"]["sha256"] in page.locator("#detail").inner_text()
    assert "Earlier transaction" in page.locator("#detail").inner_text()
    page.locator("#detail").get_by_text("Inspect evidence", exact=False).click()
    assert "Retained" in page.locator("#ageProof").inner_text()
    page.keyboard.press("Escape")
    select("changes")
    page.locator("#filter").select_option("not_refreshed")
    assert page.locator("#count").inner_text() == "32 results"
    table.get_by_text("Compare", exact=False).first.click()
    assert "No new comparison" in page.locator("#detail").inner_text()
    page.locator("#detail").get_by_text("View retained table", exact=False).click()
    assert "Retained" in page.locator("#ageProof").inner_text()
    page.locator("#rawProof").wait_for()
    page.keyboard.press("Escape")
    page.locator("#filter").select_option("rows_changed")
    assert table.locator("tbody tr").count() == 4
    table.get_by_text("Compare", exact=False).first.click()
    page.get_by_text("View after", exact=True).click()
    assert "Selected" in page.locator("#ageProof").inner_text()
    page.keyboard.press("Escape")
    select("checks")
    page.locator("#filter").select_option("unknown")
    assert table.locator("tbody tr").count() == 5
    assert "Not refreshed" in table.inner_text()
    for key in ("search", "tables", "interfaces", "addresses", "connections"):
        select(key)
        data = csv_rows()
        assert data[0][1] == "Basis", key
        assert len(data) > 1 and all(
            r[1] in ("selected", "retained") for r in data[1:]
        ), key
        if key in ("interfaces", "connections", "search"):
            assert {r[1] for r in data[1:]} == {"selected", "retained"}, key
    page.locator("#snapshotPicker").select_option("0")
    check_device_views(page)
    assert not page.locator("#ageNotice").is_visible()
    assert "Mixed collection times" not in page.locator("#summary").inner_text()
    page.locator("#snapshotPicker").select_option("1")
    check_device_views(page, "freshness")
    assert not errors, errors
    assert requests == [target], requests
    page.close()
    print(
        f"{width} x {height} passed. Parent digest, selected and retained rows, CSV age, conditional checks and report switch."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        for width, height in ((1440, 960), (1024, 768), (390, 844)):
            exercise(browser, args.folder, width, height)
        browser.close()
