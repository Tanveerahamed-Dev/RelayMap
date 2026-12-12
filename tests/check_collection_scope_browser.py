"""Chromium acceptance checks for the offline collection scope and comparison."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import sync_playwright


def start(browser, folder, width, height):
    page = browser.new_page(offline=True, viewport={"width": width, "height": height})
    page.set_default_timeout(7000)
    requests = []
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda r: requests.append(r.url))
    target = (folder / "report.html").resolve(strict=True).as_uri()
    page.goto(target)
    return page, requests, errors, target


def select(page, name):
    if page.locator("#mobileMenu").is_visible():
        page.locator("#mobileMenu").click()
    page.locator(f'#views [data-view="{name}"]').click()
    assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")


def exported(page):
    with page.expect_download() as job:
        page.locator("#export").click()
    return list(
        csv.DictReader(io.StringIO(job.value.path().read_text(encoding="utf-8-sig")))
    )


def check(browser, folder, width, height, pair):
    data = json.loads((folder / "snapshot.json").read_bytes())
    scope = data["collection_scope"]
    page, requests, errors, target = start(browser, folder, width, height)
    rows = page.locator("#table tbody tr")
    modal = page.locator("#detail")
    assert rows.count() == 4
    page.locator("#extra").get_by_text("Review scope →", exact=True).click()
    assert page.locator("#title").inner_text() == "Collection scope"
    assert "Selected data parsed" in page.locator("#summary").inner_text()
    assert rows.count() == 6
    assert "31" in page.locator("#metrics").inner_text()
    page.locator("#filter").select_option("excluded")
    gone = exported(page)
    assert {entry["Device"] for entry in gone} == {"lab-01", "floor-03"}
    assert all(entry["After"] == "0" and entry["Run"] == "excluded" for entry in gone)
    rows.get_by_text("floor-03", exact=True).click()
    assert "Excluded before collection" in modal.inner_text()
    assert modal.locator("tbody tr").count() == 9
    assert not modal.get_by_text("Device receipts →", exact=True).count()
    modal.get_by_text("Review filters →", exact=True).click()
    assert scope["sha256"] in modal.inner_text() and "192.0.2.13" in modal.inner_text()
    page.keyboard.press("Escape")
    page.locator("#filter").select_option("reduced")
    assert rows.count() == 3
    page.locator("#query").fill("Border maintenance")
    assert rows.count() == 1
    rows.get_by_text("Inspect →", exact=True).click()
    assert modal.locator("tbody tr").count() == 2
    modal.get_by_text("Device receipts →", exact=True).click()
    assert page.locator("#modalTitle").inner_text() == "border-01"
    page.keyboard.press("Escape")
    page.locator("#scope-tasks").click()
    assert rows.count() == 20
    page.locator("#query").fill("floor-01")
    selected = exported(page)
    assert {row["Dataset"] for row in selected} == {"arp", "mac"}
    assert all(row["Command"] and "Access privacy" in row["Rules"] for row in selected)
    page.locator("#scope-rules").click()
    assert rows.count() == 5
    page.locator("#query").fill("192.0.2.0/24")
    assert rows.count() == 1
    page.locator("#scope-devices").click()
    select(page, "neighbors")
    assert rows.count() == 8
    select(page, "gaps")
    assert rows.count() == 0
    assert requests == [target] and not errors, (requests, errors)
    if pair:
        other = (pair / "report.html").resolve(strict=True).as_uri()
        page.goto(other)
        select(page, "changes")
        page.locator("#filter").select_option("task_excluded")
        assert rows.count() == 6
        rows.first.get_by_text("Compare →", exact=True).click()
        assert "Collection scope" in page.locator("#modalTitle").inner_text()
        assert modal.locator("tbody tr").count() == 1
        page.keyboard.press("Escape")
        page.locator("#filter").select_option("device_excluded")
        assert rows.count() == 2
        select(page, "filters")
        page.locator("#snapshotPicker").select_option("0")
        assert page.locator('#views [data-view="filters"]').count() == 0
        assert rows.count() == 6
        page.locator("#snapshotPicker").select_option("1")
        assert rows.count() == 4
        select(page, "filters")
        assert rows.count() == 6
        assert requests == [target, other]
    assert not errors, errors
    page.close()
    print(
        f"{width}x{height} passed. Four active, 20 omitted selections, five filters, conditional navigation, CSV and {len(requests)} local reports."
    )


def large_check(browser, folder):
    page, requests, errors, target = start(browser, folder, 1460, 960)
    page.set_default_timeout(16000)
    select(page, "filters")
    devices = exported(page)
    assert len(devices) == 4096
    assert sum(d["Selection"] == "excluded" for d in devices) == 3968
    page.locator("#scope-tasks").click()
    table = exported(page)
    assert len(table) == 20352
    page.locator("#query").fill("device-4095")
    assert page.locator("#table tbody tr").count() == 5
    assert requests == [target] and not errors, (requests, errors)
    page.close()
    print(
        "Exported all 4,096 original devices and 20,352 omitted selections. Last-device search passed."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--paired", type=Path)
    parser.add_argument("--large", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        for w, h in ((1510, 1000), (1024, 768), (390, 844)):
            check(browser, args.folder, w, h, args.paired)
        if args.large:
            large_check(browser, args.large)
        browser.close()
