"""Chromium acceptance of the paired, offline change lab on desktop and mobile."""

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


def exercise(browser, folder, width, height):
    folder = folder.resolve(strict=True)
    target = (folder / "report.html").as_uri()
    receipt = json.loads((folder / "workspace.json").read_text("utf-8"))
    page = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    page.set_default_timeout(6500)
    errors, requests = [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda req: requests.append(req.url))
    page.goto(target)

    def select(view):
        if width <= 900:
            page.locator("#mobileMenu").click()
            assert page.locator("#mobileMenu").get_attribute("aria-expanded") == "true"
        page.locator(f'#views [data-view="{view}"]').click()
        assert page.locator(f'#views [data-view="{view}"]').get_attribute("aria-pressed") == "true"
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), view

    assert page.locator("#snapshotId").inner_text() == receipt["current"]["id"]
    check_device_views(page)
    page.locator("#table").get_by_text("border-01", exact=True).first.click()
    proof = page.locator("#discoveryProof")
    proof.wait_for()
    assert "Round 2" in proof.inner_text() and "core-01" in proof.inner_text()
    proof.get_by_role("button").first.click()
    assert page.locator("#modalTitle").inner_text() == "core-01"
    assert page.locator("#detail tbody tr").count() == 1
    page.keyboard.press("Escape")
    for key, expected in {"inventory": 6, "rounds": 6, "connections": 6, "gaps": 2, "interfaces": 32,
                          "addresses": 8, "components": 6, "peers": 4, "neighbors": 9,
                          "review": 3, "checks": 6, "changes": 51, "search": 97}.items():
        select(key)
        assert page.locator("#count").inner_text() == f"{expected} results", key
    page.get_by_text("Next", exact=True).click()
    assert page.locator("#table tbody tr").count() == 40
    page.get_by_text("Next", exact=True).click()
    assert page.locator("#table tbody tr").count() == 17

    select("tables")
    page.locator("#filter").select_option("bgp")
    assert page.locator("#table tbody tr").count() == 2
    assert "Idle" in page.locator("#table").inner_text()
    page.locator("#query").fill("Active")
    assert page.locator("#table tbody tr").count() == 1
    with page.expect_download() as event:
        page.locator("#export").click()
    data = event.value.path().read_text("utf-8-sig")
    rows = list(csv.reader(io.StringIO(data)))
    assert len(rows) == 2 and "border-01" in rows[1] and "Active" in rows[1]
    assert page.evaluate("csvCell('  =1+1')") == '"\'  =1+1"'

    select("changes")
    page.locator("#filter").select_option("rows_changed")
    assert page.locator("#table tbody tr").count() == receipt["changes"]["rows_changed"]
    page.locator("#table").get_by_text("Compare", exact=False).first.click()
    assert page.locator("#detail table").count() == 2
    page.get_by_text("View before", exact=True).click()
    assert "Before" in page.locator("#identity").inner_text()
    page.locator("#rawProof > summary").click()
    raw = page.locator("#rawProof input")
    raw.set_input_files(folder / "after/raw/0-bgp.bin")
    page.locator("#rawProof").get_by_text("SHA-256 mismatch", exact=False).wait_for()
    assert not page.locator(".rawDisplay").is_visible()
    raw.set_input_files(folder / "before/raw/0-bgp.bin")
    page.locator(".rawDisplay").wait_for()
    assert "BGP router identifier" in page.locator(".rawDisplay").inner_text()
    assert "SHA-256 verified" in page.locator("#rawProof").inner_text()
    page.keyboard.press("Escape")
    page.locator("#filter").select_option("coverage_lost")
    assert page.locator("#table tbody tr").count() == 2
    page.locator("#table").get_by_text("Compare", exact=False).first.click()
    assert "No comparable rows" in page.locator("#detail").inner_text()
    page.keyboard.press("Escape")

    select("checks")
    for status, count in receipt["checks"].items():
        page.locator("#filter").select_option(status)
        assert page.locator("#table tbody tr").count() == count

    select("topology")
    assert page.locator(".segment").count() == 5
    page.get_by_text("All devices", exact=True).click()
    assert page.locator(".mapScroll g").count() == 6
    assert page.locator('.mapScroll path[stroke-dasharray="6 5"]').count() == 1
    page.get_by_text("Fit", exact=True).click()
    page.locator(".mapScroll g").first.focus()
    page.keyboard.press("Enter")
    assert page.locator(".segment").count() == 5

    for index in (0, 1):
        page.locator("#snapshotPicker").select_option(str(index))
        assert page.locator("#snapshotId").inner_text() == receipt["baseline" if not index else "current"]["id"]
        select("path")
        page.locator("#pathStart").select_option("floor-02")
        page.locator("#pathEnd").select_option("lab-01")
        page.get_by_text("Find path", exact=True).click()
        if index == 0:
            assert page.locator(".hop").count() == 2
        else:
            assert "No observed chain" in page.locator("#table").inner_text()
            page.locator("#includeSingle").check()
            page.get_by_text("Find path", exact=True).click()
            assert page.locator(".hop").count() == 2
            assert "One end" in page.locator("#table").inner_text()
        page.get_by_text("Route lookup", exact=True).click()
        page.locator("#pathStart").select_option("border-01")
        page.locator("#pathIP").fill("198.51.100.55")
        page.locator("#pathIP").press("Enter")
        result = page.locator("#table").inner_text()
        if index == 0:
            assert "Connected route" in result and page.locator(".hop").count() == 2
            page.get_by_text("Routing row", exact=False).first.click()
            assert "198.51.100.0" in page.locator("#detail").inner_text()
            page.keyboard.press("Escape")
        else:
            assert "No matching captured route" in result and page.locator(".hop").count() == 0
        select("endpoint")
        page.locator("#endpointQuery").fill("198.51.100.55")
        page.locator("#endpointQuery").press("Enter")
        tables = page.locator("#table section")
        assert tables.count() == 3
        assert ("floor-01" if index == 0 else "floor-02") in tables.nth(1).inner_text()
        assert "Partial endpoint evidence" in page.locator("#table").inner_text()
    page.keyboard.press("Control+k")
    assert page.locator("#query").evaluate("el => el === document.activeElement")
    page.locator("#query").fill("0200-0000-0055")
    assert page.locator("#table tbody tr").count() == 3
    page.locator("#details").click()
    assert receipt["current"]["id"] in page.locator("#detail").inner_text()
    page.keyboard.press("Escape")
    assert not errors, errors
    assert requests == [target], requests
    page.close()
    print(f"{width} by {height} passed all 17 views. One local document request.")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions must be enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium", type=Path)
    args = parser.parse_args()
    with sync_playwright() as api:
        browser = api.chromium.launch(executable_path=args.chromium, headless=True)
        try:
            for size in [(1420, 915), (1024, 768), (390, 844)]:
                exercise(browser, args.folder, *size)
        finally:
            browser.close()
