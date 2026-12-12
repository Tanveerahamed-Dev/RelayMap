"""Offline user journeys using the packaged wireless demonstration."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import sync_playwright


def exercise(browser, folder, width, height):
    root = folder.resolve(strict=True)
    document = (root / "report.html").as_uri()
    snapshot = json.loads((root / "snapshot.json").read_bytes())
    page = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    page.set_default_timeout(6000)
    errors = []
    requests = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda req: requests.append(req.url))
    page.goto(document)

    def choose(view):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        item = page.locator(f'#views [data-view="{view}"]')
        item.click()
        assert item.get_attribute("aria-pressed") == "true"
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    rows = page.locator("#table tbody tr")
    table = page.locator("#table")
    panel = page.locator("#detail")

    def wireless(key, count):
        item = page.locator(f'#wifiBar [data-wifi="{key}"]')
        item.click()
        assert item.get_attribute("aria-pressed") == "true"
        assert rows.count() == count
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), key

    def inspect(name, key, row):
        source = next(d for d in snapshot["devices"] if d["name"] == name)
        result = next(r for r in source["results"] if r["dataset"] == key)
        text = panel.inner_text()
        assert result["sha256"] in text
        assert result["command"] in text
        assert f"Row {row} of {len(result['rows'])}" in text
        assert panel.locator("tbody tr").count() == 1
        page.keyboard.press("Escape")

    assert page.locator("#snapshotId").inner_text() == snapshot["id"]
    assert "Cisco AireOS" in table.inner_text()
    assert "HP ProCurve" in table.inner_text()
    page.get_by_text("Explore wireless →", exact=True).click()
    assert page.locator("#title").inner_text() == "Wireless inventory"
    assert "All requests parsed" in page.locator("#summary").inner_text()
    assert "3 with image evidence" in page.locator("#metrics").inner_text()
    wireless("access_points", 4)
    page.locator("#filter").select_option("unmatched")
    assert rows.count() == 1 and "garden-04" in table.inner_text()
    with page.expect_download() as download:
        page.locator("#export").click()
    data = list(
        csv.reader(io.StringIO(download.value.path().read_text(encoding="utf-8-sig")))
    )
    assert len(data) == 2 and data[1][0] == "garden-04" and data[1][4] == ""
    page.locator("#filter").select_option("")
    page.locator("#query").fill("theatre")
    assert rows.count() == 1
    table.get_by_text("theatre-03", exact=True).click()
    assert "Matched 3 observations" in panel.inner_text()
    assert panel.locator("tbody tr").count() == 3
    panel.get_by_text("Image · row 3 →", exact=True).click()
    inspect("campus-air", "ap_images", 3)
    table.get_by_text("AP row →", exact=True).click()
    inspect("campus-air", "access_points", 3)
    wireless("wlans", 3)
    assert "visitor_net" in table.inner_text() and "171" in table.inner_text()
    table.get_by_text("staff_net", exact=True).click()
    inspect("campus-air", "interfaces", 2)
    wireless("controllers", 1)
    table.get_by_text("Details →", exact=True).click()
    assert "STANDBY HOT" in panel.inner_text()
    assert "AP maximum" in panel.inner_text()
    panel.get_by_text("System · row 1 →", exact=True).click()
    inspect("campus-air", "system", 1)
    wireless("ports", 7)
    rows.nth(3).get_by_text("Counters →", exact=True).click()
    inspect("campus-air", "port_counters", 4)
    wireless("wired", 8)
    page.locator("#filter").select_option("ip_and_mac")
    assert rows.count() == 3
    rows.first.get_by_text("Inspect →", exact=True).click()
    inspect("access-east", "arp", 1)
    wireless("images", 4)
    assert "annex-05" in table.inner_text()
    wireless("review", 4)
    assert "No rate or current fault" in table.inner_text()
    choose("endpoint")
    page.locator("#endpointQuery").fill("020000-000033")
    page.get_by_text("Find observations", exact=True).click()
    assert page.locator("#count").inner_text() == "3 observations"
    assert "gi2" in table.inner_text()
    choose("search")
    page.locator("#query").fill("020000-000033")
    assert rows.count() == 4
    assert "mac_address = 02:00:00:00:00:33" in rows.first.inner_text()
    rows.first.get_by_text("Inspect row →", exact=True).click()
    assert "theatre-03" in panel.inner_text()
    inspect("campus-air", "access_points", 3)
    choose("inventory")
    assert not page.locator("#wifiBar").is_visible()
    choose("wireless")
    wireless("access_points", 4)
    assert not errors, errors
    assert requests == [document], requests
    page.close()
    print(
        f"{width}x{height} passed. 7 wireless tables, row digests, address search, CSV and offline-only requests."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        for width, height in ((1440, 985), (1024, 768), (390, 844)):
            exercise(browser, args.folder, width, height)
        browser.close()
