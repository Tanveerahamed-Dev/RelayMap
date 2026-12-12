"""Check VLAN query receipts, links, CSV and navigation entirely offline."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import sync_playwright


def exercise(browser, folder, viewport, pair=None):
    root = folder.resolve(strict=True)
    sample = json.loads((root / "snapshot.json").read_bytes())
    report = (root / "report.html").as_uri()
    page = browser.new_page(viewport=viewport, offline=True)
    page.set_default_timeout(7000)
    errors = []
    requests = []
    page.on("request", lambda req: requests.append(req.url))
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on(
        "console", lambda msg: errors.append(msg.text) if msg.type == "error" else None
    )
    page.goto(report)
    table = page.locator("#table")
    rows = table.locator("tbody tr")
    detail = page.locator("#detail")

    def source(name, key):
        device = next(d for d in sample["devices"] if d["name"] == name)
        return next(r for r in device["results"] if r["dataset"] == key)

    def select(key):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        page.locator(f'#views [data-view="{key}"]').click()
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def export():
        with page.expect_download() as event:
            page.locator("#export").click()
        return list(
            csv.DictReader(
                io.StringIO(event.value.path().read_text(encoding="utf-8-sig"))
            )
        )

    page.locator("#extra").get_by_text("Review VLAN queries →", exact=True).click()
    assert page.locator("#title").inner_text() == "VLAN queries" and rows.count() == 6
    assert page.locator("#metrics").inner_text().count("8 STP rows") == 1
    page.locator("#filter").select_option("withheld")
    assert rows.count() == 2
    skipped = export()
    assert [r["VLAN"] for r in skipped] == ["1002", "30"]
    assert all(not row["SHA-256"] and row["Delivery"] == "not_sent" for row in skipped)
    assert skipped[0]["VLAN list SHA-256"] == source("core-01", "vlans")["sha256"]
    assert (skipped[0]["Source row"], skipped[1]["Source row"]) == ("4", "")
    rows.first.get_by_text("Inspect →", exact=True).click()
    assert "act/unsup" in detail.inner_text()
    assert "Active state unconfirmed" in detail.inner_text()
    assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
    detail.get_by_text("core-01 · VLANs · row 4", exact=True).click()
    assert "Row 4 of 4" in detail.inner_text()
    assert source("core-01", "vlans")["sha256"] in detail.inner_text()
    page.keyboard.press("Escape")
    rows.last.get_by_text("Inspect →", exact=True).click()
    assert "VLAN absent from list" in detail.inner_text()
    detail.get_by_text("Inspect receipt →", exact=True).click()
    assert "vlan_not_observed" in detail.inner_text()
    page.keyboard.press("Escape")
    page.locator("#filter").select_option("parsed")
    assert rows.count() == 4
    page.locator("#query").fill("leaf-02")
    assert rows.count() == 2
    active = export()
    assert [r["VLAN"] for r in active] == ["10", "20"]
    assert all(
        row["SHA-256"] == source("leaf-02", "stp." + row["VLAN"])["sha256"]
        for row in active
    )
    rows.first.get_by_text("Inspect →", exact=True).click()
    assert source("leaf-02", "stp.10")["sha256"] in detail.inner_text()
    assert source("leaf-02", "vlans")["sha256"] in detail.inner_text()
    detail.get_by_text("Review VLAN 10 links →", exact=True).click()
    step = page.locator("#vlanTrace .vlanStep")
    assert step.inner_text() == "Eth1/1 → Gi1/0/1"
    step.click()
    assert source("core-01", "stp.10")["sha256"] in detail.inner_text()
    assert "Header port ID" in detail.inner_text() and "177" in detail.inner_text()
    page.keyboard.press("Escape")
    page.locator("#vlanSelect").select_option("20")
    assert step.inner_text() == "Eth1/2 → Gi1/0/2"
    assert rows.count() == 2
    page.locator("#vlanSelect").select_option("1")
    assert "Insufficient evidence" in page.locator("#vlanTrace").inner_text()
    select("gaps")
    assert rows.count() == 2
    select("vlanQueries")
    assert rows.count() == 6 and not errors, errors
    assert requests == [report], requests
    if pair:
        target = (pair.resolve(strict=True) / "report.html").as_uri()
        page.goto(target)
        select("vlanQueries")
        assert rows.count() == 6
        page.locator("#snapshotPicker").select_option("0")
        assert page.locator('#views [data-view="vlanQueries"]').count() == 0
        assert page.locator("#title").inner_text() == "Network inventory"
        select("switching")
        assert rows.count() == 5
        page.locator("#snapshotPicker").select_option("1")
        assert rows.count() == 2
        assert page.locator('#views [data-view="vlanQueries"]').count() == 1
        select("vlanQueries")
        assert rows.count() == 6
        assert requests == [report, target], requests
    assert not errors, errors
    page.close()
    print(
        f"{viewport['width']}x{viewport['height']} passed. Six selections, two withheld, original rows, CSV, both VLANs and {len(requests)} local reports."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--paired", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        for w, h in ((1600, 970), (1024, 768), (390, 844)):
            exercise(browser, args.folder, {"width": w, "height": h}, args.paired)
        browser.close()
