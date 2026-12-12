"""Offline acceptance for lab --site-limits --refresh in Chromium."""

import argparse
import csv
import io
import json
from itertools import pairwise
from pathlib import Path

from playwright.sync_api import sync_playwright


def exercise(browser, folder, width, height):
    folder = folder.resolve(strict=True)
    target = (folder / "report.html").as_uri()
    before, after = [
        json.loads((folder / q / "snapshot.json").read_bytes())
        for q in ("before", "after")
    ]
    page = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    page.set_default_timeout(7000)
    errors = []
    requests = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda req: requests.append(req.url))
    page.goto(target)
    table = page.locator("#table")
    rows = table.locator("tbody tr")
    detail = page.locator("#detail")
    metrics = page.locator("#metrics")

    def select(key):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        item = page.locator(f'#views [data-view="{key}"]')
        item.click()
        assert item.get_attribute("aria-pressed") == "true"
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def export():
        with page.expect_download() as download:
            page.locator("#export").click()
        return list(
            csv.DictReader(
                io.StringIO(download.value.path().read_text(encoding="utf-8-sig"))
            )
        )

    def switch(index):
        page.locator("#snapshotPicker").select_option(str(index))
        assert page.locator("#snapshotId").inner_text() == (before, after)[index]["id"]

    assert page.locator("#snapshotId").inner_text() == after["id"]
    page.locator("#extra").get_by_text("Session limits →", exact=True).click()
    assert "Session limits" in page.title()
    assert rows.count() == 6 and table.locator("svg.slotChart").count() == 2
    assert table.inner_text().count("Retained") == 4
    table.get_by_text("floor-02", exact=True).click()
    assert "used no slot" in detail.inner_text()
    page.keyboard.press("Escape")
    page.get_by_text("Sites and accounts", exact=True).click()
    assert rows.count() == 3
    access = rows.filter(has_text="Access")
    assert access.locator("td").all_inner_texts()[2:4] == ["0", "1"]
    table.get_by_text("Access", exact=True).click()
    assert rows.count() == 3 and table.locator("svg.slotChart").count() == 0
    values = export()
    assert all(not r["Start (us)"] and r["Work"] == "retained" for r in values)
    switch(0)
    assert table.locator("svg.slotChart").count() == 6
    assert "3 / 4" in metrics.inner_text()
    table.get_by_text("border-01", exact=True).click()
    assert "Discovery round" in detail.inner_text()
    assert "Overlapping reservations" in detail.inner_text()
    detail.get_by_text("Inspect session evidence →", exact=True).click()
    assert "Session evidence" in detail.inner_text()
    page.keyboard.press("Escape")
    page.get_by_text("Sites and accounts", exact=True).click()
    groups = {r["Group"]: r for r in export()}
    for group, count in (("Access", "1"), ("Backbone", "2"), ("default", "3")):
        assert groups[group]["Peak"] == groups[group]["Limit"] == count
    table.get_by_text("Access", exact=True).click()
    data = export()
    assert len(data) == 3
    intervals = []
    for r in data:
        assert r["Round"] == "2" and r["Site"] == "Access"
        pos = int(r["Admission event"]) - 1
        idx = next(
            i for i, d in enumerate(before["devices"]) if d["name"] == r["Device"]
        )
        assert before["schedule"][pos] == ["start", idx, int(r["Start (us)"])]
        assert int(r["Finish (us)"]) - int(r["Start (us)"]) == int(r["Held (us)"])
        intervals.append((int(r["Start (us)"]), int(r["Finish (us)"])))
    assert all(right[0] >= left[1] for left, right in pairwise(intervals))

    select("connections")
    page.locator("#timingTools").get_by_text("Command timings", exact=True).click()
    assert "51 / 51" in metrics.inner_text()
    timings = export()
    assert len(timings) == 51
    for d in before["devices"]:
        for r in d["results"]:
            (entry,) = [
                item
                for item in timings
                if (item["Device"], item["Dataset"]) == (d["name"], r["dataset"])
            ]
            source = r["processing"]
            assert int(entry["Body (B)"]) == source["body_bytes"]
            assert int(entry["Parse (µs)"]) == source["parse_us"]
            assert int(entry["Read (ms)"]) == r["elapsed_ms"]
    rows.first.get_by_text("Inspect", exact=True).click()
    assert before["devices"][0]["results"][0]["sha256"] in detail.inner_text()
    assert "Save and hash" in page.locator("#processTime").inner_text()
    page.keyboard.press("Escape")
    switch(1)
    assert (
        "19 / 19" in metrics.inner_text()
        and "32 earlier selections excluded" in metrics.inner_text()
    )
    page.locator("#query").fill("retained")
    assert len(export()) == 32
    page.locator("#timingTools").get_by_text("Sessions", exact=True).click()
    assert rows.count() == 6
    assert "Session outcomes" in page.locator("#tableTitle").inner_text()
    select("schedule")
    assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
    assert not errors, errors
    assert requests == [target], requests
    page.close()
    print(
        f"{width}x{height} passed. Slot and acquisition records, site filtering, overlaps, CSV and prior evidence."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        for width, height in ((1440, 945), (1024, 768), (390, 844)):
            exercise(browser, args.folder, width, height)
        browser.close()
