"""Count evidence, thresholds, held requests and prior plan differences. Offline only."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, options, width, height):
    page = browser.new_page(offline=True, viewport={"width": width, "height": height})
    page.set_default_timeout(6500)
    errors = []
    requests = []
    visited = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda r: requests.append(r.url))
    panel = page.locator("#capPane")
    table = page.locator("#table")
    body = page.locator("#detail")
    rows = table.locator("tbody tr")
    pick = page.locator("#capPick")

    def visible():
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def open_local(folder):
        uri = (folder / "report.html").resolve(strict=True).as_uri()
        visited.append(uri)
        page.goto(uri)
        visible()

    def view(key):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        page.locator(f'#views [data-view="{key}"]').click()
        visible()

    def close():
        page.locator("#close").click()
        expect(page.locator("#inspector")).not_to_be_visible()

    def download():
        with page.expect_download() as request:
            page.locator("#export").click()
        return list(
            csv.DictReader(io.StringIO(request.value.path().read_text("utf-8-sig")))
        )

    open_local(options.folder)
    page.locator("#extra").get_by_text("Route limits →", exact=True).click()
    model = json.loads((options.folder / "snapshot.json").read_bytes())
    red = next(
        r for r in model["devices"][0]["results"] if r["dataset"] == "route_summary.RED"
    )
    expect(rows).to_have_count(6)
    expect(pick).to_have_value("1")
    expect(panel).to_contain_text("80,001")
    expect(panel).to_contain_text("40,001 above limit")
    expect(panel).to_contain_text("Not sent")
    expect(panel.locator("progress").first).not_to_be_visible()
    expect(panel.locator("progress").last).to_be_visible()
    panel.get_by_text("Open evidence →", exact=True).click()
    expect(body).to_contain_text(red["sha256"])
    expect(body).not_to_contain_text("Route SHA-256")
    body.get_by_text("Inspect summary →", exact=True).click()
    expect(body).to_contain_text("route_summary.RED")
    body.locator("#rawProof summary").click()
    body.locator("#rawProof input").set_input_files(
        options.folder / "raw/0-route_summary.RED.bin"
    )
    expect(body).to_contain_text("SHA-256 verified")
    close()
    pick.select_option("0")
    expect(panel).to_contain_text("Within limits")
    expect(panel.get_by_text("At limit · 2", exact=True)).to_have_count(2)
    panel.get_by_text("Open evidence →", exact=True).click()
    expect(body).to_contain_text("Route SHA-256")
    body.get_by_text("VRF inventory →", exact=True).click()
    expect(body).to_contain_text("vrfs")
    close()
    pick.select_option("2")
    expect(panel).to_contain_text("VRF not observed")
    panel.get_by_text("Open evidence →", exact=True).click()
    expect(body).not_to_contain_text("Summary SHA-256")
    body.get_by_text("Inspect table request →", exact=True).click()
    expect(body).to_contain_text("Skipped")
    assert not body.locator("#rawProof").count()
    close()
    pick.select_option("3")
    expect(panel).to_contain_text("Missing BGP count")
    expect(panel).to_contain_text("Evidence required")
    pick.select_option("5")
    expect(panel).to_contain_text("Routes + backups")
    expect(panel).to_contain_text("Above total limit")
    page.locator("#filter").select_option("withheld")
    expect(rows).to_have_count(4)
    evidence = download()
    assert [r["Reason"] for r in evidence] == [
        "Above BGP limit",
        "VRF not observed",
        "Missing BGP count",
        "Above total limit",
    ]
    assert evidence[0]["Summary SHA-256"] == red["sha256"]
    assert evidence[0]["BGP"] == "80001" and evidence[0]["BGP limit"] == "40000"
    assert not evidence[1]["Summary SHA-256"] and not evidence[2]["BGP"]
    page.locator("#query").fill("spine-01")
    expect(rows).to_have_count(1)
    page.locator("#filter").select_option("accepted")
    expect(rows).to_have_count(1)
    table.get_by_text("Inspect →", exact=True).click()
    expect(body).to_contain_text("Best + backup paths")
    close()
    view("gaps")
    expect(rows).to_have_count(5)
    expect(panel).not_to_be_visible()
    view("routing")
    expect(rows).to_have_count(6)
    if options.paired:
        open_local(options.paired)
        view("routeLimits")
        expect(rows).to_have_count(6)
        page.locator("#snapshotPicker").select_option("0")
        expect(pick).to_have_value("0")
        expect(panel).to_contain_text("1 above limit")
        page.locator("#snapshotPicker").select_option("1")
        pick.select_option("0")
        expect(panel).to_contain_text("Within limits")
        view("changes")
        expect(page.locator("#hint")).to_contain_text("Route limits changed")
    if options.mixed:
        open_local(options.mixed)
        view("routeLimits")
        page.locator("#snapshotPicker").select_option("0")
        expect(panel).not_to_be_visible()
        assert not page.locator('#views [data-view="routeLimits"]').count()
        view("catalyst")
        expect(page.locator("#cc-links")).to_be_visible()
        page.locator("#snapshotPicker").select_option("1")
        view("routeLimits")
        expect(rows).to_have_count(6)
    visible()
    assert requests == visited and not errors, (requests, visited, errors)
    page.close()
    print(
        f"{width}x{height} passed. {len(visited)} local reports. Equality, missing counts, withheld reads, raw hash, units, CSV, policy changes and controller switching."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--paired", type=Path)
    parser.add_argument("--mixed", type=Path)
    parser.add_argument("--chromium")
    opts = parser.parse_args()
    with sync_playwright() as api:
        browser = api.chromium.launch(executable_path=opts.chromium)
        for size in ((1540, 1080), (1024, 768), (390, 844)):
            exercise(browser, opts, *size)
        browser.close()
