"""Offline XR scenario including a most-specific route with only a backup."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, options, width, height):
    snapshot = json.loads((options.folder / "snapshot.json").read_bytes())
    red = next(
        r for r in snapshot["devices"][0]["results"] if r["dataset"] == "routes.red"
    )
    bgp = next(
        r
        for r in snapshot["devices"][0]["results"]
        if r["dataset"] == "bgp_vrf_summary"
    )
    page = browser.new_page(offline=True, viewport={"width": width, "height": height})
    page.set_default_timeout(6500)
    errors, requests, expected = [], [], []
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda r: requests.append(r.url))
    table = page.locator("#table")
    rows = table.locator("tbody tr")
    panel = page.locator("#detail")
    pane = page.locator("#xrPane")
    cards = page.locator(".xrScope")

    def no_overflow():
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

    def local(directory):
        url = (directory / "report.html").resolve(strict=True).as_uri()
        expected.append(url)
        page.goto(url)
        no_overflow()

    def tab(key):
        page.locator("#xr-" + key).click()
        expect(page.locator("#xr-" + key)).to_have_attribute("aria-pressed", "true")
        no_overflow()

    def view(key):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        page.locator(f'#views [data-view="{key}"]').click()
        no_overflow()

    def leave():
        page.locator("#close").click()
        expect(page.locator("#inspector")).not_to_be_visible()

    def export():
        with page.expect_download() as file:
            page.locator("#export").click()
        return list(
            csv.DictReader(io.StringIO(file.value.path().read_text("utf-8-sig")))
        )

    def lookup():
        tab("routes")
        page.locator("#xrDestination").fill("203.0.113.77")
        page.locator("#xrDestination").press("Enter")
        expect(cards).to_have_count(3)
        no_overflow()

    local(options.folder)
    page.locator("#extra").get_by_text("Inspect IOS XR →", exact=True).click()
    expect(page.locator("#title")).to_have_text("IOS XR")
    expect(page.locator("#xrTarget")).to_have_value("held-01")
    expect(rows).to_have_count(8)
    expect(pane.locator(".xrChoice")).to_have_count(3)
    expect(pane).to_contain_text("Not scheduled")
    pane.locator('[data-reason="backup_path"]').click()
    expect(panel).to_contain_text("Backup next hop")
    expect(panel).to_contain_text(red["sha256"])
    expect(panel.get_by_text("VRF row 1 →", exact=True)).to_be_visible()
    panel.get_by_text("Inspect source →", exact=True).click()
    expect(panel).to_contain_text("Fast reroute backups")
    expect(panel).to_contain_text("Original row positions 2")
    expect(panel.locator("#routingEvidence")).to_be_visible()
    panel.locator("#rawProof summary").click()
    panel.locator("#rawProof input").set_input_files(
        options.folder / "raw/0-routes.red.bin"
    )
    expect(panel).to_contain_text("SHA-256 verified")
    leave()
    page.locator("#xrTarget").select_option("edge-01")
    expect(pane).to_contain_text("Round 2")
    pane.locator(".xrChoice").first.click()
    expect(panel).to_contain_text(bgp["sha256"])
    expect(panel).to_contain_text("Position in peer list")
    leave()
    page.locator("#query").fill("held-01")
    expect(rows).to_have_count(3)
    records = export()
    assert {v["Outcome"] for v in records} == {
        "backup_path",
        "different_selection",
        "no_prefix_count",
    }
    lookup()
    expect(cards.nth(0)).to_contain_text("1 backup excluded")
    expect(cards.nth(0)).to_contain_text("192.0.2.2")
    expect(cards.nth(0)).not_to_contain_text("192.0.2.8")
    expect(cards.nth(1)).to_contain_text("192.0.2.12")
    expect(cards.nth(2)).to_contain_text("VRF not observed")
    page.locator("#filter").select_option("backup")
    routes = export()
    assert len(routes) == 1 and routes[0]["Next hop"] == "192.0.2.8"
    assert routes[0]["SHA-256"] == red["sha256"] and routes[0]["Row"] == "2"
    cards.nth(0).get_by_text("Trace this VRF →", exact=True).click()
    expect(page.locator("#pathVrf")).to_have_value("red")
    expect(table).to_contain_text("Connected route")
    expect(table).to_contain_text("red-01")
    expect(table).not_to_contain_text("192.0.2.8")
    page.locator('#scopeOptions [data-scope="blue"]').click()
    expect(table).to_contain_text("blue-01")
    expect(table).to_contain_text("192.0.2.12")
    expect(table).not_to_contain_text("red-01")
    view("xr")
    tab("neighbors")
    expect(rows).to_have_count(8)
    page.locator("#filter").select_option("BGP")
    peers = export()
    assert (
        len(peers) == 2 and peers[0]["State"] == "Active" and not peers[0]["Prefixes"]
    )
    assert peers[1]["Prefixes"] == "19" and peers[1]["List position"] == "2"
    page.locator("#filter").select_option("OSPF")
    table.get_by_text("192.0.2.2", exact=True).click()
    panel.get_by_text("Matching OSPF interface →", exact=True).click()
    expect(panel).to_contain_text("ospf_vrf_interfaces")
    leave()
    tab("groups")
    expect(rows).to_have_count(2)
    rows.last.get_by_text("Inspect →", exact=True).click()
    expect(panel).to_contain_text("No peer rows")
    leave()
    tab("coverage")
    page.locator("#filter").select_option("skipped")
    expect(rows).to_have_count(2)
    assert {r["Reason"] for r in export()} == {"not_observed", "vrf_not_observed"}
    view("endpoint")
    page.locator("#endpointQuery").fill("192.0.2.8")
    page.locator("#endpointQuery").press("Enter")
    expect(table).to_contain_text("Unconfirmed")
    expect(table).not_to_contain_text("00:00:00:00:00:00")
    if options.paired:
        local(options.paired)
        view("xr")
        page.locator("#snapshotPicker").select_option("0")
        lookup()
        expect(cards.nth(0)).to_contain_text("Only backup paths")
        expect(cards.nth(0)).not_to_contain_text("192.0.2.254")
        assert not cards.nth(0).get_by_text("Trace this VRF →", exact=True).count()
        view("path")
        page.get_by_text("Route lookup", exact=True).click()
        page.locator("#pathIP").fill("203.0.113.77")
        page.locator("#pathVrf").fill("red")
        page.get_by_text("Trace routes", exact=True).click()
        expect(table).to_contain_text("Only backup paths at this prefix")
        expect(table).not_to_contain_text("192.0.2.254")
        page.locator("#snapshotPicker").select_option("1")
        view("xr")
        lookup()
        expect(cards.nth(0)).to_contain_text("192.0.2.2")
    if options.roles:
        local(options.roles)
        view("changes")
        row = rows.filter(has_text="FRR evidence changed")
        expect(row).to_have_count(1)
        row.get_by_text("Compare →", exact=True).click()
        expect(panel).to_contain_text("Earlier backup rows")
        expect(panel).to_contain_text("Later backup rows")
        expect(panel).to_contain_text("None")
        expect(panel).to_contain_text(red["sha256"])
        panel.get_by_text("View before", exact=True).click()
        expect(panel).to_contain_text("Original row positions 2")
        leave()
    if options.mixed:
        local(options.mixed)
        view("xr")
        page.locator("#snapshotPicker").select_option("0")
        expect(page.locator("#title")).to_have_text("Network inventory")
        assert not page.locator("#views [data-view=xr]").count()
        view("catalyst")
        expect(page.locator("#cc-links")).to_be_visible()
        page.locator("#snapshotPicker").select_option("1")
        view("xr")
        expect(page.locator("#xr-coverage")).to_be_visible()
    assert not errors and requests == expected, (errors, requests, expected)
    print(
        f"{width}x{height} passed offline. {len(expected)} reports, exact source hash, peer positions, VRF comparison, no backup fallback, ARP exclusion, CSV and controller switching."
    )
    page.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    parser.add_argument("--paired", type=Path)
    parser.add_argument("--mixed", type=Path)
    parser.add_argument("--roles", type=Path)
    args = parser.parse_args()
    with sync_playwright() as api:
        browser = api.chromium.launch(executable_path=args.chromium)
        for size in ((1500, 1060), (1024, 768), (390, 844)):
            exercise(browser, args, *size)
        browser.close()
