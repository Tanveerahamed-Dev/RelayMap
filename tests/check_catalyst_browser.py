"""Inspect an offline Catalyst Center report, its receipt chain and source boundaries."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, options, width, height):
    folder = options.folder
    source = json.loads((folder / "snapshot.json").read_bytes())
    meta = source["catalyst"]
    page = browser.new_page(offline=True, viewport={"width": width, "height": height})
    page.set_default_timeout(6500)
    errors, requests, visited = [], [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda r: requests.append(r.url))
    table = page.locator("#table")
    rows = table.locator("tbody tr")
    detail = page.locator("#detail")
    titles = page.locator("#modalTitle")
    search = page.locator("#query")

    def open_local(directory):
        uri = (directory / "report.html").resolve(strict=True).as_uri()
        visited.append(uri)
        page.goto(uri)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

    def view(name):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        page.locator(f'#views [data-view="{name}"]').click()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

    def tab(key):
        choice = page.locator("#cc-" + key)
        choice.click()
        expect(choice).to_have_attribute("aria-pressed", "true")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

    def leave():
        page.keyboard.press("Escape")
        expect(page.locator("#inspector")).not_to_be_visible()

    def export():
        with page.expect_download() as job:
            page.locator("#export").click()
        return list(
            csv.DictReader(io.StringIO(job.value.path().read_text("utf-8-sig")))
        )

    open_local(folder)
    expect(rows).to_have_count(3)
    expect(page.locator("#summary")).to_contain_text("Review needed")
    page.locator("#details").click()
    expect(titles).to_have_text("Catalyst Center snapshot")
    expect(detail).to_contain_text(source["plan_sha256"])
    expect(detail).to_contain_text(meta["receipt_sha256"])
    leave()
    table.get_by_text("atrium-01", exact=True).click()
    expect(detail).to_contain_text("Request 2 · Source row 1")
    page.locator("#datasets").get_by_text("Identity", exact=True).click()
    expect(detail).to_contain_text("Management address")
    expect(detail).not_to_contain_text("Login address")
    leave()
    page.locator("#extra").get_by_text("Catalyst Center →", exact=True).click()
    expect(page.locator("#title")).to_have_text("Catalyst Center")
    expect(page.locator(".ccPath")).to_have_count(2)
    page.locator("#ccFocus").select_option(source["devices"][1]["name"])
    page.locator('.ccPath[data-state="uncorroborated"]').click()
    expect(titles).to_have_text("Reported link 3")
    expect(detail).to_contain_text("Port belongs to another device")
    expect(detail).to_contain_text(meta["orphan_interfaces"][0]["record"]["deviceId"])
    detail.get_by_text("Request 8 · Source row 1 →", exact=True).click()
    expect(titles).to_have_text("Request 8")
    expect(detail).to_contain_text(meta["receipts"][7]["response_sha256"])
    original = folder / "responses/8.json"
    bad = bytearray(original.read_bytes())
    bad[-1] ^= 1
    page.locator("#ccVerify").set_input_files(
        {"name": "changed.json", "mimeType": "application/json", "buffer": bytes(bad)}
    )
    expect(detail).to_contain_text("Digest mismatch")
    page.locator("#ccVerify").set_input_files(original)
    expect(detail).to_contain_text("SHA-256 verified")
    leave()
    page.locator("#filter").select_option("uncorroborated")
    records = export()
    assert (
        len(records) == 1
        and records[0]["Link"] == "3"
        and records[0]["End check"] == "different_interface_owner"
    )
    tab("requests")
    expect(rows).to_have_count(10)
    expect(
        page.locator(".ccCount").get_by_text("Counts match", exact=True)
    ).to_have_count(2)
    page.locator("#filter").select_option("interfaces")
    entries = export()
    assert [r["Offset"] for r in entries] == ["1", "3", "5"]
    assert [r["Limit"] for r in entries] == ["2", "2", "1"]
    assert entries[1]["SHA-256"] == meta["receipts"][6]["response_sha256"]
    tab("ports")
    expect(rows).to_have_count(5)
    table.get_by_text("lab-port-13", exact=True).click()
    expect(detail).to_contain_text("Projection SHA-256")
    expect(detail).to_contain_text("Request 7 · Source row 1")
    assert not page.locator("#rawProof").count()
    detail.get_by_placeholder("Search all rows").fill("lab-port-11")
    expect(detail).to_contain_text("Request 6 · Source row 1")
    expect(detail).not_to_contain_text("Request 7 · Source row 1")
    # Chromium clears a populated search control on the first Escape.
    page.keyboard.press("Escape")
    expect(detail.get_by_placeholder("Search all rows")).to_have_value("")
    expect(detail).to_contain_text("Request 6 · 1 selected row")
    expect(detail).to_contain_text("Request 7 · 1 selected row")
    leave()
    page.locator("#filter").select_option("orphan_interface")
    expect(rows).to_have_count(1)
    table.get_by_text("lab-port-15", exact=True).click()
    expect(page.locator("#identity")).to_contain_text("No matching inventory device")
    leave()
    tab("issues")
    expect(rows).to_have_count(4)
    for reason in (
        "Owner absent from inventory",
        "Interface count differs",
        "Node absent from inventory",
        "Port belongs to another device",
    ):
        table.get_by_text(reason, exact=True).click()
        expect(page.locator("#inspector")).to_be_visible()
        leave()
    view("review")
    expect(rows).to_have_count(4)
    table.get_by_text("Inspect →", exact=True).last.click()
    expect(titles).to_have_text("Reported link 3")
    leave()
    view("addresses")
    expect(rows).to_have_count(7)
    search.fill("198.51.100.5")
    expect(rows).to_have_count(1)
    view("interfaces")
    expect(rows).to_have_count(4)
    assert not page.locator("#centerPane").is_visible()
    if options.paired:
        open_local(options.paired)
        view("catalyst")
        tab("links")
        expect(rows).to_have_count(3)
        page.locator("#snapshotPicker").select_option("0")
        expect(rows).to_have_count(4)
        expect(page.locator("#cc-requests")).to_have_attribute("aria-pressed", "true")
        expect(page.locator("#summary")).to_contain_text("Selected tables parsed")
        page.locator("#snapshotPicker").select_option("1")
        expect(rows).to_have_count(3)
        view("changes")
        expect(page.locator("#hint")).to_contain_text("Incomplete controller scope")
    if options.stopped:
        open_local(options.stopped)
        view("catalyst")
        expect(page.locator("#centerPane")).to_contain_text("Interface count changed")
        expect(rows).to_have_count(9)
        tab("ports")
        assert not export_enabled(page)
        tab("links")
        expect(page.locator("#centerPane")).to_contain_text("Collection stopped")
    if options.mixed:
        open_local(options.mixed)
        view("catalyst")
        page.locator("#snapshotPicker").select_option("0")
        page.locator("#details").click()
        expect(titles).to_have_text("Manager snapshot")
        leave()
        page.locator("#snapshotPicker").select_option("1")
        page.locator("#details").click()
        expect(titles).to_have_text("Catalyst Center snapshot")
        leave()
        view("changes")
        expect(page.locator("#hint")).to_contain_text("Controller source changed")
    assert requests == visited and not errors, (requests, visited, errors)
    page.close()
    print(
        f"{width}x{height} passed. {len(visited)} local reports. Labels, filtered evidence, digest failure and success, topology, CSV, review and source separation."
    )


def export_enabled(page):
    control = page.locator("#export")
    return control.is_visible() and control.is_enabled()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--paired", type=Path)
    parser.add_argument("--stopped", type=Path)
    parser.add_argument("--mixed", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as api:
        browser = api.chromium.launch(executable_path=args.chromium)
        for size in ((1460, 1000), (1024, 768), (390, 844)):
            exercise(browser, args, *size)
        browser.close()
