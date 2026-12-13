"""Verify the ACI report with local files, three viewport sizes and no external requests."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

EXAMPLE = (
    Path(__file__).resolve().parents[1] / "examples" / "apic" / "sample_export.json"
)


def exercise(browser, options, w, h):
    page = browser.new_page(offline=True, viewport={"width": w, "height": h})
    page.set_default_timeout(4600)
    errors, requests, visited = [], [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on(
        "console", lambda msg: errors.append(msg.text) if msg.type == "error" else None
    )
    page.on("request", lambda r: requests.append(r.url))
    detail = page.locator("#detail")
    table = page.locator("#table")
    rows = table.locator("tbody tr")
    title = page.locator("#modalTitle")
    search = page.locator("#query")
    select = page.locator("#filter")

    def fits():
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

    def open_local(directory):
        uri = (directory / "report.html").resolve(strict=True).as_uri()
        visited.append(uri)
        page.goto(uri)
        fits()

    def view(key):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        page.locator('#views [data-view="' + key + '"]').click()
        fits()

    def tab(key):
        b = page.locator("#aci-" + key)
        b.click()
        expect(b).to_have_attribute("aria-pressed", "true")
        fits()

    def leave():
        page.keyboard.press("Escape")
        expect(page.locator("#inspector")).not_to_be_visible()

    def download():
        with page.expect_download() as job:
            page.locator("#export").click()
        return list(
            csv.DictReader(io.StringIO(job.value.path().read_text("utf-8-sig")))
        )

    original = json.loads((options.folder / "snapshot.json").read_bytes())
    items = original["apic"]
    open_local(options.folder)
    expect(page.locator("#summary")).to_have_text("Review needed")
    expect(page.locator("#aciPane")).to_be_visible()
    expect(page.locator("#extra")).to_contain_text("Synthetic export")
    expect(rows).to_have_count(5)
    expect(table.get_by_text("Matches binding", exact=True)).to_have_count(2)
    expect(table.get_by_text("No path reported", exact=True)).to_have_count(3)
    if w >= 1400:
        assert table.locator(".scroll").evaluate("n=>n.scrollWidth<=n.clientWidth+1")
    page.locator("#details").click()
    expect(title).to_have_text("APIC evidence")
    expect(detail).to_contain_text(items["receipt_sha256"])
    expect(detail).to_contain_text(original["plan_sha256"])
    leave()
    search.fill("198.51.100.10")
    expect(rows).to_have_count(1)
    rows.first.locator("td button").first.click()
    expect(title).to_have_text("00:de:ad:00:01:01")
    expect(detail.locator(".aciRelation")).to_contain_text("Matches binding")
    expect(detail).to_contain_text("App-BD")
    expect(detail.locator(".aciProof tbody tr")).to_have_count(10)
    detail.get_by_text("#37", exact=True).click()
    expect(title).to_contain_text("fvAEPg")
    expect(detail).to_contain_text("imdata[23] › children[3] › children[1]")
    detail.get_by_text("Parent · fvAp #32", exact=True).click()
    expect(title).to_contain_text("fvAp")
    expect(detail).to_contain_text("Shop")
    detail.get_by_text("Check export 1 →", exact=True).click()
    expect(detail).to_contain_text(items["receipts"][0]["input_sha256"])
    expect(detail).to_contain_text(items["receipts"][0]["projection_sha256"])
    page.locator("#aciInput").set_input_files(options.folder / "projections" / "1.json")
    expect(page.locator("#aciInput + p")).to_have_text("Digest mismatch")
    page.locator("#aciInput").set_input_files(EXAMPLE)
    expect(page.locator("#aciInput + p")).to_have_text("SHA-256 verified")
    page.locator("#aciProjection").set_input_files(
        options.folder / "projections" / "1.json"
    )
    expect(page.locator("#aciProjection + p")).to_have_text("SHA-256 verified")
    leave()
    search.fill("")
    select.select_option("no_observation")
    expect(rows).to_have_count(3)
    exported = download()
    assert len(exported) == 3 and all(
        not r["Reported path"] and r["Group"] == "Web" for r in exported
    )
    rows.first.locator("td button").first.click()
    expect(detail).to_contain_text("Path unconfirmed")
    expect(detail).to_contain_text("Web-BD")
    detail.get_by_text("Inspect group configuration →", exact=True).click()
    expect(page.locator("#identity")).to_contain_text("Shop")
    expect(detail).to_contain_text("Configured path records")
    leave()
    tab("groups")
    expect(rows).to_have_count(3)
    search.fill("Shop2")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("Web-BD")
    expect(rows).to_contain_text("App-Access")
    assert download()[0]["Configured paths"] == "0"
    tab("contracts")
    table.get_by_text("App-Access", exact=True).click()
    expect(detail).to_contain_text("ap-Shop2")
    expect(detail).to_contain_text("ap-Shop/epg-App")
    expect(detail).to_contain_text("Unknown")
    leave()
    tab("filters")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("tcp")
    tab("neighbors")
    expect(rows).to_have_count(5)
    expect(page.locator("#hint")).to_contain_text("Directional reports")
    search.fill("eth1/50")
    expect(rows).to_have_count(2)
    tab("objects")
    expect(rows).to_have_count(40)
    assert len(download()) == 65
    page.locator("#pages").get_by_text("Next", exact=True).click()
    expect(rows).to_have_count(25)
    select.select_option("fvAEPg")
    expect(rows).to_have_count(3)
    tab("coverage")
    expect(rows).to_have_count(30)
    records = download()
    assert all(r["State"] == "observed" for r in records)
    assert sum(int(r["Objects"]) for r in records) == 65
    tab("review")
    expect(rows).to_have_count(3)
    rows.first.locator("button").first.click()
    expect(detail).to_contain_text("fvCEp")
    leave()
    view("review")
    expect(rows).to_have_count(3)
    rows.first.get_by_text("Inspect →", exact=True).click()
    expect(title).to_contain_text("No endpoint path record")
    leave()
    view("inventory")
    expect(rows).to_have_count(5)
    table.get_by_text("leaf-101", exact=True).click()
    expect(detail).to_contain_text("Projection SHA-256")
    expect(detail).to_contain_text("Local export")
    expect(detail.locator("#rawProof")).to_have_count(0)
    page.locator("#datasets").get_by_text("Identity", exact=True).click()
    expect(detail).to_contain_text("OOB management")
    expect(detail).not_to_contain_text("Login address")
    page.locator("#datasets").get_by_text("LLDP", exact=True).click()
    detail.locator("input[type=search]").fill("eth1/50")
    detail.get_by_text("Object #16 →", exact=True).click()
    expect(title).to_contain_text("lldpAdjEp")
    expect(detail).to_contain_text("eth1/50")
    leave()
    view("addresses")
    expect(rows).to_have_count(10)
    expect(table).to_contain_text("oobMgmtAddr")
    if options.classes:
        open_local(options.classes)
        expect(page.locator("#aciPane")).to_contain_text(
            "A tenant list has no nested policy"
        )
        expect(page.locator("#aci-groups span")).to_have_text("—")
        expect(page.locator("#metrics")).to_contain_text("Insufficient evidence")
        expect(table.get_by_text("Reported only", exact=True)).to_have_count(2)
        tab("coverage")
        select.select_option("export_only")
        expect(rows).to_have_count(19)
        tab("receipts")
        expect(rows).to_have_count(11)
        table.get_by_text("File 8", exact=True).click()
        expect(detail).to_contain_text("/api/node/class/fvTenant.json")
        expect(detail).to_contain_text("Reference path")
        leave()
    if options.stopped:
        open_local(options.stopped)
        expect(page.locator("#summary")).to_contain_text("Collection stopped")
        expect(page.locator("#aciPane")).to_contain_text("Missing input")
        expect(page.locator("#aci-endpoints span")).to_have_text("—")
        expect(rows).to_have_count(2)
        rows.last.locator("button").first.click()
        expect(detail).to_contain_text("No accepted response")
        expect(page.locator("#aciInput")).to_have_count(0)
        leave()
        tab("coverage")
        select.select_option("not_reached")
        expect(rows).to_have_count(9)
        assert all(not r["Objects"] for r in download())
    if options.mixed:
        open_local(options.mixed)
        picker = page.locator("#snapshotPicker")
        picker.select_option("0")
        expect(page.locator("#aciPane")).not_to_be_visible()
        page.locator("#details").click()
        expect(title).to_have_text("Catalyst Center snapshot")
        leave()
        picker.select_option("1")
        page.locator("#details").click()
        expect(title).to_have_text("APIC evidence")
        leave()
        view("changes")
        expect(page.locator("#hint")).to_contain_text("Controller source changed")
        view("apic")
        tab("receipts")
        expect(rows).to_have_count(1)
    if options.sources:
        open_local(options.sources)
        job = page.locator("#job")
        job.select_option("1")
        expect(page.locator(".result")).to_have_count(30)
        expect(detail).to_contain_text("No controller request is planned")
        page.locator("#search").fill("GET")
        expect(page.locator(".result")).to_have_count(0)
        page.locator("#search").fill("tnFvBDName")
        expect(page.locator(".result")).to_have_count(1)
        expect(detail).to_contain_text("fvAEPg › children › fvRsBd")
        job.select_option("2")
        page.locator("#search").fill("GET")
        expect(page.locator(".result")).to_have_count(11)
        expect(detail).to_contain_text("File import only")
        fits()
    assert requests == visited and not errors, (requests, visited, errors)
    print(
        f"{w}x{h} passed. {len(visited)} local reports. Object lineage, path uncertainty, filtered CSV, original and projection hashes, source boundaries and review."
    )
    page.close()


def main():
    if not __debug__:
        raise SystemExit("Enable assertions for this check")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    for name in ("classes", "stopped", "mixed", "sources"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--chromium")
    options = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=options.chromium, headless=True)
        for size in ((1440, 960), (1024, 768), (390, 844)):
            exercise(browser, options, *size)
        browser.close()


if __name__ == "__main__":
    main()
