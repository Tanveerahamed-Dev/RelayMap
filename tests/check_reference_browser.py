"""Offline interaction checks for an independently rebuilt comparison demo."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, folder, width, height):
    report = json.loads((folder / "comparison.json").read_bytes())
    page = browser.new_page(offline=True, viewport={"width": width, "height": height})
    page.set_default_timeout(7500)
    errors, requests = [], []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda req: requests.append(req.url))
    target = (folder / "report.html").resolve(strict=True).as_uri()
    page.goto(target)
    rows = page.locator("#table tbody tr")
    modal = page.locator("#detail")

    def close():
        page.keyboard.press("Escape")

    def tab(target, count):
        page.locator("#ref-" + target).click()
        assert rows.count() == count
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def select(key):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        page.locator(f'#views [data-view="{key}"]').click()

    def download():
        with page.expect_download() as job:
            page.locator("#export").click()
        return list(
            csv.DictReader(io.StringIO(job.value.path().read_text("utf-8-sig")))
        )

    expect(page.locator("#title")).to_have_text("IP Fabric comparison")
    assert rows.count() == 6 and page.locator("#refPanel").is_visible()
    assert report["summary"]["paired"] == 3 and report["summary"]["arp_total"] == 7
    assert len(download()) == 6
    page.locator(".refFilter").filter(has_text="Conflict").click()
    assert rows.count() == 1 and download()[0]["Decision"] == "conflict"
    rows.first.get_by_text("floor-01", exact=True).click()
    expect(modal).to_contain_text("floor-02")
    expect(modal).to_contain_text("Field comparison withheld")
    assert modal.locator("h3").all_inner_texts().count("floor-01") == 1
    close()
    page.locator("#filter").select_option("paired")
    assert rows.count() == 3
    page.locator("#query").fill("simcore")
    assert rows.count() == 1
    rows.first.get_by_text("core-01", exact=True).first.click()
    expect(modal).to_contain_text("Recorded values")
    modal.get_by_text("Inspect row", exact=True).first.click()
    core = next(d for d in report["local"] if d["device"] == "core-01")
    expect(modal).to_contain_text(core["evidence"][0]["sha256"])
    close()
    tab("fields", 9)
    page.locator("#filter").select_option("different")
    data = download()
    assert len(data) == 1 and data[0]["IP Fabric"] == "retired-name"
    tab("local", 6)
    page.locator("#filter").select_option("candidate")
    assert rows.count() == 3
    tab("files", 1)
    rows.first.get_by_text("File 1", exact=True).click()
    expect(modal).to_contain_text(report["files"][0]["sha256"])
    page.locator("#referenceFile").set_input_files(folder / "core.json")
    expect(modal).to_contain_text("SHA-256 verified")
    close()
    tab("arp", 7)
    assert len(download()) == 7
    page.locator("#filter").select_option("mac_different")
    assert rows.count() == 1
    rows.first.get_by_text("192.0.2.12", exact=True).click()
    expect(modal).to_contain_text("02:00:00:00:00:99")
    modal.get_by_text("Inspect local row", exact=True).click()
    expect(modal).to_contain_text("Row 2 of 6")
    close()
    page.locator(".refSources").click()
    expect(modal).to_contain_text(report["inventory"]["sha256"])
    field = page.locator("#referenceFile")
    field.set_input_files(folder / "devices.csv")
    expect(modal).to_contain_text("SHA-256 verified")
    raw = (folder / "devices.csv").read_bytes()
    field.set_input_files(
        {"name": "changed.csv", "mimeType": "text/csv", "buffer": raw[:-1] + b"!"}
    )
    expect(modal).to_contain_text("Digest mismatch")
    field.set_input_files(folder / "core.json")
    expect(modal).to_contain_text("File size differs")
    close()
    select("inventory")
    assert not page.locator("#refPanel").is_visible() and rows.count() == 6
    assert "comparison" not in page.locator("#summary").inner_text()
    select("reference")
    tab("devices", 6)
    assert requests == [target] and not errors, (requests, errors)
    page.close()
    print(
        f"{width}x{height} passed offline. Pairing, conflict, field review, ARP row, CSV, navigation and changed digest."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as api:
        browser = api.chromium.launch(executable_path=args.chromium)
        for w, h in ((1540, 1080), (1024, 768), (390, 844)):
            exercise(browser, args.folder, w, h)
        browser.close()
