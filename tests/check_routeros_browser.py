"""Exercise the offline MikroTik simulation and an optional paired report."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, folder, w, h, paired=None):
    page = browser.new_page(offline=True, viewport={"width": w, "height": h})
    snap = json.loads((folder / "snapshot.json").read_bytes())
    page.set_default_timeout(8000)
    errors, requests = [], []
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.on(
        "console", lambda msg: errors.append(msg.text) if msg.type == "error" else None
    )
    page.on("request", lambda req: requests.append(req.url))
    target = (folder / "report.html").resolve(strict=True).as_uri()
    page.goto(target)
    rows = page.locator("#table tbody tr")
    modal = page.locator("#detail")

    def select(key):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        page.locator(f'#views button[data-view="{key}"]').click()
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def tab(name, number):
        page.locator("#ros-" + name).click()
        assert rows.count() == number
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def export():
        with page.expect_download() as job:
            page.locator("#export").click()
        return list(
            csv.DictReader(io.StringIO(job.value.path().read_text("utf-8-sig")))
        )

    def escape():
        page.keyboard.press("Escape")

    expect(page.locator("#title")).to_have_text("Network inventory")
    assert rows.count() == 4 and "SIMRB0000001" in page.locator("#table").inner_text()
    page.locator("#extra").get_by_text("Review RouterOS →", exact=True).click()
    expect(page.locator("#title")).to_have_text("MikroTik RouterOS")
    assert rows.count() == 2
    assert len(export()) == 2
    rows.first.get_by_text("198.51.100.55", exact=True).click()
    expect(modal).to_contain_text("ether2")
    modal.get_by_text("Inspect host", exact=True).click()
    host = next(r for r in snap["devices"][0]["results"] if r["dataset"] == "mac")
    expect(modal).to_contain_text(host["sha256"])
    expect(modal).to_contain_text("Row 1 of 3")
    escape()
    tab("devices", 4)
    page.locator("#query").fill("quiet-01")
    assert rows.count() == 1
    tab("routes", 6)
    page.locator("#rosDestination").fill("203.0.113.140")
    page.get_by_text("Find prefix", exact=True).click()
    expect(page.locator("#rosPanel")).to_contain_text("Choose one")
    assert rows.count() == 0
    for key, prefix, state in (
        ("1", "0.0.0.0/0", "Active"),
        ("3", "203.0.113.0/24", "Active"),
        ("4", "203.0.113.128/25", "Blackhole"),
    ):
        page.locator("#rosContext").select_option(key)
        page.locator("#rosDestination").fill("203.0.113.140")
        page.locator("#rosDestination").press("Enter")
        assert rows.count() == 1
        (row,) = export()
        assert row["Prefix"] == prefix and row["State"] == state
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
    rows.first.get_by_text("203.0.113.128/25", exact=True).click()
    expect(modal).to_contain_text("Blackhole")
    modal.get_by_text("Route row 5", exact=True).click()
    expect(modal).to_contain_text("Row 5 of 6")
    expect(modal).to_contain_text("RED")
    escape()
    page.locator("#rosDestination").fill("10.1")
    page.get_by_text("Find prefix", exact=True).click()
    assert rows.count() == 0
    page.get_by_text("Clear", exact=True).click()
    assert rows.count() == 2
    page.locator("#rosPanel").get_by_text("See discovery →", exact=True).click()
    expect(page.locator("#title")).to_have_text("Discovery rounds")
    page.locator("#round-2").click()
    assert rows.count() == 2
    rows.first.get_by_text("quay-02", exact=True).click()
    expect(modal).to_contain_text("RouterOS neighbor address")
    modal.get_by_text("Inspect row →", exact=True).click()
    expect(modal).to_contain_text("Row 1 of 2")
    escape()
    select("neighbors")
    assert rows.count() == 3
    expect(page.locator("#table")).to_contain_text("RouterOS neighbor")
    select("endpoint")
    page.locator("#endpointQuery").fill("198.51.100.55")
    page.locator("#endpointQuery").press("Enter")
    expect(page.locator("#table")).to_contain_text("ether2")
    page.locator("#endpointQuery").fill("02:00:00:00:01:03")
    page.locator("#endpointQuery").press("Enter")
    expect(page.locator("#table")).to_contain_text("Local or invalid bridge host")
    assert requests == [target] and not errors, (requests, errors)
    if paired:
        other = (paired / "report.html").resolve(strict=True).as_uri()
        page.goto(other)
        select("routeros")
        assert rows.count() == 2
        page.locator("#snapshotPicker").select_option("0")
        assert not page.locator('#views [data-view="routeros"]').count()
        assert not page.locator("#rosPanel").is_visible()
        page.locator("#snapshotPicker").select_option("1")
        select("routeros")
        assert rows.count() == 2
        assert not errors and requests == [target, other], (errors, requests)
    page.close()
    print(
        f"{w}x{h} passed. ARP, bridge row, three routing contexts, exact prefix evidence, discovery, endpoint and CSV."
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("folder", type=Path)
    p.add_argument("--paired", type=Path)
    p.add_argument("--chromium")
    args = p.parse_args()
    with sync_playwright() as api:
        driver = api.chromium.launch(executable_path=args.chromium)
        for w, h in ((1540, 1080), (1024, 768), (390, 844)):
            exercise(driver, args.folder, w, h, args.paired)
        driver.close()
