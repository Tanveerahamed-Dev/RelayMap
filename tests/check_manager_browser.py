"""Playwright checks of the offline Manager report and evidence provenance."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import sync_playwright


def download(page):
    with page.expect_download() as job:
        page.locator("#export").click()
    return list(
        csv.DictReader(io.StringIO(job.value.path().read_text(encoding="utf-8-sig")))
    )


def exercise(browser, folder, width, height, paired=None, real=False):
    snap = json.loads((folder / "snapshot.json").read_bytes())
    source = folder / "responses" / "1.json"
    sha = snap["manager"]["receipts"][0]["response_sha256"]
    page = browser.new_page(offline=True, viewport={"width": width, "height": height})
    page.set_default_timeout(7500)
    errors = []
    requests = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda r: requests.append(r.url))
    target = (folder / "report.html").resolve(strict=True).as_uri()
    page.goto(target)
    rows = page.locator("#table tbody tr")
    modal = page.locator("#detail")

    def select(key):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        page.locator(f'#views [data-view="{key}"]').click()
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def tab(key, expected):
        page.locator("#mgrTab-" + key).click()
        assert rows.count() == expected
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    page.locator("#extra").get_by_text("Manager tables →", exact=True).click()
    assert page.locator("#title").inner_text() == "SD-WAN Manager"
    assert page.locator("#mgrMatrix").is_visible()
    if real:
        assert page.locator("#mgrMatrix tbody tr").count() == 8
        data = download(page)
        assert (
            len(data) == 100 and sum(r["Endpoints"] == "mirrored" for r in data) == 88
        )
        assert {r["SHA-256"] for r in data} == {sha}
        for key, expected in (
            ("wan_interfaces", 28),
            ("interfaces", 174),
            ("control_connections", 91),
            ("control_connections_history", 19),
            ("coverage", 72),
            ("receipts", 1),
            ("review", 26),
        ):
            tab(key, min(40, expected))
            assert len(download(page)) == expected
        assert not errors and requests == [target]
        page.close()
        print(
            "Cisco export rendered offline. Eight BFD devices, 100 observations, 88 mirrored directions and 26 review items."
        )
        return
    assert rows.count() == 7
    assert page.locator("#mgrMatrix tbody tr").count() == 3
    page.get_by_role(
        "button", name="central to ridge · 2 reports, 0 for review", exact=True
    ).click()
    assert rows.count() == 2
    labels = download(page)
    assert {r["Local color"] for r in labels} == {"biz-internet", "mpls"}
    assert all(
        r["Peer"] == "192.0.2.12" and r["Endpoints"] == "mirrored" for r in labels
    )
    rows.first.get_by_text("Inspect →", exact=True).click()
    assert (
        "Reverse observations · 1" in modal.inner_text()
        and "Local WAN transport · 1" in modal.inner_text()
    )
    assert sha in modal.inner_text()
    modal.get_by_text("ridge · BFD sessions · row 1", exact=True).click()
    assert "Row 1 of 3" in modal.inner_text() and sha in modal.inner_text()
    assert not page.locator("#rawProof").count()
    page.keyboard.press("Escape")
    page.get_by_text("Clear selection", exact=True).click()
    assert rows.count() == 7
    page.locator("#filter").select_option("one_direction")
    assert rows.count() == 1
    rows.first.get_by_text("Inspect →", exact=True).click()
    assert "Reverse observations · 0" in modal.inner_text()
    page.keyboard.press("Escape")
    tab("wan_interfaces", 6)
    rows.last.get_by_text("Inspect →", exact=True).click()
    assert "Interfaces in VPN 0 · 2" in modal.inner_text()
    page.keyboard.press("Escape")
    tab("interfaces", 10)
    page.locator("#filter").select_option("10")
    assert rows.count() == 3
    tab("control_connections", 7)
    assert "Site differs" in page.locator("#table").inner_text()
    tab("control_connections_history", 3)
    rows.first.get_by_text("Inspect →", exact=True).click()
    assert "History only" in modal.inner_text()
    page.keyboard.press("Escape")
    tab("coverage", 24)
    assert sum(int(r["Rows"] or "0") for r in download(page)) == 37
    tab("review", 6)
    assert "Different endpoints" in page.locator("#table").inner_text()
    tab("receipts", 1)
    rows.first.get_by_text("No. 1", exact=True).click()
    assert sha in modal.inner_text()
    original = source.read_bytes()
    page.locator("#mgrFile").set_input_files(
        {
            "name": "changed.json",
            "mimeType": "application/json",
            "buffer": b"X" + original[1:],
        }
    )
    modal.get_by_text("Digest mismatch", exact=True).wait_for()
    page.locator("#mgrFile").set_input_files(source)
    modal.get_by_text("SHA-256 verified", exact=True).wait_for()
    page.keyboard.press("Escape")
    select("addresses")
    assert "VPN" in page.locator("#table").inner_text()
    select("inventory")
    page.locator("#table").get_by_text("central", exact=True).click()
    assert "Source row 1" in modal.inner_text()
    page.keyboard.press("Escape")
    assert requests == [target] and not errors, (requests, errors)
    if paired:
        link = (paired / "report.html").resolve(strict=True).as_uri()
        page.goto(link)
        select("manager")
        assert rows.count() == 7
        page.locator("#snapshotPicker").select_option("0")
        assert not page.locator('#views [data-view="manager"]').count()
        select("vedge")
        assert rows.count() == 5
        page.locator("#snapshotPicker").select_option("1")
        select("manager")
        assert rows.count() == 7
        assert requests == [target, link] and not errors, (requests, errors)
    page.close()
    print(
        f"{width}x{height} passed. Matrix, reverse and source rows, all tabs, CSV, separate history, local hash checks and {len(requests)} reports."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--paired", type=Path)
    parser.add_argument("--public-sample", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        for w, h in ((1540, 1080), (1024, 768), (390, 844)):
            exercise(browser, args.folder, w, h, args.paired)
        if args.public_sample:
            exercise(browser, args.public_sample, 1540, 1080, real=True)
        browser.close()
