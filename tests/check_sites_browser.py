"""Verify offline site navigation, coverage, separate evidence, CSV and report opening."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, folder, width, height, named=None):
    folder = folder.resolve(strict=True)
    source = json.loads((folder / "sites.json").read_bytes())
    ctx = browser.new_context(offline=True, viewport={"width": width, "height": height})
    ctx.set_default_timeout(7500)
    requests, errors = [], []
    ctx.on("request", lambda r: requests.append(r.url))
    ctx.on("weberror", lambda e: errors.append(str(e.error)))
    ctx.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page = ctx.new_page()
    url = (folder / "report.html").as_uri()
    page.goto(url)

    def small_enough():
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def select(key, n):
        page.locator("#tab-" + key).click()
        assert page.locator("#table tbody tr").count() == n
        small_enough()

    def download(key, n):
        before = len(requests)
        with page.expect_download() as result:
            page.locator("#export").click()
        assert requests[before:] == [(folder / (key + ".csv")).as_uri()], requests[
            before:
        ]
        file = result.value.path()
        assert file.read_bytes() == (folder / (key + ".csv")).read_bytes()
        data = list(csv.DictReader(io.StringIO(file.read_text("utf-8-sig"))))
        assert len(data) == n
        return data

    rows = page.locator("#table tbody tr")
    dialog = page.locator("#detail")
    expect(page.locator("#totals")).to_contain_text("10 / 14")
    assert rows.count() == 3 and page.locator("#table a").count() == 2
    assert len(source["overlaps"]) == 1
    small_enough()
    data = download("sites", 3)
    assert [r["Receipt state"] for r in data] == ["verified", "partial", "missing"]
    page.locator("#query").fill("192.0.2.1")
    assert rows.count() == 2
    page.locator("#query").fill("SIMRB0000001")
    assert rows.count() == 1 and "Quay" in rows.first.inner_text()
    page.locator("#query").clear()
    page.locator("#filter").select_option("missing")
    assert rows.count() == 1 and not rows.first.locator("a").count()
    rows.first.get_by_text("Depot", exact=True).click()
    expect(dialog).to_contain_text(source["sites"][2]["job_sha256"])
    expect(dialog).to_contain_text("No device results were admitted")
    page.keyboard.press("Escape")
    page.locator("#basis").click()
    expect(dialog).to_contain_text(source["manifest_sha256"])
    page.locator("#body").get_by_text("Market", exact=True).click()
    expect(dialog).to_contain_text(source["sites"][0]["snapshot_sha256"])
    page.locator("#body").get_by_text("Filter to these devices →", exact=True).click()
    assert rows.count() == 6 and page.locator("#filter").input_value() == "Market"
    select("devices", 10)
    assert {r["Site"] for r in download("devices", 10)} == {"Market", "Quay"}
    page.locator("#table thead").get_by_text("Device", exact=True).click()
    assert page.locator("#table th[aria-sort=ascending]").count() == 1
    select("overlaps", 1)
    assert [r["Site"] for r in download("overlaps", 2)] == ["Market", "Quay"]
    rows.first.get_by_text("192.0.2.1", exact=True).click()
    assert dialog.locator(".card").count() == 2
    expect(dialog).to_contain_text("SIMCORE0001")
    expect(dialog).to_contain_text("SIMRB0000001")
    dialog.get_by_text("Quay · quay-01", exact=True).click()
    expect(dialog).to_contain_text(source["sites"][1]["snapshot_sha256"])
    with page.expect_popup() as new_page:
        dialog.get_by_role("link", name="Open Quay report in a new tab").click()
    site = new_page.value
    site.wait_for_load_state("load")
    report = (folder / "reports/2.html").as_uri()
    assert site.url == report
    expect(site.locator("#assignedNotice")).to_contain_text("Quay")
    site.get_by_text("Assignment details →", exact=True).click()
    expect(site.locator("#detail")).to_contain_text(source["sites"][1]["job_sha256"])
    site.keyboard.press("Escape")
    site.locator("#extra").get_by_text("Review RouterOS →", exact=True).click()
    expect(site.locator("#title")).to_have_text("MikroTik RouterOS")
    site.close()
    expected = [
        url,
        *[
            (folder / (key + ".csv")).as_uri()
            for key in ("sites", "devices", "overlaps")
        ],
        report,
    ]
    if named:
        other = (named / "report.html").resolve(strict=True).as_uri()
        expected.append(other)
        page.goto(other)
        expect(page.locator("#lead")).to_contain_text("Operator-assigned labels")
        page.locator("#basis").click()
        expect(page.locator("#body")).to_contain_text("operator")
        page.keyboard.press("Escape")
        page.locator("#tab-devices").click()
        page.locator("#filter").select_option("Overlay")
        assert rows.count() == 4
        assert all(r.locator("td").nth(1).inner_text() == "—" for r in rows.all())
    assert not errors, (width, errors)
    assert requests == expected, requests
    ctx.close()
    print(
        f"{width}x{height} passed offline. Site and device search, filters, three CSVs, independent reports and source digests."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--named", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as api:
        browser = api.chromium.launch(executable_path=args.chromium)
        for w, h in ((1540, 1080), (1024, 768), (390, 844)):
            exercise(browser, args.folder, w, h, args.named)
        browser.close()
