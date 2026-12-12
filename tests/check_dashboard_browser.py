"""Offline browser acceptance for the simulated Meraki network demo."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import sync_playwright


def exercise(browser, folder, width, height):
    folder = folder.resolve(strict=True)
    snapshot = json.loads((folder / "snapshot.json").read_bytes())
    target = (folder / "report.html").as_uri()
    page = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    calls = []
    errors = []
    page.on("request", lambda r: calls.append(r.url))
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.set_default_timeout(7800)
    page.goto(target)
    table = page.locator("#table")
    rows = table.locator("tbody tr")
    detail = page.locator("#detail")

    def verify_width():
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def choose(key):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        page.locator(f'#views [data-view="{key}"]').click()
        verify_width()

    def switch(key, count):
        page.locator(f'#networkTables [data-net="{key}"]').click()
        assert rows.count() == count
        verify_width()

    def proof(n):
        event = snapshot["controller"]["requests"][n - 1]
        assert page.locator("#modalTitle").inner_text() == f"Request {n}"
        text = detail.inner_text()
        assert "GET " + event["path"] in text and event["response_sha256"] in text
        assert event["request_sha256"] in text
        assert "No HTTP status" not in text
        page.keyboard.press("Escape")

    def exported():
        with page.expect_download() as dl:
            page.locator("#export").click()
        return list(
            csv.reader(io.StringIO(dl.value.path().read_text(encoding="utf-8-sig")))
        )

    assert len(snapshot["controller"]["requests"]) == 28
    assert page.locator("#views button").count() == 19
    assert page.locator("#snapshotId").inner_text() == snapshot["id"]
    page.locator("#extra").get_by_text("Network evidence →", exact=True).click()
    assert page.locator("#title").inner_text() == "Network evidence"
    assert "33" in page.locator("#metrics").inner_text()
    switch("static_routes", 4)
    assert "Disabled" in rows.last.inner_text()
    assert "Subnet candidate" in rows.first.inner_text()
    page.locator("#query").fill("DEMO-HARBOR-STACK")
    assert rows.count() == 1
    export = exported()
    assert len(export) == 2 and export[1][0] == "DEMO-HARBOR-STACK"
    table.get_by_text("#6 →", exact=True).click()
    assert "Request 5 · row 1" in detail.inner_text()
    assert "DEMO-CORE-01" in detail.inner_text()
    detail.get_by_text("Stack inventory · row 1 →", exact=True).click()
    proof(4)
    table.get_by_text("#6 →", exact=True).click()
    detail.get_by_text("Request 5 · row 1 →", exact=True).click()
    assert "DEMO-HARBOR-STACK" in detail.inner_text()
    proof(5)
    switch("interfaces", 3)
    assert "192.0.2.12" in table.inner_text()
    switch("wireless", 3)
    assert "Harbor Staff" in rows.first.inner_text()
    page.locator("#query").fill("Study")
    assert rows.count() == 1
    values = exported()
    assert values[1][values[0].index("Broadcasting")] == "true"
    assert values[1][values[0].index("Visible")] == "false"

    rows.first.locator(".link").last.click()
    assert "item 2" in detail.inner_text()
    page.keyboard.press("Escape")
    switch("aggregations", 4)
    assert "Config and status" in rows.first.inner_text()
    rows.first.locator(".link").last.click()
    assert (
        "Port configuration" in detail.inner_text()
        and "Port status" in detail.inner_text()
    )
    detail.get_by_text("Port configuration", exact=False).click()
    proof(11)
    switch("spanning_tree", 1)
    assert "4,096" in table.inner_text() or "4096" in table.inner_text()
    rows.first.locator(".link").last.click()
    assert detail.locator("tbody tr").count() == 2
    page.keyboard.press("Escape")
    switch("network_coverage", 13)
    page.locator("#query").fill("empty")
    assert rows.count() == 4
    assert all("Empty" in row.inner_text() for row in rows.all())
    choose("search")
    page.locator("#query").fill("198.51.100.0")
    assert rows.count() == 3
    table.locator("tr", has_text="stack_static_routes").get_by_text(
        "Inspect row →", exact=True
    ).click()
    assert "staticRouteId" in detail.inner_text()
    detail.get_by_text("Request 6 →", exact=True).click()
    proof(6)
    choose("requests")
    page.locator("#filter").select_option("getNetworkSwitchStackRoutingStaticRoutes")
    assert rows.count() == 1
    rows.first.get_by_text("#6", exact=True).click()
    proof(6)
    assert not errors, errors
    assert calls == [target], calls
    page.close()
    print(
        f"{width}x{height} passed. Six Dashboard tables, stack and device receipts, search, CSV and local-only requests."
    )


def compare(browser, folder):
    target = (folder.resolve(strict=True) / "report.html").as_uri()
    page = browser.new_page(viewport={"width": 1440, "height": 910}, offline=True)
    page.set_default_timeout(6800)
    errors = []
    calls = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("request", lambda req: calls.append(req.url))
    page.goto(target)
    table = page.locator("#table")
    detail = page.locator("#detail")
    page.locator('#views [data-view="changes"]').click()
    assert page.locator("#count").inner_text() == "39 results"
    page.locator("#filter").select_option("rows_changed")
    assert page.locator("#count").inner_text() == "1 result"
    assert "DEMO-HARBOR-STACK" in table.inner_text()
    table.get_by_text("Compare →", exact=True).click()
    for value in ("192.0.2.220", "192.0.2.1", "DEMO-CORE-01", "DEMO-CORE-02"):
        assert value in detail.inner_text()
    assert detail.get_by_text("Request 6 →", exact=True).count() == 2
    detail.get_by_text("Request 6 →", exact=True).first.click()
    assert "DEMO-HARBOR-STACK" in detail.inner_text()
    page.keyboard.press("Escape")
    page.locator('#views [data-view="search"]').click()
    for index, total in ((0, 0), (1, 1)):
        page.locator("#snapshotPicker").select_option(str(index))
        page.locator("#query").fill("192.0.2.220")
        assert table.locator("tbody tr").count() == total
    assert not errors and calls == [target], (errors, calls)
    page.close()
    print(
        "Paired example identified one stack change with both inventory labels and request links."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--paired", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        for width, height in ((1480, 955), (1024, 768), (390, 844)):
            exercise(browser, args.folder, width, height)
        if args.paired:
            compare(browser, args.paired)
        browser.close()
