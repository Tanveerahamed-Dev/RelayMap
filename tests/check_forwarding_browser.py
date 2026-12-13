"""Check browser comparisons against actual CLI output from the same snapshots."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, opts, width, height):
    p = browser.new_page(offline=True, viewport={"width": width, "height": height})
    p.set_default_timeout(5600)
    requests, visited, errors = [], [], []
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    p.on("request", lambda r: requests.append(r.url))
    pane = p.locator("#ffPane")
    body = p.locator("#ffResult")
    choice = p.locator("#ffDevice")
    table = p.locator("#ffTable")
    target = p.locator("#ffAddress")
    rows = p.locator("#table tbody tr")
    detail = p.locator("#detail")
    close = p.locator("#close")

    def measure():
        assert p.evaluate("document.documentElement.scrollWidth<=innerWidth"), width

    def open_local(folder):
        uri = (folder / "report.html").resolve(strict=True).as_uri()
        visited.append(uri)
        p.goto(uri)
        measure()

    def view(key):
        menu = p.locator("#mobileMenu")
        if menu.is_visible():
            menu.click()
        p.locator('#views [data-view="' + key + '"]').click()
        measure()

    def press(ip):
        target.fill(ip)
        p.locator("#ffCompare").click()
        measure()

    def download(selector):
        with p.expect_download() as saved:
            p.locator(selector).click()
        return saved.value.path().read_bytes()

    def verify_case(expected):
        key = expected["table"]
        choice.select_option(expected["device"])
        table.select_option(key)
        press(expected["address"])
        actual = json.loads(download("#ffSave"))
        assert actual == expected, (
            expected["device"],
            key,
            expected["address"],
            {k: (actual.get(k), v) for k, v in expected.items() if actual.get(k) != v},
        )
        for name, role in (("routing", "rib"), ("forwarding", "fib")):
            source = expected[name]
            card = body.locator(".ffCard." + role)
            expect(card.locator(".ffPath")).to_have_count(len(source["paths"]))
            if source["prefix"]:
                expect(card).to_contain_text(source["prefix"])
        if "marked_prefix" in expected["review"]:
            expect(body).to_contain_text("Asterisk in source")

    comparisons = json.loads(opts.queries.read_bytes())
    assert len(comparisons) == 12
    open_local(opts.folder)
    expect(pane).to_be_visible()
    expect(rows).to_have_count(5)
    expect(p.locator("#export")).to_have_text("Export coverage CSV")
    report = list(csv.DictReader(io.StringIO(download("#export").decode("utf-8-sig"))))
    assert (
        len(report) == 5
        and report[-1]["Printed total"] == "4"
        and report[-1]["Prefix lines"] == "3"
    )
    rows.last.locator("button").first.click()
    expect(detail).to_contain_text("4 advertised")
    expect(detail).to_contain_text("3 prefix lines captured")
    close.click()
    press("192.0.2.1/24")
    expect(body).to_contain_text("without a mask")
    expect(p.locator("#ffSave")).to_have_count(0)
    p.locator(".ffQuick .ffPick").first.click()
    expect(body).to_contain_text("Paths agree")
    for case in comparisons:
        if case["folder"] == "lab":
            verify_case(case["value"])
    choice.select_option("edge")
    expect(table).to_have_value("")
    press("198.51.100.5")
    expect(body).to_contain_text("Choose one forwarding table")
    table.select_option("cef_detail")
    expect(body).to_contain_text("Interface missing")
    expect(body).to_contain_text("Routing instance unverified")
    choice.select_option("distribution")
    press("198.51.100.5")
    expect(body.locator(".ffMac")).to_have_count(4)
    body.locator(".ffMac").last.click()
    expect(detail).to_contain_text("Row 7 of 8")
    expect(detail).to_contain_text("0200.0000.1003")
    close.click()
    press("203.0.113.85")
    expect(body).to_contain_text("Different next hops")
    expect(body).to_contain_text("Rewrites differ")
    body.locator(".fib .ffPath").first.click()
    expect(detail).to_contain_text("Source asterisk")
    expect(detail).to_contain_text("Present on row 4")
    expect(detail).to_contain_text("Row 4 of 4")
    close.click()
    press("198.51.100.221")
    expect(body).to_contain_text("Different prefixes")
    expect(body).to_contain_text("Null0")
    expect(body.locator(".fib")).to_contain_text("Drop")
    target.fill("")
    expect(p.locator("#ffSave")).to_have_count(0)
    view("inventory")
    expect(pane).not_to_be_visible()
    expect(p.locator("#export")).to_have_text("Export CSV")
    view("forwarding")
    measure()
    open_local(opts.paged)
    for case in comparisons:
        if case["folder"] == "paged":
            expected = case["value"]
            verify_case(expected)
            (path,) = expected["forwarding"]["paths"]
            body.locator(".fib .ffPath").click()
            expect(detail).to_contain_text(f"Row {path['row']} of 1200")
            if path["marked"]:
                expect(detail).to_contain_text("Source asterisk")
            else:
                expect(detail).not_to_contain_text("Source asterisk")
            close.click()
    open_local(opts.paired)
    view("changes")
    p.locator("#query").fill("fib")
    row = rows.filter(has_text="Rows changed")
    expect(row).to_have_count(1)
    row.get_by_text("Compare →", exact=True).click()
    expect(detail).to_contain_text("Asterisk placement changed")
    detail.get_by_text("After · 203.0.113.0/24 →", exact=True).click()
    expect(detail).to_contain_text("Source asterisk")
    close.click()
    view("forwarding")
    press("203.0.113.85")
    expect(body).to_contain_text("Asterisk in source")
    p.locator("#snapshotPicker").select_option("0")
    expect(body).not_to_contain_text("Asterisk in source")
    expect(body).to_contain_text("Different next hops")
    open_local(opts.mixed)
    p.locator("#snapshotPicker").select_option("0")
    expect(pane).not_to_be_visible()
    view("chassis")
    expect(p.locator(".jcWire")).to_have_count(2)
    p.locator("#snapshotPicker").select_option("1")
    view("forwarding")
    expect(pane).to_be_visible()
    expect(p.locator("#jcPane")).not_to_be_visible()
    open_local(opts.sources)
    expect(p.locator(".result")).to_have_count(7)
    p.locator("#search").fill("cef_detail")
    expect(p.locator(".result")).to_have_count(2)
    expect(detail).to_contain_text("show ip cef detail")
    expect(detail).to_contain_text("Exact CLI · row 185")
    p.locator("#search").fill("forwarding_adjacency")
    expect(p.locator(".result")).to_have_count(1)
    expect(detail).to_contain_text("No exact CLI row")
    measure()
    assert not errors and requests == visited, (errors, requests, visited)
    p.close()
    print(
        f"{width}x{height} passed. {len(visited)} reports. All 12 JSON results matched the CLI. Markers, page edges, gaps, adjacency and change evidence checked."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions for this browser verification")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    for key in ("queries", "paired", "paged", "mixed", "sources"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        chromium = pw.chromium.launch(executable_path=args.chromium, headless=True)
        for size in ((1480, 1070), (1024, 768), (390, 844)):
            exercise(chromium, args, *size)
        chromium.close()
