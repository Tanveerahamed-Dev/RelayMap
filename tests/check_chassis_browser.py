"""Reject incorrect labels, cross-device joins and untraceable Junos report links."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, opts, width, height):
    p = browser.new_page(offline=True, viewport={"width": width, "height": height})
    p.set_default_timeout(4500)
    errors, requests, visited = [], [], []
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    p.on("request", lambda req: requests.append(req.url))
    table = p.locator("#table")
    rows = table.locator("tbody tr")
    detail = p.locator("#detail")
    menu = p.locator("#jcOwner")
    links = p.locator(".jcWire")
    nodes = p.locator(".jcNode")
    search = p.locator("#query")
    scope = p.locator("#filter")
    titles = p.locator("#modalTitle")
    proof = p.locator(".jcRef")
    summary = p.locator("#summary")

    def measure():
        assert p.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def local(folder):
        url = (folder / "report.html").resolve(strict=True).as_uri()
        visited.append(url)
        p.goto(url)
        measure()

    def view(key):
        if p.locator("#mobileMenu").is_visible():
            p.locator("#mobileMenu").click()
        p.locator('#views [data-view="' + key + '"]').click()
        measure()

    def tab(key):
        choice = p.locator("#jc-" + key)
        choice.click()
        expect(choice).to_have_attribute("aria-pressed", "true")
        measure()

    def leave():
        p.keyboard.press("Escape")
        expect(p.locator("#inspector")).not_to_be_visible()

    def export():
        with p.expect_download() as save:
            p.locator("#export").click()
        return list(
            csv.DictReader(io.StringIO(save.value.path().read_text("utf-8-sig")))
        )

    local(opts.folder)
    data = json.loads((opts.folder / "snapshot.json").read_bytes())
    digest = data["devices"][0]["results"][1]["sha256"]
    expect(p.locator("#title")).to_have_text("Junos chassis")
    expect(summary).to_contain_text("Review needed")
    expect(menu).to_have_value("edge-stack")
    expect(rows).to_have_count(2)
    expect(links).to_have_count(2)
    expect(nodes).to_have_count(3)
    expect(p.locator("#jc-versions span")).to_have_text("—")
    assert [
        (r["Member A"], r["Interface A"], r["Member B"], r["Interface B"])
        for r in export()
    ] == [("0", "vcp-0", "1", "vcp-1"), ("1", "vcp-0", "2", "vcp-1")]
    if width >= 1400:
        assert table.locator(".scroll").evaluate("n=>n.scrollWidth<=n.clientWidth+1")
    nodes.first.press("Enter")
    expect(titles).to_have_text("Member 0")
    expect(detail).to_contain_text("DEMO0001")
    expect(proof).to_have_count(1)
    leave()
    links.first.press("Enter")
    expect(titles).to_have_text("Pair 0 ↔ 1")
    expect(proof).to_have_count(10)
    expect(detail).to_contain_text(digest)
    detail.locator('[data-source="vc_ports"]').first.click()
    expect(titles).to_have_text("edge-stack")
    expect(detail).to_contain_text("Row 1 of 6")
    expect(detail).to_contain_text("show virtual-chassis vc-port all-members")
    expect(detail).to_contain_text(digest)
    leave()
    p.locator(".jcAttention").click()
    expect(detail).to_contain_text("Peer port is not up")
    expect(proof).to_have_count(4)
    detail.locator('[data-source="vc_ports"]').last.click()
    expect(detail).to_contain_text("Row 5 of 6")
    expect(detail).to_contain_text("Down")
    leave()
    tab("ports")
    expect(rows).to_have_count(6)
    scope.select_option("peer_port_not_up")
    expect(rows).to_have_count(1)
    exported = export()
    assert (
        exported[0]["Local port"] == "vcp-1"
        and exported[0]["FPC"] == "0"
        and exported[0]["Peer ID"] == "2"
    )
    tab("members")
    search.fill("DEMO0003")
    expect(rows).to_have_count(1)
    expect(table).to_contain_text("Linecard")
    tab("observers")
    expect(rows).to_have_count(3)
    expect(table.get_by_text("Observers agree", exact=True)).to_have_count(3)
    rows.first.locator("td button").first.click()
    expect(proof).to_have_count(3)
    expect(detail).to_contain_text("fpc0, fpc1, fpc2")
    leave()
    tab("review")
    expect(rows).to_have_count(1)
    tab("versions")
    expect(p.locator("#jcPane")).to_contain_text("Table unavailable")
    expect(rows).to_have_count(0)
    menu.select_option("lab-pair")
    expect(links).to_have_count(0)
    expect(nodes).to_have_count(0)
    expect(rows).to_have_count(2)
    expect(p.locator("#jc-versions")).to_have_attribute("aria-pressed", "true")
    assert [r["Section"] for r in export()] == ["fpc0", "fpc1"]
    rows.last.locator("button").first.click()
    expect(titles).to_have_text("fpc1")
    expect(detail).to_contain_text("Version only")
    expect(proof).to_have_count(1)
    proof.first.click()
    expect(titles).to_have_text("lab-pair")
    expect(detail).to_contain_text("Row 2 of 2")
    leave()
    view("review")
    expect(rows).to_have_count(1)
    expect(table).to_contain_text("Peer port not up")
    view("components")
    expect(rows).to_have_count(3)
    view("inventory")
    expect(rows).to_have_count(2)
    if opts.paired:
        local(opts.paired)
        expect(links).to_have_count(2)
        picker = p.locator("#snapshotPicker")
        picker.select_option("0")
        expect(links).to_have_count(3)
        expect(p.locator(".jcAttention")).to_have_count(0)
        picker.select_option("1")
        expect(links).to_have_count(2)
        view("changes")
        expect(table).to_contain_text("Rows changed")
    if opts.conflict:
        local(opts.conflict)
        expect(nodes).to_have_count(3)
        expect(links).to_have_count(0)
        tab("observers")
        expect(table).to_contain_text("Observers disagree")
        tab("pairs")
        expect(rows).to_have_count(0)
        expect(p.locator("#export")).to_be_disabled()
    if opts.missing:
        local(opts.missing)
        expect(links).to_have_count(0)
        tab("coverage")
        expect(rows).to_have_count(3)
        expect(table).to_contain_text("Missing capture")
        expect(p.locator("#jc-observers span")).to_have_text("—")
    if opts.mixed:
        local(opts.mixed)
        picker = p.locator("#snapshotPicker")
        picker.select_option("0")
        expect(p.locator("#jcPane")).not_to_be_visible()
        view("apic")
        expect(rows).to_have_count(5)
        picker.select_option("1")
        expect(p.locator("#aciPane")).not_to_be_visible()
        view("chassis")
        expect(links).to_have_count(2)
        view("changes")
        expect(p.locator("#hint")).to_contain_text("Controller source changed")
    if opts.sources:
        local(opts.sources)
        expect(p.locator(".result")).to_have_count(4)
        p.locator("#search").fill("all-members")
        expect(p.locator(".result")).to_have_count(1)
        expect(detail).to_contain_text("Exact CLI · row 175")
        expect(detail).to_contain_text("neighbor_interface")
        measure()
    assert not errors and requests == visited, (errors, requests, visited)
    p.close()
    print(
        f"{width}x{height} passed. {len(visited)} local documents. Reciprocal ports, proof positions, missing tables, CSV, source boundaries and observer conflict."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions to run this verifier")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    for key in ("paired", "conflict", "missing", "mixed", "sources"):
        parser.add_argument("--" + key, type=Path)
    parser.add_argument("--chromium")
    options = parser.parse_args()
    with sync_playwright() as api:
        browser = api.chromium.launch(executable_path=options.chromium, headless=True)
        for size in ((1470, 1000), (1024, 768), (390, 844)):
            exercise(browser, options, *size)
        browser.close()
