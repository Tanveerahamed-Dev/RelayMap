"""Inspect source coordinates, conflicts, earlier records and report switching offline."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, opts, w, h):
    p = browser.new_page(viewport={"width": w, "height": h}, offline=True)
    p.set_default_timeout(5800)
    errors, requests, documents = [], [], []
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    p.on("request", lambda r: requests.append(r.url))
    pane = p.locator("#edgePane")
    detail = p.locator("#detail")
    rows = p.locator("#table tbody tr")
    picker = p.locator("#edgePick")

    def layout():
        assert p.evaluate("document.documentElement.scrollWidth<=innerWidth")
        if pane.is_visible():
            assert pane.evaluate("s=>s.scrollWidth<=s.clientWidth+1")

    def open_view(location):
        file = (location / "report.html").resolve(strict=True).as_uri()
        documents.append(file)
        p.goto(file)
        layout()

    def view(key):
        if p.locator("#mobileMenu").is_visible():
            p.locator("#mobileMenu").click()
        p.locator(f'#views [data-view="{key}"]').click()
        layout()

    def tab(key):
        pane.locator(f'button[data-group="{key}"]').click()
        layout()

    def close():
        p.locator("#close").click()
        expect(p.locator("#inspector")).not_to_be_visible()

    def export():
        with p.expect_download() as waiting:
            p.locator("#export").click()
        return list(
            csv.DictReader(io.StringIO(waiting.value.path().read_text("utf-8-sig")))
        )

    open_view(opts.folder)
    p.locator("#extra").get_by_text("Cisco access →", exact=True).click()
    layout()
    source = json.loads((opts.folder / "snapshot.json").read_bytes())
    raw_entry = next(
        r for r in source["devices"][1]["results"] if r["dataset"] == "disabled_ports"
    )
    expect(picker).to_have_value("1")
    expect(pane).to_contain_text("Also reported connected")
    expect(pane).to_contain_text("bpduguard")
    expect(rows).to_have_count(5)
    expect(p.locator("#metrics")).to_contain_text("5 context gaps")
    pane.locator(".edgeNote button").click()
    expect(detail.locator(".edgeRef")).to_have_count(7)
    expect(detail).to_contain_text(raw_entry["sha256"])
    detail.locator('[data-source="disabled_ports"]').click()
    expect(detail).to_contain_text("bpduguard")
    detail.locator("#rawProof summary").click()
    detail.locator("#rawProof input").set_input_files(
        opts.folder / "raw/1-disabled_ports.bin"
    )
    expect(detail).to_contain_text("SHA-256 verified")
    close()
    picker.select_option("0")
    expect(pane).to_contain_text("Forwarding remains unverified")
    pane.locator(".edgeNote button").click()
    expect(detail.locator(".edgeRef")).to_have_count(6)
    assert {
        b.get_attribute("data-source") for b in detail.locator(".edgeRef").all()
    } == {"ap_summary", "ap_cdp", "version", "mac", "snooping", "ports"}
    detail.locator('[data-source="snooping"]').click()
    expect(detail).to_contain_text("192.0.2.41")
    close()
    picker.select_option("2")
    expect(pane).to_contain_text("No matching DHCP table available")
    picker.select_option("3")
    expect(pane).to_contain_text("Switch had no eligible session")
    picker.select_option("4")
    expect(pane).to_contain_text("No controller neighbor row")
    p.locator("#filter").select_option("aligned")
    expect(rows).to_have_count(1)
    (aligned,) = export()
    assert (
        aligned["Access point"] == "AP-Lobby"
        and aligned["Learned port"] == "Gi1/0/2"
        and aligned["VLAN"] == "20"
    )
    assert aligned["Ethernet MAC"] != aligned["Radio MAC"]
    tab("neighbors")
    expect(rows).to_have_count(4)
    tab("bindings")
    expect(rows).to_have_count(3)
    p.locator("#query").fill("GigabitEthernet1/0/19")
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("No matching MAC entry")
    tab("disabled")
    expect(rows).to_have_count(2)
    assert {row["Reported port"] for row in export()} == {"Gi1/0/7", "Eth1/1"}
    tab("coverage")
    expect(rows).to_have_count(5)
    assert all(r["Result"] == "ok" for r in export())
    tab("aps")
    view("inventory")
    expect(pane).not_to_be_visible()
    layout()

    open_view(opts.paired)
    view("campusAccess")
    p.locator("#filter").select_option("aligned")
    expect(rows).to_have_count(1)
    p.locator("#snapshotPicker").select_option("0")
    p.locator("#filter").select_option("aligned")
    expect(rows).to_have_count(2)
    p.locator("#snapshotPicker").select_option("1")
    expect(rows).to_have_count(5)
    expect(pane).to_contain_text("bpduguard")

    open_view(opts.mixed)
    view("campusAccess")
    p.locator("#snapshotPicker").select_option("0")
    expect(pane).not_to_be_visible()
    expect(p.locator('#views [data-view="campusAccess"]')).to_have_count(0)
    view("catalyst")
    expect(p.locator("#cc-links")).to_be_visible()
    p.locator("#snapshotPicker").select_option("1")
    view("campusAccess")
    expect(rows).to_have_count(5)

    open_view(opts.refresh)
    view("campusAccess")
    picker.select_option("0")
    expect(pane).to_contain_text("Earlier or recovered evidence")
    assert "Aligned" not in p.locator("#table").inner_text()
    layout()
    open_view(opts.sources)
    expect(p.locator("#detail")).to_contain_text("compact Cisco display")
    p.locator("#search").fill("disabled_ports")
    expect(p.locator(".result")).to_have_count(2)
    expect(p.locator("#detail")).to_contain_text("No identical CLI string")
    p.locator(".result").last.click()
    expect(p.locator("#detail")).to_contain_text("Exact CLI")
    layout()
    assert requests == documents and not errors, (requests, documents, errors)
    p.close()
    print(
        f"{w}x{h} passed. Five local reports, all access views, raw SHA-256, CSV, mixed time and provider checks."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions.")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    for key in ("paired", "mixed", "refresh", "sources"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        app = pw.chromium.launch(executable_path=args.chromium)
        for size in ((1540, 1020), (1024, 768), (390, 844)):
            exercise(app, args, *size)
        app.close()
