"""Exercise the simulated SD-WAN report and an optional earlier scope snapshot."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import sync_playwright


def exercise(browser, folder, width, height, pair):
    snap = json.loads((folder / "snapshot.json").read_bytes())
    page = browser.new_page(offline=True, viewport={"width": width, "height": height})
    page.set_default_timeout(7000)
    errors = []
    requests = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda r: requests.append(r.url))
    url = (folder / "report.html").resolve(strict=True).as_uri()
    page.goto(url)
    table = page.locator("#table")
    rows = table.locator("tbody tr")
    detail = page.locator("#detail")

    def choose(key):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        page.locator(f'#views [data-view="{key}"]').click()
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def tab(key, size):
        page.locator("#wan-" + key).click()
        assert rows.count() == size
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def export():
        with page.expect_download() as event:
            page.locator("#export").click()
        return list(
            csv.DictReader(
                io.StringIO(event.value.path().read_text(encoding="utf-8-sig"))
            )
        )

    def sha(name, key):
        device = next(d for d in snap["devices"] if d["name"] == name)
        return next(r["sha256"] for r in device["results"] if r["dataset"] == key)

    page.locator("#extra").get_by_text("Review SD-WAN →", exact=True).click()
    assert (
        rows.count() == 5 and page.locator("#title").inner_text() == "SD-WAN evidence"
    )
    assert "14 / 11 / 7" in page.locator("#controlDetail").inner_text()
    assert "Site 501" in page.locator("#controlDetail").inner_text()
    summary = export()
    assert summary[0]["Overlay"] == "" and summary[2]["Overlay"] == "1"
    assert summary[0]["Control rows"] == "2" and summary[0]["Installed"] == "11"
    page.locator("#controlDetail").get_by_text("Local · lte", exact=True).click()
    assert "Row 2 of 4" in detail.inner_text()
    assert sha("branch-01", "control_connections") in detail.inner_text()
    page.keyboard.press("Escape")
    page.locator("#filter").select_option("identity_conflict")
    assert rows.count() == 1 and "203.0.113.12" in rows.inner_text()
    rows.get_by_text("Inspect →", exact=True).click()
    assert "Rows needing review" in detail.inner_text() and "202" in detail.inner_text()
    detail.locator(".wanRef button").click()
    assert (
        "201" in detail.inner_text()
        and sha("record-02", "control_connections") in detail.inner_text()
    )
    page.keyboard.press("Escape")
    tab("control_connections", 7)
    controls = export()
    assert controls[0]["Local color"] == "mpls" and controls[0]["Remote color"] == ""
    assert controls[-1]["Local color"] == "" and controls[-1]["Remote color"] == "gold"
    page.locator("#wanDevice").select_option("branch-01")
    assert rows.count() == 4
    tab("arp", 4)
    page.locator("#query").fill("198.51.100.55")
    assert rows.count() == 2
    copies = export()
    assert {r["VPN"] for r in copies} == {"10", "20"}
    assert len({r["MAC"] for r in copies}) == 2
    page.locator("#wanVpn").select_option("10")
    assert rows.count() == 1
    rows.get_by_text("Inspect →", exact=True).click()
    assert "Same address, separate VPNs" in detail.inner_text()
    assert "VPN 10 · ge0/1" in detail.inner_text()
    detail.locator(".wanRef button").click()
    assert sha("branch-01", "interfaces") in detail.inner_text()
    page.keyboard.press("Escape")
    tab("interfaces", 1)
    assert "ge0/1" in table.inner_text()
    page.locator("#wanDevice").select_option("")
    assert rows.count() == 6
    tab("coverage", 8)
    assert sum(int(r["Rows"]) for r in export()) == 24
    tab("review", 3)
    assert "No control match" in table.inner_text()
    choose("interfaces")
    port_records = export()
    assert any(r["VPN"] == "512" for r in port_records)
    choose("addresses")
    assert len([r for r in export() if r["IP address"] == "198.51.100.1"]) == 2
    choose("endpoint")
    page.locator("#endpointQuery").fill("198.51.100.55")
    page.get_by_text("Find observations", exact=True).click()
    arp = table.locator(".localTable").first
    assert arp.locator("tbody tr").count() == 2
    assert (
        "VPN" in arp.inner_text()
        and "ge0/1" in arp.inner_text()
        and "ge0/2" in arp.inner_text()
    )
    choose("inventory")
    table.get_by_text("floor-01", exact=True).first.click()
    page.locator('#datasets [data-key="@session"]').click()
    evidence = page.locator("#discoveryProof")
    assert "vEdge ARP · VPN 10" in evidence.inner_text()
    evidence.locator("button").click()
    assert (
        sha("branch-01", "arp") in detail.inner_text()
        and "Row 1 of 4" in detail.inner_text()
    )
    page.keyboard.press("Escape")
    choose("gaps")
    assert rows.count() == 1 and "floor-02" in rows.inner_text()
    assert requests == [url] and not errors, (requests, errors)
    if pair:
        other = (pair / "report.html").resolve(strict=True).as_uri()
        page.goto(other)
        choose("vedge")
        assert rows.count() == 5
        page.locator("#snapshotPicker").select_option("0")
        assert page.locator('#views [data-view="vedge"]').count() == 0
        assert page.locator('#views [data-view="filters"]').count() == 1
        page.locator("#snapshotPicker").select_option("1")
        choose("vedge")
        assert rows.count() == 5 and requests == [url, other]
    assert not errors, errors
    print(
        f"{width}x{height} passed. Six SD-WAN tables, hashes, color direction, two VPNs, CSV, discovery and {len(requests)} local reports."
    )
    page.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--paired", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        for width, height in ((1640, 980), (1024, 768), (390, 844)):
            exercise(browser, args.folder, width, height, args.paired)
        browser.close()
