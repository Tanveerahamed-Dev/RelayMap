"""Exercise offline IPv4 evidence in an installed build, including paired replay."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def check(browser, folder, w, h):
    root = folder.parent
    page = browser.new_page(viewport={"width": w, "height": h}, offline=True)
    page.set_default_timeout(6500)
    requests, visited, errors = [], [], []
    page.on("request", lambda r: requests.append(r.url))
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)

    def layout():
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        assert not page.locator("script[src]").count()

    def opening(path):
        url = (path / "report.html").resolve(strict=True).as_uri()
        visited.append(url)
        page.goto(url)
        layout()

    def view(name):
        compact = page.locator("#mobileMenu")
        if compact.is_visible():
            compact.click()
        page.locator('#views [data-view="' + name + '"]').click()
        layout()

    def export():
        with page.expect_download() as saved:
            page.locator("#export").click()
        data = saved.value.path().read_bytes()
        return list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))

    opening(folder)
    data = json.loads(page.locator("#snapshot").text_content())["runs"][0]
    standard = json.loads((root / "Address-Evidence.json").read_bytes())
    assert data["ipv4"] == standard
    pane = page.locator("#ipaBody")
    picker = page.locator("#ipaPick")
    rows = page.locator("#table tbody tr")
    query = page.locator("#query")
    close = page.locator("#close")
    detail = page.locator("#detail")
    expect(pane).to_be_visible()
    expect(rows).to_have_count(8)
    expect(pane).to_contain_text("Different VRFs")
    expect(pane).to_contain_text("Different primary addresses")
    expect(pane).to_contain_text("Different protocol states")
    expect(picker).to_have_value("1")
    for position, entry in enumerate(standard["rows"]):
        picker.select_option(str(position))
        expect(picker).to_have_value(str(position))
        pane.locator(".ipaFoot button").click()
        refs = detail.locator(".ipaProof")
        expect(refs).to_have_count(len(entry["evidence"]))
        for i, source in enumerate(entry["evidence"]):
            expect(refs.nth(i)).to_contain_text(source["sha256"])
            expect(refs.nth(i)).to_contain_text("row " + str(source["row"]))
        if entry["interface"] == "Vlan20":
            expect(detail).to_contain_text("203.0.113.71")
            expect(detail).to_contain_text("ACL-IN")
        if entry["interface"] == "Tunnel5001":
            refs.first.click()
            expect(detail).to_contain_text("Row 3 of 5")
            expect(detail).to_contain_text("tunnel label")
            expect(detail).to_contain_text(entry["evidence"][0]["sha256"])
            detail.get_by_placeholder("Search all rows").fill("Vlan20")
            expect(detail.locator(".ipaContext")).not_to_contain_text(
                "Source context · row 3"
            )
        close.click()
        layout()
    picker.select_option("0")
    expect(pane).to_contain_text("198.51.100.1/24")
    expect(pane).to_contain_text("192.0.2.1/24")
    expect(pane).to_contain_text("203.0.113.70")
    pane.locator(".ipaCell").nth(1).get_by_role("button").click()
    expect(detail).to_contain_text("Row 1 of 3")
    expect(detail).to_contain_text("show ip vrf interfaces")
    close.click()
    query.fill("ACL-IN")
    expect(rows).to_have_count(1)
    query.fill("Tunnel5001")
    expect(rows).to_have_count(1)
    (tunnel,) = export()
    assert tunnel["Tunnel VRF"] == "BLUE" and tunnel["Interface VRF"] in ("", "—")
    query.fill("")
    page.locator("#filter").select_option("conflict")
    expect(rows).to_have_count(1)
    (result,) = export()
    assert result["Interface"] == "Vlan21" and "Different VRFs" in result["Reason"]
    pane.locator('[data-group="coverage"]').click()
    expect(rows).to_have_count(3)
    coverage = export()
    assert [item["SHA-256"] for item in coverage] == [
        r["sha256"] for r in standard["coverage"]
    ]
    view("inventory")
    expect(pane).not_to_be_visible()
    expect(page.locator("#summary")).not_to_contain_text("Review interface evidence")
    opening(root / "Address-Compare")
    view("changes")
    query.fill("ip_interfaces")
    change = rows.filter(has_text="Rows changed")
    expect(change).to_have_count(1)
    change.get_by_text("Compare →", exact=True).click()
    expect(detail).to_contain_text("IP context changed")
    expect(detail).to_contain_text("Tunnel5001")
    close.click()
    view("ipAddressReview")
    picker.select_option("2")
    expect(pane).to_contain_text("Tunnel VRF · BLUE")
    page.locator("#snapshotPicker").select_option("0")
    picker.select_option("2")
    expect(pane).to_contain_text("Interface VRF · BLUE")
    expect(pane).not_to_contain_text("Only a tunnel VRF")
    opening(root / "Address-Missing")
    expect(page.locator("#metrics")).to_contain_text("1 unavailable")
    expect(rows).to_have_count(7)
    opening(root / "Address-Refresh")
    expect(pane).to_contain_text("Retained or recovered evidence")
    page.locator("#filter").select_option("earlier")
    expect(rows).to_have_count(6)
    opening(root / "Address-Refused")
    view("gaps")
    expect(rows).to_have_count(1)
    opening(root / "Address-Sources")
    expect(page.locator(".result")).to_have_count(3)
    page.locator("#search").fill("vrf_interfaces")
    expect(page.locator(".result")).to_have_count(1)
    expect(detail).to_contain_text("show ip vrf interfaces")
    expect(detail).to_contain_text("No exact CLI row")
    layout()
    assert not errors, errors
    assert requests == visited, (requests, visited)
    page.close()
    print(
        f"{w}x{h} passed. Six address reports, all eight interface groups, ten source links, role-only change and three CSV downloads. No external requests."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Use normal assertions.")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    opts = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=opts.chromium, headless=True)
        for size in ((1480, 1040), (1024, 786), (390, 844)):
            check(browser, opts.folder, *size)
        browser.close()
