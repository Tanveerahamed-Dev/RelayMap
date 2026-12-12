"""Read only local demo files and downloads in an offline Chromium context."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import sync_playwright


def exercise(browser, folder, width, height):
    root = folder.resolve(strict=True)
    snap = json.loads((root / "snapshot.json").read_bytes())
    target = (root / "report.html").as_uri()
    page = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    page.set_default_timeout(6500)
    calls = []
    errors = []
    page.on("request", lambda req: calls.append(req.url))
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.goto(target)
    table = page.locator("#table")
    rows = table.locator("tbody tr")
    detail = page.locator("#detail")
    trace = page.locator("#vlanTrace")

    def select(key):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        page.locator(f'#views [data-view="{key}"]').click()
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def response(name, key):
        device = next(d for d in snap["devices"] if d["name"] == name)
        return next(item for item in device["results"] if item["dataset"] == key)

    def download():
        with page.expect_download() as event:
            page.locator("#export").click()
        return list(
            csv.DictReader(
                io.StringIO(event.value.path().read_text(encoding="utf-8-sig"))
            )
        )

    def tab(name, size):
        page.locator("#vlanTab-" + name).click()
        assert rows.count() == size
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    page.locator("#extra").get_by_text("Explore VLAN paths →", exact=True).click()
    assert page.locator("#title").inner_text() == "VLAN paths"
    assert page.locator("#summary").inner_text() == "Requested data parsed"
    assert page.locator("#vlanSelect").input_value() == "10"
    assert trace.locator(".vlanNode").all_inner_texts() == [
        "core-01",
        "relay-01",
        "access-01",
    ]
    assert rows.count() == 5
    trace.locator(".vlanStep").first.click()
    assert "Both ends observed" in detail.inner_text()
    for name in ("core-01", "relay-01"):
        for table_name in ("lldp", "ports", "switchports", "vlans", "stp", "stp_roots"):
            assert response(name, table_name)["sha256"] in detail.inner_text(), (
                name,
                table_name,
            )
    detail.get_by_text("core-01 · STP port states · row 1", exact=True).click()
    assert "Row 1 of 4" in detail.inner_text()
    assert response("core-01", "stp")["command"] in detail.inner_text()
    page.keyboard.press("Escape")
    page.locator("#filter").select_option("blocked")
    assert rows.count() == 1 and "STP blocked" in rows.inner_text()
    rows.get_by_text("Inspect →", exact=True).click()
    assert "STP blocked" in detail.inner_text() and "BLK" in detail.inner_text()
    page.keyboard.press("Escape")
    page.locator("#filter").select_option("conflict")
    assert rows.count() == 1 and "nexus-01" in rows.inner_text()
    exported = download()
    assert len(exported) == 1 and exported[0]["VLAN"] == "10"
    assert "native_mismatch" in json.loads(exported[0]["Reasons"])
    assert response("nexus-01", "lldp")["sha256"] in json.loads(
        exported[0]["Response hashes"]
    )
    rows.get_by_text("Inspect →", exact=True).click()
    assert "Different native VLANs" in detail.inner_text()
    assert "Ethernet1/1" in detail.inner_text()
    page.keyboard.press("Escape")
    page.locator("#vlanSwap").click()
    assert trace.locator(".vlanNode").all_inner_texts() == [
        "access-01",
        "relay-01",
        "core-01",
    ]
    page.locator("#vlanSwap").click()
    page.locator("#vlanSelect").select_option("20")
    assert trace.locator(".vlanNode").all_inner_texts() == ["core-01", "access-01"]
    assert "Gi1/0/2 → Gi1/0/1" in trace.inner_text()
    page.locator("#vlanEnd").select_option("closet-01")
    assert "Insufficient evidence" in trace.inner_text()
    page.locator("#vlanSelect").select_option("10")
    assert "Insufficient evidence" in trace.inner_text()
    tab("ports", 10)
    page.locator("#query").fill("closet-01")
    assert rows.count() == 1 and "Tagged" in table.inner_text()
    rows.get_by_text("gi1", exact=True).click()
    assert "No per-port STP binding" in detail.inner_text()
    assert response("closet-01", "switchports")["sha256"] in detail.inner_text()
    page.keyboard.press("Escape")
    tab("roots", 4)
    assert rows.first.inner_text().count("0200.00ff.0001") == 1
    rows.first.locator("button").last.click()
    assert response("core-01", "stp_roots")["sha256"] in detail.inner_text()
    page.keyboard.press("Escape")
    tab("coverage", 27)
    csv_rows = download()
    assert sum(int(row["Rows"]) for row in csv_rows) == 66
    assert all(
        r["SHA-256"] == response(r["Device"], r["Table"])["sha256"] for r in csv_rows
    )
    tab("links", 5)
    page.locator("#vlanEnd").select_option("access-01")
    assert "2 links" in trace.inner_text()
    page.locator("#vlanSelect").select_option("1")
    assert "Insufficient evidence" in trace.inner_text()
    select("inventory")
    assert page.locator("#summary").inner_text() == "Complete coverage"
    assert not page.locator("#vlanControls").is_visible()
    select("switching")
    assert page.locator("#vlanSelect").input_value() == "1"
    assert rows.count() == 5
    assert not errors, errors
    assert calls == [target], calls
    page.close()
    print(
        f"{width}x{height} passed. Two supported chains, unknown target, blocker, conflict, four tables, CSV and SHA-256."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        for width, height in ((1460, 1010), (1024, 768), (390, 844)):
            exercise(browser, args.folder, width, height)
        browser.close()
