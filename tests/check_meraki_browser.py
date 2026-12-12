"""Exercise Dashboard evidence offline in Chromium at desktop, tablet and mobile widths."""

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
    page.set_default_timeout(4500)
    errors = []
    requests = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda req: requests.append(req.url))
    page.goto(target)

    def select(view):
        if width <= 900:
            page.locator("#mobileMenu").click()
        control = page.locator(f'#views [data-view="{view}"]')
        control.click()
        assert control.get_attribute("aria-pressed") == "true"
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), view

    assert page.locator("#snapshotId").inner_text() == snapshot["id"]
    assert page.locator("#summary").inner_text() == "Partial coverage"
    assert page.locator("#views button").count() == 18
    assert "DEMO-SOUTH" in page.locator("#controllerNotice").inner_text()
    page.locator("#details").click()
    assert "Direct device sessions" in page.locator("#detail").inner_text()
    page.keyboard.press("Escape")
    for view, count in {
        "inventory": 4,
        "availability": 4,
        "apiPorts": 6,
        "uplinks": 4,
        "stacks": 1,
        "requests": 18,
        "issues": 3,
        "gaps": 2,
        "neighbors": 4,
        "interfaces": 6,
        "addresses": 8,
        "components": 4,
        "tables": 4,
        "review": 4,
        "checks": 0,
        "changes": 0,
        "search": 25,
    }.items():
        select(view)
        assert page.locator("#count").inner_text() == f"{count} result" + (
            "" if count == 1 else "s"
        ), view
    select("inventory")
    page.locator("#table").get_by_text("DEMO-CORE-0001", exact=True).click()
    assert "DEMO-NORTH" in page.locator("#controllerProof").inner_text()
    assert "Login address" not in page.locator("#detail").inner_text()
    page.get_by_text("View assignment", exact=False).click()
    page.locator("#controllerProof button").click()
    assert page.locator("#modalTitle").inner_text() == "Request 1"
    assert (
        snapshot["controller"]["requests"][0]["received_sha256"]
        in page.locator("#detail").inner_text()
    )
    page.locator("#rawProof summary").click()
    picker = page.locator("#rawProof input")
    picker.set_input_files(folder / "responses" / "2.json")
    page.locator("#rawProof").get_by_text("SHA-256 mismatch", exact=False).wait_for()
    assert not page.locator(".rawDisplay").is_visible()
    picker.set_input_files(folder / "responses" / "1.json")
    page.locator(".rawDisplay").wait_for()
    assert "DEMO-CORE-0001" in page.locator(".rawDisplay").inner_text()
    assert "SHA-256 verified" in page.locator("#rawProof").inner_text()
    page.keyboard.press("Escape")
    select("apiPorts")
    page.locator("#query").fill("DEMO-CORE-0001")
    assert page.locator("#table tbody tr").count() == 2
    page.locator("#table tbody").get_by_text("Config", exact=True).first.click()
    assert "port_config" in page.locator("#detail").inner_text()
    page.locator("#detail").get_by_text("Show all rows", exact=True).click()
    page.locator("#controllerProof button").wait_for()
    page.keyboard.press("Escape")
    select("issues")
    page.locator("#filter").select_option("source_port_conflict")
    assert page.locator("#table tbody tr").count() == 1
    assert "Conflicting source port" in page.locator("#table").inner_text()
    select("requests")
    page.locator("#filter").select_option("getDeviceLldpCdp")
    assert page.locator("#table tbody tr").count() == 4
    with page.expect_download() as event:
        page.locator("#export").click()
    data = event.value.path().read_text("utf-8-sig")
    rows = list(csv.reader(io.StringIO(data)))
    assert len(rows) == 5 and "getDeviceLldpCdp" in rows[1]
    assert "Authorization" not in data and "startingAfter" not in data
    select("topology")
    assert page.locator(".segment").count() == 3
    page.locator(".segment").first.click()
    assert page.locator("#inspector").is_visible()
    page.keyboard.press("Escape")
    assert not errors, errors
    assert requests == [target], requests
    page.close()
    print(
        f"{width} x {height} passed. 18 views, request evidence, filters, topology, local CSV, no remote requests."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=args.chromium)
        for width, height in ((1440, 960), (1024, 768), (390, 844)):
            exercise(browser, args.folder, width, height)
        browser.close()
