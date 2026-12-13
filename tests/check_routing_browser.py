"""Exercise the offline routing demo with no external requests or visible window."""

import argparse
import json
from pathlib import Path

from playwright.sync_api import sync_playwright

if __package__:
    from .browser_views import check_device_views, check_routing_interfaces
else:
    from browser_views import check_device_views, check_routing_interfaces


def exercise(browser, root, width, height):
    folder = root.resolve(strict=True)
    target = (folder / "report.html").as_uri()
    data = json.loads((folder / "snapshot.json").read_bytes())
    page = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    page.set_default_timeout(5500)
    errors = []
    requests = []
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.on(
        "console", lambda msg: errors.append(msg.text) if msg.type == "error" else None
    )
    page.on("request", lambda req: requests.append(req.url))
    page.goto(target)

    def select(view):
        if width <= 900:
            page.locator("#mobileMenu").click()
        item = page.locator(f'#views [data-view="{view}"]')
        item.click()
        assert item.get_attribute("aria-pressed") == "true"
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), view

    assert page.locator("#snapshotId").inner_text() == data["id"]
    check_device_views(page, "routing", "ipAddressReview")
    for view in page.locator("#views button").all():
        key = view.get_attribute("data-view")
        select(key)
        if key == "ipAddressReview":
            check_routing_interfaces(page, data)
    select("routing")
    assert page.locator("#count").inner_text() == "7 results"
    page.locator("#filter").select_option("skipped")
    assert page.locator("#table tbody tr").count() == 1
    assert "VRF not observed" in page.locator("#table").inner_text()
    page.locator("#table").get_by_text("Review VRFs", exact=False).click()
    assert page.locator("#detail h3").inner_text() == "vrfs"
    assert page.locator("#detail tbody tr").count() == 2
    page.keyboard.press("Escape")
    select("routing")
    page.locator("#table").get_by_text("BLUE", exact=False).first.click()
    assert page.locator("#pathStart").input_value() == "edge"
    assert page.locator("#pathVrf").input_value() == "BLUE"
    assert page.locator("#pathIP").evaluate("el=>el===document.activeElement")
    page.locator("#pathIP").fill("198.51.100.55")
    if width < 600:
        for field in ("#pathStart", "#pathIP", "#pathVrf"):
            assert page.locator(field).bounding_box()["width"] > 230
    page.get_by_text("Trace routes", exact=True).click()
    table = page.locator("#table")
    assert "Connected route" in table.inner_text() and "blue-gw" in table.inner_text()
    assert "red-gw" not in table.inner_text()
    table.get_by_text("Routing row", exact=False).first.click()
    assert "BLUE" in page.locator("#routingEvidence").inner_text()
    assert "198.51.100.0" in page.locator("#detail").inner_text()
    page.locator("#rawProof summary").click()
    page.locator("#rawProof input").set_input_files(folder / "raw" / "0-routes.RED.bin")
    page.locator("#rawProof").get_by_text("SHA-256 mismatch", exact=False).wait_for()
    assert not page.locator(".rawDisplay").is_visible()
    page.locator("#rawProof input").set_input_files(
        folder / "raw" / "0-routes.BLUE.bin"
    )
    page.locator(".rawDisplay").wait_for()
    assert "Routing Table: BLUE" in page.locator(".rawDisplay").inner_text()
    page.locator("#routingEvidence button").click()
    assert page.locator("#detail h3").inner_text() == "vrfs"
    assert page.locator("#detail tbody tr").count() == 1
    assert "BLUE" in page.locator("#detail").inner_text()
    page.keyboard.press("Escape")
    for name, reason in (("RED", "Connected route"), ("AMBER", "VRF not observed")):
        page.locator(f'#scopeOptions [data-scope="{name}"]').click()
        assert reason in table.inner_text(), table.inner_text()
        assert "blue-gw" not in table.inner_text()
        if name == "RED":
            assert "red-gw" in table.inner_text()
    page.locator("#pathVrf").fill("")
    page.get_by_text("Trace routes", exact=True).click()
    assert "Select VRF" in table.inner_text() and "BLUE" in table.inner_text()
    page.locator("#pathStart").select_option("blue-gw")
    assert page.locator("#scopeOptions button").count() == 1
    assert page.locator("#pathVrf").input_value() == ""
    page.get_by_text("Trace routes", exact=True).click()
    assert "Connected route" in table.inner_text()
    select("inventory")
    table.get_by_text("blue-gw", exact=True).click()
    trail = page.locator("#discoveryProof").inner_text()
    assert "Next hop in BLUE" in trail
    assert (
        "edge · Routes · BLUE · Row 1" in trail
        and "edge · Routes · BLUE · Row 2" in trail
    )
    page.locator("#discoveryProof button").first.click()
    assert "BLUE" in page.locator("#routingEvidence").inner_text()
    page.keyboard.press("Escape")
    assert not errors, errors
    assert requests == [target], requests
    page.close()
    print(
        f"{width} x {height} passed. 19 views, four IPv4 evidence links, "
        "scoped trace, matched and mismatched bytes, discovery trail."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        for width, height in ((1440, 960), (1024, 768), (390, 844)):
            exercise(browser, args.folder, width, height)
        browser.close()
