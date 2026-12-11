"""Optional Playwright acceptance test on a generated campus report. No live devices."""

import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright


def exercise(browser, target, width, height):
    errors, requests = [], []
    page = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    page.set_default_timeout(6000)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda r: requests.append(r.url))
    page.goto(target)

    def view(name):
        page.locator("#views").get_by_text(name, exact=False).click()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), name

    assert "Partial" in page.locator("#summary").inner_text()
    assert page.locator("#table tbody tr").count() == 4
    page.locator("#filter").select_option("partial")
    assert page.locator("#table tbody tr").count() == 1
    view("Topology")
    assert page.locator(".segment").count() == 3
    page.locator(".segment").first.click()
    assert "lldp" in page.locator("#detail h3").inner_text()
    page.locator("#detail input").fill("floor-01")
    assert page.locator("#detail tbody tr").count() == 1
    page.locator("#close").click()
    page.locator("#focusDevice").select_option("floor-01")
    assert page.locator(".segment").count() == 1
    view("Neighbors")
    assert page.locator("#table tbody tr").count() == 6
    page.locator("#query").fill("floor-02")
    assert page.locator("#table tbody tr").count() == 2
    view("Collection gaps")
    page.locator("#table").get_by_text("floor-03", exact=True).click()
    assert "missing_capture" in page.locator("#detail").inner_text()
    page.keyboard.press("Escape")
    view("Search data")
    page.locator("#query").fill("02:00:00:00:00:01")
    assert page.locator("#table tbody tr").count() == 5
    page.locator("#table").get_by_text("Inspect row", exact=False).first.click()
    assert page.locator("#detail tbody tr").count() == 1
    page.locator("#detail").get_by_text("Show all rows", exact=True).click()
    page.keyboard.press("Escape")
    assert not errors, errors
    assert requests == [target], requests
    page.close()
    print(f"{width} by {height} passed offline with one local file request.")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions must be enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("--chromium", type=Path)
    args = parser.parse_args()
    with sync_playwright() as api:
        browser = api.chromium.launch(executable_path=args.chromium, headless=True)
        try:
            for width, height in [(1420, 915), (390, 844)]:
                exercise(browser, args.report.resolve(strict=True).as_uri(), width, height)
        finally:
            browser.close()
