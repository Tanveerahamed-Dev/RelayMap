"""Exercise a synthetic IOS health import in the offline report."""

import argparse
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def check(browser, source, width):
    url = (source / "report.html").resolve(strict=True).as_uri()
    page = browser.new_page(viewport={"width": width, "height": 900}, offline=True)
    requests, errors = [], []
    page.on("request", lambda q: requests.append(q.url))
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(url)
    page.set_default_timeout(7000)
    run = json.loads(page.locator("#snapshot").text_content())["runs"][0]
    (device,) = run["devices"]
    assert [r["dataset"] for r in device["results"]] == ["memory", "clock", "ntp"]
    assert [len(r["rows"]) for r in device["results"]] == [3, 1, 2]
    compact = page.locator("#mobileMenu")
    if compact.is_visible():
        compact.click()
    page.locator('#views [data-view="inventory"]').click()
    # Compact inventory presents the device name as the evidence action.
    trigger = device["name"] if width == 390 else "Inspect →"
    page.locator("#table").get_by_role("button", name=trigger, exact=True).click()
    panel = page.locator("#detail")
    for key, label, qualifier in (
        ("memory", "Memory pools", "used + free = total"),
        ("clock", "Clock marker", "asterisk"),
        ("ntp", "Association display", "1 of 2 rows report zero octal reach"),
    ):
        page.locator('#datasets [data-key="' + key + '"]').click()
        expect(panel).to_contain_text(label)
        expect(panel).to_contain_text(qualifier)
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth+1")
    assert not errors, errors
    assert requests == [url], requests
    page.close()
    print(width, "all three evidence panels passed offline")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        driver = pw.chromium.launch(headless=True, executable_path=args.chromium)
        for size in (1440, 1024, 390):
            check(driver, args.folder, size)
        driver.close()
