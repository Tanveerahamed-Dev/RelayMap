"""Validate the first, boundary, and last MAC rows of a generated capacity study."""

import argparse
import time
from pathlib import Path

from playwright.sync_api import sync_playwright


def check(browser, target, total, retained=None):
    page = browser.new_page(viewport={"width":1440,"height":900}, offline=True)
    errors, requests = [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda msg: errors.append(msg.text) if msg.type=="error" else None)
    page.on("request", lambda req: requests.append(req.url))
    page.set_default_timeout(60000)
    start = time.monotonic()
    page.goto(target)
    page.locator('#views [data-view="inventory"]').wait_for()
    print("Opened", total, "simulated MACs in", round(time.monotonic()-start, 3), "seconds.", flush=True)
    page.locator('#views [data-view="tables"]').click()
    page.locator('#filter').select_option('mac')
    assert page.locator("#count").inner_text() == f"{total:,} results"
    for n in [1, 1024, 1025, *([retained] if retained else []), total]:
        value = f"{n:08x}"
        mac = f"0200.{value[:4]}.{value[4:]}"
        page.locator("#query").fill(mac)
        assert page.locator("#count").inner_text() == "1 result"
        assert mac in page.locator("#table").inner_text()
        page.locator("#table").get_by_text("Inspect", exact=True).first.click()
        assert mac in page.locator("#detail").inner_text()
        assert page.locator("#detail tbody tr").count() == 1
        if retained:
            expected="Retained" if retained==n else "Selected"
            assert expected in page.locator("#ageProof").inner_text()
        page.keyboard.press("Escape")
    page.locator('#views [data-view="endpoint"]').click()
    page.locator("#endpointQuery").fill(mac)
    page.locator("#endpointQuery").press("Enter")
    assert page.locator("#table section").nth(1).locator("tbody tr").count() == 1
    assert not errors, errors
    assert requests == [target], requests
    print("First, boundary and last row drill-down, endpoint and offline policy passed.", flush=True)
    page.close()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions must be enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("expected_macs", type=int)
    parser.add_argument("--chromium", type=Path)
    parser.add_argument("--retained",type=int,help="also check the supplied retained MAC ordinal in a selective refresh")
    args = parser.parse_args()
    if args.expected_macs < 1025:
        parser.error("Use at least 1,025 MACs for the boundary check.")
    with sync_playwright() as api:
        chromium = api.chromium.launch(executable_path=args.chromium, headless=True)
        try:
            check(chromium, (args.folder/"report.html").resolve(strict=True).as_uri(), args.expected_macs,args.retained)
        finally:
            chromium.close()
