"""Offline operator acceptance for a grouped file import. Run after routing-demo --accounts."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import sync_playwright

if __package__:
    from .browser_views import check_device_views, check_routing_interfaces
else:
    from browser_views import check_device_views, check_routing_interfaces


def exercise(browser, folder, width, height):
    folder = folder.resolve(strict=True)
    document = (folder / "report.html").as_uri()
    snapshot = json.loads((folder / "snapshot.json").read_bytes())
    page = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    page.set_default_timeout(6000)
    errors = []
    requests = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda req: requests.append(req.url))
    page.goto(document)

    def select(view):
        if width <= 900:
            page.locator("#mobileMenu").click()
        item = page.locator(f'#views [data-view="{view}"]')
        item.click()
        assert item.get_attribute("aria-pressed") == "true"
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), view

    assert page.locator("#snapshotId").inner_text() == snapshot["id"]
    check_device_views(page, "routing", "accounts", "ipAddressReview")
    select("ipAddressReview")
    check_routing_interfaces(page, snapshot)
    select("rounds")
    assert page.locator("#table tbody tr").count() == 4
    select("accounts")
    assert page.locator("#count").inner_text() == "3 results"
    assert "Connection attempts" in page.locator("#metrics").inner_text()
    table = page.locator("#table")
    body = table.locator("tbody tr")
    assert body.count() == 3
    for r in body.all():
        assert r.locator("td").all_inner_texts()[3:7] == ["0", "0", "0", "0"]
    page.locator("#filter").select_option("ssh_key")
    assert body.count() == 2
    with page.expect_download() as event:
        page.locator("#export").click()
    values = list(
        csv.reader(io.StringIO(event.value.path().read_text(encoding="utf-8-sig")))
    )
    assert len(values) == 3 and sorted(r[0] for r in values[1:]) == ["Branch", "Campus"]
    assert all(r[1] == "ssh_key" for r in values[1:])
    select("accounts")
    table.get_by_text("Gateways", exact=True).click()
    assert page.locator("#detail tbody tr").count() == 2
    page.locator("#detail").get_by_text("blue-gw", exact=True).click()
    receipt = page.locator("#accountReceipt")
    assert "Gateways" in receipt.inner_text()
    assert "File import only" in receipt.inner_text()
    assert "Next hop in BLUE" in page.locator("#discoveryProof").inner_text()
    page.keyboard.press("Escape")
    select("connections")
    assert body.count() == 4
    table.get_by_text("Branch", exact=True).click()
    assert page.locator("#detail tbody tr").count() == 1
    assert "SSH key" in page.locator("#identity").inner_text()
    page.keyboard.press("Escape")
    select("routing")
    table.get_by_text("BLUE", exact=False).first.click()
    page.locator("#pathIP").fill("198.51.100.55")
    page.get_by_text("Trace routes", exact=True).click()
    assert "blue-gw" in table.inner_text()
    assert requests == [document], requests
    assert not errors, errors
    page.close()
    print(
        f"{width} x {height} passed. Three assignments, no contacts, method filter, "
        "CSV, four IPv4 evidence links, device links and scoped trace."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    options = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=options.chromium)
        for width, height in ((1440, 940), (1024, 768), (390, 844)):
            exercise(browser, options.folder, width, height)
        browser.close()
