"""Offline five-run history acceptance in Chromium at three viewport sizes."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import sync_playwright


def exercise(browser, folder, width, height):
    folder = folder.resolve(strict=True)
    target = (folder / "report.html").as_uri()
    model = json.loads((folder / "history.json").read_bytes())
    assert len(model["runs"]) == 5
    page = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    page.set_default_timeout(6400)
    errors = []
    requests = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda r: requests.append(r.url))
    page.goto(target)

    def view(key):
        item = page.locator(f'#views [data-view="{key}"]')
        item.click()
        assert item.get_attribute("aria-pressed") == "true"
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), key

    def exported():
        with page.expect_download() as event:
            page.locator("#export").click()
        return list(csv.reader(io.StringIO(event.value.path().read_text("utf-8-sig"))))

    table = page.locator("#grid")
    rows = table.locator("tbody tr")
    query = page.locator("#query")
    filter_ = page.locator("#filter")
    view("timeline")
    assert rows.count() == 6
    assert page.locator("#runBar button").count() == 5
    assert "51 / 51" in page.locator("#summary").inner_text()
    assert table.get_by_text("Retained", exact=True).count() == 4
    assert table.get_by_text("Not observed", exact=True).count() == 5
    page.locator('[data-run="3"]').click()
    assert "10 / 51" in page.locator("#summary").inner_text()
    filter_.select_option("not_observed")
    assert rows.count() == 5
    query.fill("floor-01")
    assert rows.count() == 1
    data = exported()
    assert len(data) == 2 and data[1][0] == "floor-01"
    assert data[1][1:6] == [
        "complete",
        "retained",
        "complete",
        "not_observed",
        "complete",
    ]
    table.get_by_text("Retained", exact=True).click()
    assert model["runs"][0]["id"] in page.locator("#detail").inner_text()
    assert "earlier work" in page.locator("#detail").inner_text()
    page.keyboard.press("Escape")
    table.get_by_text("Not observed", exact=True).click()
    assert "Not observed" in page.locator("#detail").inner_text()
    page.keyboard.press("Escape")
    page.locator('[data-run="4"]').click()
    query.fill("SIMCORE0001")
    assert rows.count() == 1
    rows.first.get_by_text("core-01", exact=True).click()
    page.locator("#detail button").filter(has_text="bgp").first.click()
    digest = next(
        t for t in model["runs"][-1]["devices"][0]["tables"] if t["name"] == "bgp"
    )["rows_sha256"]
    assert digest in page.locator("#detail").inner_text()
    page.keyboard.press("Escape")
    view("compare")
    page.locator("#before").select_option("0")
    page.locator("#after").select_option("2")
    statuses = {"changed": 7, "same": 42, "lost": 2}
    for status, total in statuses.items():
        filter_.select_option(status)
        assert len(exported()) == total + 1, status
    rows.first.get_by_text("Review", exact=False).click()
    assert "Response digest" in page.locator("#detail").inner_text()
    page.keyboard.press("Escape")
    page.locator("#after").select_option("1")
    filter_.select_option("prior")
    assert rows.count() == 4
    rows.first.get_by_text("Review", exact=False).click()
    assert "No row comparison" in page.locator("#detail").inner_text()
    page.keyboard.press("Escape")
    view("snapshots")
    assert rows.count() == 5
    table.get_by_text("02-selective", exact=True).click()
    assert "Parent matched" in page.locator("#detail").inner_text()
    assert model["runs"][1]["sha256"] in page.locator("#detail").inner_text()
    page.locator("#detail").get_by_text("Show this run", exact=False).click()
    assert page.locator('[data-run="1"]').get_attribute("aria-pressed") == "true"
    assert "19 / 19" in page.locator("#summary").inner_text()
    view("review")
    assert rows.count() == 0
    assert page.locator("#export").is_disabled()
    assert page.evaluate("safeCell(' =1+3')") == chr(34) + chr(39) + " =1+3" + chr(34)
    assert not errors, errors
    assert requests == [target], requests
    page.close()
    print(
        f"{width} x {height} passed. 5 snapshots, 6 entries, 51 dataset comparisons, history hashes and CSV, local only."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        for width, height in ((1440, 985), (1024, 768), (390, 844)):
            exercise(browser, args.folder, width, height)
        browser.close()
