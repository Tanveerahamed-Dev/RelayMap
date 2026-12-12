"""Separate two assigned sites and an SD-WAN Manager export at three screen sizes."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, folder, width, height):
    target = (folder / "report.html").resolve(strict=True).as_uri()
    model = json.loads((folder / "history.json").read_bytes())
    assert model["endpoints"] == 16 and len(model["runs"]) == 3
    assignments = {
        r["site_job"]["site"]: r["site_job"]["sha256"]
        for r in model["runs"]
        if "site_job" in r
    }
    assert set(assignments) == {"East", "West"}
    page = browser.new_page(offline=True, viewport={"width": width, "height": height})
    page.set_default_timeout(6500)
    errors, requests = [], []
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda req: requests.append(req.url))
    page.goto(target)
    grid = page.locator("#grid")
    rows = grid.locator("tbody tr")
    search = page.locator("#query")
    source = page.locator("#source")

    def select(view):
        page.locator(f'#views [data-view="{view}"]').click()
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def export():
        with page.expect_download() as job:
            page.locator("#export").click()
        return list(
            csv.DictReader(io.StringIO(job.value.path().read_text("utf-8-sig")))
        )

    source.select_option("files")
    select("timeline")
    expect(rows).to_have_count(12)
    search.fill("core-01")
    expect(rows).to_have_count(2)
    labels = {f"{k} / core-01" for k in assignments}
    data = export()
    assert {r["Device"] for r in data} == labels
    for row in data:
        assert sorted(list(row.values())[1:-1]) == ["complete", "outside"]
    for site, digest in assignments.items():
        row = rows.filter(has_text=site)
        expect(row).to_have_count(1)
        row.get_by_text("core-01", exact=True).click()
        expect(page.locator("#detail")).to_contain_text(digest)
        page.keyboard.press("Escape")
    select("compare")
    expect(rows).to_have_count(12)
    search.fill("core-01")
    expect(rows).to_have_count(2)
    assert {r["Device"] for r in export()} == labels
    expect(grid.get_by_text("Scope difference", exact=True)).to_have_count(2)
    select("timeline")
    source.select_option("manager_export")
    search.fill("")
    expect(rows).to_have_count(4)
    rows.first.locator("button").first.click()
    expect(page.locator("#detail")).to_contain_text("System IP")
    expect(page.locator("#detail")).to_contain_text("SD-WAN Manager")
    page.keyboard.press("Escape")
    assert requests == [target] and not errors, (requests, errors)
    page.close()
    print(
        f"{width}x{height} passed offline. Two sites, two job digests, no cross-site comparison, labeled CSV and four Manager records."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as api:
        browser = api.chromium.launch(executable_path=args.chromium)
        for width, height in ((1440, 985), (1024, 768), (390, 844)):
            exercise(browser, args.folder, width, height)
        browser.close()
