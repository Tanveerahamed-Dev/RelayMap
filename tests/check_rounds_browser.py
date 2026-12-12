"""Exercise history decisions, coverage, CSV and observed source links offline."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, folder, w, h, paired=None, blocked=None):
    page = browser.new_page(offline=True, viewport={"width": w, "height": h})
    page.set_default_timeout(8000)
    links, errors, requests = [], [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda r: requests.append(r.url))

    def open_local(path):
        links.append((path / "report.html").resolve(strict=True).as_uri())
        page.goto(links[-1])
        expect(page.locator("#title")).to_be_visible()

    def select(key):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        page.locator(f'#views button[data-view="{key}"]').click()
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def close():
        page.keyboard.press("Escape")

    def export():
        with page.expect_download() as job:
            page.locator("#export").click()
        return list(
            csv.DictReader(io.StringIO(job.value.path().read_text("utf-8-sig")))
        )

    rows = page.locator("#table tbody tr")
    panel = page.locator("#detail")
    earlier = folder / "before"
    current = folder / "after"
    original = json.loads((earlier / "snapshot.json").read_bytes())
    present = json.loads((current / "snapshot.json").read_bytes())
    open_local(current)
    expect(page.locator("#title")).to_have_text("Discovery rounds")
    assert rows.count() == 6
    expect(page.locator("#roundControls")).to_contain_text("1 of 2 confirmed")
    page.locator("#round-waiting").click()
    assert rows.count() == 3
    assert {r["Collection"] for r in export()} == {"not_scheduled"}
    rows.first.get_by_text("lab-01", exact=True).click()
    expect(panel).to_contain_text("No qualifying observation")
    close()
    page.locator("#round-1").click()
    assert rows.count() == 3
    page.locator("#filter").select_option("history_seed")
    table = export()
    assert len(table) == 2
    assert {r["Identity"] for r in table} == {"confirmed", "history_serial_changed"}
    page.locator("#query").fill("simflr")
    assert rows.count() == 1
    rows.first.get_by_text("floor-02", exact=True).click()
    expect(panel).to_contain_text("Serial changed")
    expect(panel).to_contain_text("No follow-up was permitted")
    expect(panel).to_contain_text(original["devices"][4]["results"][0]["sha256"])
    expect(panel).to_contain_text(present["devices"][4]["results"][0]["sha256"])
    panel.get_by_text("Version evidence →", exact=True).click()
    expect(panel).to_contain_text(present["devices"][4]["results"][0]["sha256"])
    expect(page.locator("#rawProof")).to_be_visible()
    close()
    page.locator("#roundControls").get_by_text("Review basis →", exact=True).click()
    expect(panel).to_contain_text(present["seed_history"]["sha256"])
    expect(panel).to_contain_text(present["seed_history"]["basis"]["sha256"])
    close()
    select("inventory")
    assert not page.locator("#roundControls").is_visible()
    page.locator("#extra").get_by_text("Review discovery →", exact=True).click()
    assert rows.count() == 6
    rows.filter(has_text="border-01").get_by_text("border-01", exact=True).first.click()
    expect(panel).to_contain_text("Identity confirmed")
    panel.get_by_text("Session evidence →", exact=True).click()
    expect(page.locator("#discoveryProof")).to_contain_text("History seed")
    close()
    open_local(earlier)
    expect(page.locator("#title")).to_have_text("Network inventory")
    select("rounds")
    assert not page.locator(".roundReview").count()
    page.locator("#round-2").click()
    assert rows.count() == 5
    rows.first.get_by_text("border-01", exact=True).click()
    expect(panel).to_contain_text("Earliest qualifying records")
    panel.get_by_text("Inspect row →", exact=True).first.click()
    expect(panel).to_contain_text(original["discovery"][1]["evidence"][0]["sha256"])
    close()
    if paired:
        open_local(paired)
        select("rounds")
        assert rows.count() == 6 and page.locator(".roundReview").is_visible()
        page.locator("#snapshotPicker").select_option("0")
        assert rows.count() == 6 and not page.locator(".roundReview").count()
        page.locator("#round-2").click()
        assert rows.count() == 5
        page.locator("#snapshotPicker").select_option("1")
        assert rows.count() == 6 and page.locator(".roundReview").is_visible()
    if blocked:
        open_local(blocked)
        select("rounds")
        rows.filter(has_text="border-01").get_by_text(
            "border-01", exact=True
        ).first.click()
        expect(panel).to_contain_text("Conflicting identities")
        panel.get_by_text("Inspect row →", exact=True).first.click()
        trigger = json.loads((blocked / "snapshot.json").read_bytes())["discovery"][1][
            "blocked"
        ][0]
        expect(panel).to_contain_text(trigger["sha256"])
        close()
    assert requests == links and not errors, (requests, errors)
    page.close()
    print(
        f"{w}x{h} passed. {len(links)} local reports, CSV, two hashes, role switches, identity stop and discovery row links."
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("folder", type=Path)
    p.add_argument("--paired", type=Path)
    p.add_argument("--blocked", type=Path)
    p.add_argument("--chromium")
    args = p.parse_args()
    with sync_playwright() as api:
        driver = api.chromium.launch(executable_path=args.chromium)
        for w, h in ((1540, 1080), (1024, 768), (390, 844)):
            exercise(driver, args.folder, w, h, args.paired, args.blocked)
        driver.close()
