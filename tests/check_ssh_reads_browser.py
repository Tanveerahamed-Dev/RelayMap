"""Check two locally recorded loopback transcripts in an offline Chromium context."""

import argparse
import csv
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, root, w, h):
    page = browser.new_page(offline=True, viewport={"width": w, "height": h})
    page.set_default_timeout(7500)
    errors, requests, pages = [], [], []
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda r: requests.append(r.url))
    table = page.locator("#table")
    rows = page.locator("#table tbody tr")
    modal = page.locator("#detail")

    def select(key):
        if page.locator("#mobileMenu").is_visible():
            page.locator("#mobileMenu").click()
        page.locator(f'#views [data-view="{key}"]').click()
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def export():
        with page.expect_download() as job:
            page.locator("#export").click()
        return list(
            csv.DictReader(io.StringIO(job.value.path().read_text("utf-8-sig")))
        )

    for name, code, caption in [
        ("idle", "ssh_idle_timeout", "Idle timeout"),
        ("deadline", "time_limit", "Total timeout"),
    ]:
        folder = root / name
        source = json.loads((folder / "snapshot.json").read_bytes())
        evidence = source["devices"][0]["results"][0]
        uri = (folder / "report.html").resolve(strict=True).as_uri()
        pages.append(uri)
        page.goto(uri)
        page.locator("#extra").get_by_text("SSH responses →", exact=True).click()
        expect(page.locator("#title")).to_have_text("SSH responses")
        assert rows.count() == 4 and page.evaluate(
            "document.documentElement.scrollWidth<=innerWidth"
        )
        expect(page.locator("#readsPanel")).to_contain_text("500 ms")
        expect(page.locator("#readsPanel")).to_contain_text("850 ms")
        expect(table).to_contain_text(caption)
        values = export()
        assert len(values) == 4 and values[0]["Read outcome"] == "after_candidate"
        assert values[0]["Resumptions"] == "1" and values[0]["Body bytes"] == "309"
        assert values[2]["Read outcome"] == code and values[2]["Body bytes"] == ""
        assert values[3]["Read outcome"] == "not_sent" and values[3]["Chunks"] == ""
        page.locator("#filter").select_option("after_candidate")
        assert rows.count() == 1
        rows.first.get_by_text("Version", exact=True).click()
        expect(modal).to_contain_text(evidence["sha256"])
        expect(modal).to_contain_text("The device sent more data")
        modal.get_by_text("Collection evidence →", exact=True).click()
        page.locator("#rawProof summary").click()
        page.locator("#rawProof input").set_input_files(folder / "raw/0-version.bin")
        expect(modal).to_contain_text("SHA-256 verified")
        page.keyboard.press("Escape")
        page.locator("#filter").select_option(code)
        rows.first.get_by_text("Interfaces", exact=True).click()
        expect(modal).to_contain_text("No complete response")
        assert not modal.locator(".hash").count()
        page.keyboard.press("Escape")
        select("connections")
        assert not page.locator("#readsPanel").is_visible()
        select("sshReads")
        page.locator("#query").fill("lldp")
        assert rows.count() == 1
    comparison = (root / "comparison" / "report.html").resolve(strict=True).as_uri()
    pages.append(comparison)
    page.goto(comparison)
    select("sshReads")
    expect(table).to_contain_text("Total timeout")
    page.locator("#snapshotPicker").select_option("0")
    expect(table).to_contain_text("Idle timeout")
    assert requests == pages and not errors, (requests, errors)
    page.close()
    print(
        f"{w}x{h} passed offline. Two limit outcomes, prompt continuation, no partial file, raw hash, filters, CSV and paired reports."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as api:
        browser = api.chromium.launch(executable_path=args.chromium)
        for w, h in ((1540, 1080), (1024, 768), (390, 844)):
            exercise(browser, args.folder, w, h)
        browser.close()
