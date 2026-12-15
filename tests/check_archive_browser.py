"""Browser acceptance for the locally generated archive demo. No network."""

import argparse
import hashlib
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, folder, width, height, previews=None):
    uri = (folder / "report.html").as_uri()
    page = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    page.set_default_timeout(6000)
    errors = []
    requests = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on(
        "console", lambda msg: errors.append(msg.text) if msg.type == "error" else None
    )
    page.on("request", lambda req: requests.append(req.url))

    def check_layout():
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth+1")
        assert not page.locator("script[src]").count()
        assert not page.locator("iframe").count()

    def tab(name):
        item = page.locator('[data-view="' + name + '"]')
        item.click()
        expect(item).to_have_attribute("aria-current", "page")
        check_layout()

    def shot(name):
        if previews is not None:
            page.screenshot(path=str(previews / f"{name}-{width}.png"))

    def positions():
        return page.locator(".graph g[role=button]").evaluate_all(
            "(all)=>Object.fromEntries(all.map(e=>[e.getAttribute('aria-label').split(' · ')[0],e.getAttribute('transform')]))"
        )

    page.goto(uri)
    recorded = json.loads((folder / "archive.json").read_bytes())
    assert json.loads(page.locator("#archive").text_content()) == recorded
    check_layout()
    expect(page.locator("h1")).to_have_text("Snapshot comparison")
    expect(page.locator(".metric strong")).to_have_text(["4", "19", "1", "3"])
    expect(page.locator(".graph line")).to_have_count(3)
    shot("overview")
    b = positions()
    assert len(b) == 4
    page.locator("#switch button").first.click()
    expect(page.locator(".metric strong")).to_have_text(["3", "15", "0", "2"])
    a = positions()
    assert len(a) == 3 and all(b[name] == point for name, point in a.items())
    page.locator("#switch button").last.click()
    page.locator("#receipt").click()
    detail = page.locator("#detail")
    expect(detail).to_contain_text(recorded["sources"][0]["source"]["sha256"])
    expect(detail).to_contain_text(recorded["sources"][1]["source"]["sha256"])
    page.keyboard.press("Escape")
    page.locator(".metric").nth(2).click()
    expect(page.locator("#filter-state")).to_have_value("held")
    expect(page.locator("#content .sheet tbody tr")).to_have_count(1)
    page.locator("#content .sheet tbody tr button").click()
    expect(detail).to_contain_text("Empty output")
    expect(detail).to_contain_text("floor-01")
    expect(detail).not_to_contain_text("Recover this table locally")
    page.locator("#close").click()
    tab("devices")
    page.locator("#search").fill("floor-01")
    expect(page.locator("#content .sheet tbody tr")).to_have_count(1)
    page.locator("#content .sheet tbody tr button").first.click()
    expect(detail).to_contain_text("Processed device tables")
    detail.get_by_role("button", name="View matched requests").click()
    expect(page.locator("#filter-device")).to_have_value("2")
    expect(page.locator("#content .sheet tbody tr")).to_have_count(5)
    page.locator("#search").fill("arp")
    page.locator("#content .sheet tbody tr button").first.click()
    expect(detail).to_contain_text("Same keys")
    expect(detail).to_contain_text("--device 2 --event 5")
    expect(detail).to_contain_text(
        recorded["sources"][1]["devices"][1]["events"][4]["rows_sha256"]
    )
    expect(detail.locator("a").first).to_have_attribute("rel", "noopener noreferrer")
    shot("request")
    pin = recorded["sources"][1]["source"]["sha256"]
    address = f"#at/current/2/5/{pin}"
    expect(detail.locator("a[data-position=event]")).to_have_attribute("href", address)
    page.locator("#close").click()
    # Exercise a detached file open, subsequent same-document changes,
    # and a wrong receipt. No inputs can supply an executable page URL.
    other = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    external = []
    other.on("request", lambda r: external.append(r.url))
    other.on("pageerror", lambda exc: errors.append(str(exc)))
    other.goto(uri + address)
    expect(other.locator("#detail")).to_contain_text("--device 2 --event 5")
    older = recorded["sources"][0]["source"]["sha256"]
    other.goto(uri + f"#at/earlier/1/0/{older}")
    expect(other.locator("#detail")).to_contain_text("Device record SHA-256")
    other.goto(uri + f"#at/current/1/0/{older}")
    expect(other.locator("#detail")).not_to_be_visible()
    other.goto(uri + f"#at/current/2/999999/{pin}")
    expect(other.locator("#detail")).not_to_be_visible()
    assert [v.split("#")[0] for v in external] == [uri]
    other.close()
    tab("events")
    page.get_by_role("button", name="Next", exact=True).click()
    expect(page.locator("#content .sheet tbody tr")).to_have_count(2)
    page.locator("#search").fill("no_results_expected")
    expect(page.locator(".empty")).to_have_count(1)
    page.get_by_role("button", name="Reset").click()
    expect(page.locator("#content .sheet tbody tr")).to_have_count(18)
    tab("links")
    page.locator("#filter-device").select_option("4")
    expect(page.locator(".graph line")).to_have_count(1)
    expect(page.locator("#content .sheet tbody tr")).to_have_count(1)
    page.locator("#content .sheet tbody tr button").click()
    expect(detail).to_contain_text("Endpoint B")
    expect(detail).to_contain_text("floor-03")
    page.keyboard.press("Escape")
    page.get_by_role("button", name="Reset").click()
    expect(page.locator(".graph line")).to_have_count(3)
    node = page.locator(".graph g[role=button]").first
    node.focus()
    page.keyboard.press("Enter")
    expect(detail).to_contain_text("Device member")
    page.keyboard.press("Escape")
    tab("changes")
    page.locator("#filter-state").select_option("multiple_attempts")
    expect(page.locator("#content .sheet tbody tr")).to_have_count(1)
    page.locator("#content .sheet tbody tr button").click()
    expect(detail).to_contain_text("Later · 2 attempts")
    expect(detail).to_contain_text("Earlier · 1 attempt")
    page.keyboard.press("Escape")
    page.locator("#filter-state").select_option("later_only")
    expect(page.locator("#content .sheet tbody tr")).to_have_count(1)
    shot("changes")
    tab("coverage")
    expect(page.locator("#content")).to_contain_text("cisco@nx-os")
    expect(page.locator("#content")).to_contain_text("Collection task states")
    summary = page.locator("#reader-outcomes")
    expect(summary).to_contain_text("Verified zero")
    first = summary.locator("tbody tr").first
    name = first.locator("button").first.inner_text()
    family = first.locator("td").nth(1).inner_text()
    count = int(first.locator("td").nth(3).inner_text())
    first.locator("button").first.click()
    expect(page.locator("#filter-reader")).to_have_value(family + " / " + name)
    expect(page.locator("#content .sheet tbody tr")).to_have_count(count)
    expect(page.locator("#content .sheet tbody tr").first).to_contain_text(name)
    tab("coverage")
    tab("overview")
    assert requests == [uri], requests
    saved = (
        "devices.csv",
        "events.csv",
        "links.csv",
        "changes.csv",
        "coverage.csv",
        "readers.csv",
    )
    for name in saved:
        link = page.locator('a[download][href="' + name + '"]')
        with page.expect_download() as download:
            link.click()
        assert download.value.suggested_filename == name
        assert (
            hashlib.sha256(download.value.path().read_bytes()).digest()
            == hashlib.sha256((folder / name).read_bytes()).digest()
        )
    for name in ("archive.json", "archive-receipt.json", "archive.sha256"):
        link = page.locator('a[target="_blank"][href="' + name + '"]')
        expect(link).to_have_attribute("rel", "noopener noreferrer")
        with page.expect_popup() as popup:
            link.click()
        tab_page = popup.value
        expect(tab_page).to_have_url((folder / name).as_uri())
        tab_page.wait_for_load_state()
        body = tab_page.locator("body").inner_text().strip()
        if name.endswith(".json"):
            assert json.loads(body) == json.loads((folder / name).read_bytes())
        else:
            assert body == (folder / name).read_text("ascii").strip()
        tab_page.close()
        expect(page).to_have_url(uri)
    assert requests == [uri, *[(folder / name).as_uri() for name in saved]], requests
    assert not errors, errors
    page.close()
    print(
        f"{width}x{height} passed. Two source roles, graph positions, six views, evidence, filtering, six CSV downloads and three local receipt views."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path, help="comparison folder from archive demo")
    parser.add_argument("--chromium")
    parser.add_argument("--previews", type=Path)
    opts = parser.parse_args()
    if opts.previews:
        opts.previews.mkdir()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=opts.chromium, headless=True)
        for size in ((1440, 1024), (1024, 820), (390, 844)):
            exercise(
                browser, opts.folder.resolve(strict=True), *size, previews=opts.previews
            )
        browser.close()
