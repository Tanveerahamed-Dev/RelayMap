"""Exercise three offline collection activity views at desktop and mobile sizes."""

import argparse
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, root, width, height):
    page = browser.new_page(offline=True, viewport={"width": width, "height": height})
    page.set_default_timeout(6000)
    seen, expected, errors = [], [], []
    page.on("request", lambda req: seen.append(req.url))
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.on(
        "console", lambda msg: errors.append(msg.text) if msg.type == "error" else None
    )

    def layout():
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        assert page.evaluate(
            "document.querySelector('#rows').scrollWidth<=document.querySelector('#rows').clientWidth+1"
        )
        assert page.evaluate(
            "document.querySelector('#detail').scrollWidth<=document.querySelector('#detail').clientWidth+1"
        )

    def open_local(name):
        path = (root / (name + ".html")).resolve(strict=True)
        expected.append(path.as_uri())
        page.goto(path.as_uri())
        layout()
        model = json.loads(page.locator("#data").text_content())
        assert len(model["recent"]) <= 2048
        assert model["phase"] == "sealed" and not model["degraded"]
        assert not model["discarded"]
        assert all(
            k not in json.dumps(model)
            for k in ("192.0.2.", "AMBER", "BLUE", "DEMO-", "edge-01", "access-01")
        )
        return model

    logs = page.locator(".record")
    inspector = page.locator("#detail")
    chooser = page.locator("#cursor")
    totals = page.locator("#totals b")
    doc = open_local("limits")
    events = doc["recent"]
    assert totals.all_text_contents() == ["3 / 3", "0", "11", "0", "5", "0"]
    expect(logs).to_have_count(len(events))
    assert int(chooser.input_value()) == next(
        i for i, e in enumerate(events) if e["stage"] == "withheld"
    )
    expect(inspector).to_contain_text("Withheld")
    expect(inspector).to_contain_text("not sent")
    page.locator("#aboutButton").click()
    expect(page.locator("#about")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator("#about")).not_to_be_visible()
    page.locator("#nextEvent").click()
    second = int(chooser.input_value())
    page.locator("#prevEvent").click()
    assert int(chooser.input_value()) == second - 1
    page.locator("#issue").click()
    assert int(chooser.input_value()) >= second
    page.locator("#query").fill("withheld")
    expect(logs).to_have_count(5)
    logs.last.click()
    expect(inspector).to_contain_text("A prerequisite")
    if width < 870:
        inspector.locator(".back").click()
    page.locator("#positions").click()
    expect(logs).to_have_count(3)
    expect(page.locator("#run")).to_be_disabled()
    logs.first.click()
    expect(inspector).to_contain_text("Device 1")
    inspector.locator(".pin button").click()
    expect(logs).to_have_count(sum(e["position"] == 1 for e in events))
    page.locator("#query").fill("no-results")
    expect(logs).to_have_count(0)
    expect(inspector).to_contain_text("No matching records")
    page.locator("#reset").click()
    chooser.focus()
    page.keyboard.press("Home")
    expect(chooser).to_have_value("0")
    expect(inspector).to_contain_text("Started")
    page.keyboard.press("End")
    expect(chooser).to_have_value(str(len(events) - 1))
    expect(inspector).to_contain_text("Snapshot sealed")
    assert page.evaluate("""() => {
        const chart=document.querySelector('#plot');
        const d=chart.getContext('2d').getImageData(0,0,chart.width,chart.height).data;
        return d.some((v,i)=>i%4===3&&v===255);
    }""")
    page.locator("#plot").click(position={"x": 1, "y": 12})
    assert int(chooser.input_value()) == 0
    layout()

    control = open_local("center")
    assert control["totals"]["stored"] == 10
    assert totals.all_text_contents() == ["10", "10", "10", "0", "0", "0"]
    expect(page.locator("#totals")).to_contain_text("Receipt issues")
    page.locator("#category").select_option("processed")
    expect(logs).to_have_count(10)
    logs.last.click()
    expect(inspector).to_contain_text("topology")
    expect(inspector).to_contain_text("Receipt saved")
    page.locator("#category").select_option("pending")
    expect(logs).to_have_count(0)
    expect(page.locator("#issue")).to_be_disabled()
    layout()

    history = open_local("refresh")
    assert history["run"] == 2
    assert totals.all_text_contents() == ["6 / 6", "4", "19", "0", "0", "0"]
    assert {e["run"] for e in history["recent"]} == {1, 2}
    page.locator("#run").select_option("1")
    expect(page.locator("#nextPage")).to_be_enabled()
    page.locator("#nextPage").click()
    expect(page.locator("#found")).to_contain_text("61")
    page.locator("#prevPage").click()
    page.locator("#run").select_option("2")
    page.locator("#query").fill("retained")
    expect(logs).to_have_count(4)
    expect(inspector).to_contain_text("did not open a new session")
    page.locator("#positions").click()
    expect(logs).to_have_count(6)
    layout()
    assert seen == expected and not errors, (seen, errors)
    page.close()
    print(
        f"{width}x{height} passed. Stage selection, chart, held requests, receipts, previous work, paging, search and three offline files."
    )


def main():
    if not __debug__:
        raise SystemExit("Enable assertions for this test.")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pl:
        browser = pl.chromium.launch(executable_path=args.chromium, headless=True)
        for w, h in ((1440, 968), (1024, 770), (390, 844)):
            exercise(browser, args.folder, w, h)
        browser.close()


if __name__ == "__main__":
    main()
