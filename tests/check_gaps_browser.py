"""Open the offline reports produced by tests.verify_gap_example."""

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def exercise(browser, root, width, height):
    p = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    p.set_default_timeout(7500)
    requests = []
    seen = []
    errors = []
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.on("console", lambda e: errors.append(e.text) if e.type == "error" else None)
    p.on("request", lambda e: requests.append(e.url))

    def layout():
        assert p.evaluate("document.documentElement.scrollWidth<=innerWidth")
        clipped = p.evaluate(
            """[...document.querySelectorAll('button,.card,section')].filter(el=>el.scrollWidth>el.clientWidth+3).map(el=>el.id||el.className)"""
        )
        assert not clipped, clipped
        assert not p.locator("script[src]").count()

    def visit(view):
        path = root / view / "report.html"
        url = path.resolve(strict=True).as_uri()
        seen.append(url)
        p.goto(url)
        layout()
        if view == "commands":
            return json.loads(p.locator("#evidence").text_content())
        data = json.loads(p.locator("#data").text_content())
        receipt = json.loads((path.parent / "followup.json").read_bytes())
        assert (
            hashlib.sha256(path.read_bytes()).hexdigest()
            == receipt["files"]["report.html"]["sha256"]
        )
        assert (
            hashlib.sha256((path.parent / "followup.json").read_bytes()).hexdigest()
            == (path.parent / "followup.sha256").read_text().strip()
        )
        assert data["selection_sha256"] == receipt["selection_sha256"]
        assert data["plan"] == json.loads((path.parent / "selection.json").read_bytes())
        if data["results"]:
            assert data["results"] == json.loads(
                (path.parent / "results.json").read_bytes()
            )
        return data

    def download(name):
        path = (root / name / "tables.csv").resolve(strict=True)
        seen.append(path.as_uri())
        with p.expect_download() as file:
            p.locator("a[download]").click()
        raw = file.value.path().read_bytes()
        assert raw == path.read_bytes()
        return list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))

    rows = p.locator("#rows button")
    detail = p.locator("#detail")
    paths = p.locator("#paths button")
    metrics = p.locator(".metric b")
    search = p.locator("#query")
    select = p.locator("#filter")
    proposal = visit("plan")
    assert proposal["results"] is None
    expect(paths).to_have_count(2)
    expect(paths.first).to_contain_text("Check required")
    expect(p.locator("#notice")).to_contain_text("local files only")
    expect(rows).to_have_count(3)
    assert [r["role"] for r in download("plan")] == ["support", "gap", "gap"]
    p.locator("#showProof").click()
    expect(p.locator("#proof")).to_contain_text(proposal["plan"]["job"]["sha256"])
    expect(p.locator("#proof")).to_contain_text(proposal["plan"]["prior_sha256"])
    layout()
    actual = visit("compared")
    assert actual["plan"] == proposal["plan"]
    assert metrics.all_text_contents() == ["2 / 2", "1 / 1", "3 / 51", "0"]
    expect(p.locator("#notice")).to_be_hidden()
    expect(paths).to_have_count(2)
    for idx, (name, number, source_pos) in enumerate(
        (("lab-01", 5, 1), ("floor-03", 3, 2))
    ):
        row = paths.nth(idx)
        expect(row).to_contain_text("New observation")
        expect(row).to_contain_text("row " + str(number))
        row.focus()
        row.press("Enter")
        expect(detail.locator("h2")).to_have_text(name)
        expected = actual["plan"]["tables"][source_pos]
        expect(detail.locator(".command")).to_have_text(expected["prior_command"])
        expect(detail).to_contain_text(
            actual["results"]["tables"][source_pos]["current_sha256"]
        )
        expect(detail).to_contain_text("Previous discovery")
        expect(detail).to_contain_text("Current discovery")
        expect(detail).to_contain_text("At this site")
        if width <= 940:
            expect(detail).to_be_focused()
        detail.locator(".jump").click()
        expect(detail.locator("h2")).to_have_text("core-01")
        if width <= 940:
            p.locator("#back").click()
            expect(rows.first).to_be_focused()
        layout()
    select.select_option("review")
    expect(rows).to_have_count(0)
    select.select_option("support")
    expect(rows).to_have_count(1)
    select.select_option("gap")
    expect(rows).to_have_count(2)
    search.fill("floor-03")
    expect(rows).to_have_count(1)
    expect(detail.locator("h2")).to_have_text("floor-03")
    assert [r["outcome"] for r in download("compared")] == [
        "accepted_support",
        "now_accepted",
        "now_accepted",
    ]
    search.fill("no-such-result")
    expect(detail).to_contain_text("No matching tables")
    p.locator("#reset").click()
    expect(rows).to_have_count(3)
    blocked = visit("withheld")
    assert blocked["plan"] == proposal["plan"]
    assert metrics.all_text_contents() == ["0 / 2", "0 / 1", "3 / 51", "0"]
    expect(p.locator("#notice")).to_contain_text("2 gaps still unresolved")
    expect(paths.first).to_contain_text("Not observed")
    paths.last.click()
    expect(detail).to_contain_text("not observed")
    expect(detail).not_to_contain_text("Current discovery")
    assert all(not r["current_sha256"] for r in download("withheld"))
    visit("one-result")
    expect(rows).to_have_count(2)
    expect(paths).to_have_count(1)
    expect(p.locator("#notice")).to_contain_text("outside this selection")
    held = visit("held")
    assert held["plan"]["job"] is None
    select.select_option("held")
    expect(rows).to_have_count(2)
    expect(detail).to_contain_text("no verified observation")
    expect(detail.locator(".command")).to_have_count(0)
    expect(p.locator("#chain")).to_be_hidden()
    visit("limits-result")
    select.select_option("gap")
    search.fill("routes.red")
    expect(rows).to_have_count(1)
    expect(detail).to_contain_text("Required VRF")
    expect(detail).to_contain_text("BGP ceiling")
    expect(detail).to_contain_text("40,000")
    expect(detail).to_contain_text("not sent")
    visit("vlan-result")
    search.fill("stp.30")
    expect(rows).to_have_count(1)
    expect(detail).to_contain_text("Active VLAN")
    expect(detail).to_contain_text("vlan not observed")
    visit("many")
    expect(rows).to_have_count(75)
    expect(p.locator("#page")).to_have_text("Page 1 of 3")
    p.locator("#next").click()
    p.locator("#next").click()
    expect(rows).to_have_count(10)
    expect(p.locator("#next")).to_be_disabled()
    rows.last.click()
    expect(detail.locator("h2")).to_have_text("demo-080")
    p.locator("#prev").click()
    expect(p.locator("#page")).to_have_text("Page 2 of 3")
    search.fill("demo-079")
    expect(rows).to_have_count(2)
    assert len(download("many")) == 160
    layout()
    source = visit("commands")
    assert source["overview"]["plan_sha256"] == proposal["plan"]["job"]["sha256"]
    expect(p.locator(".result")).to_have_count(3)
    for i, row in enumerate(proposal["plan"]["tables"]):
        p.locator(".result").nth(i).click()
        expect(p.locator("#detail")).to_contain_text(row["prior_command"])
    assert not errors, errors
    assert seen == requests, (seen, requests)
    p.close()
    print(
        f"{width}x{height} passed. Nine reports, two discovery outcomes, group and route limits, VLAN prerequisite, 160-row paging and four CSV downloads. Only local files."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Use normal assertions.")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium, headless=True)
        for size in ((1470, 1052), (1024, 788), (390, 844)):
            exercise(browser, args.folder, *size)
        browser.close()
