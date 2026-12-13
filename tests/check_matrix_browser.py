"""Exercise both directions of the offline family comparison without external requests."""

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def scenario(browser, root, w, h):
    p = browser.new_page(offline=True, viewport={"width": w, "height": h})
    p.set_default_timeout(8000)
    requests = []
    errors = []
    p.on("request", lambda req: requests.append(req.url))
    p.on("pageerror", lambda exc: errors.append(str(exc)))
    p.on(
        "console",
        lambda item: errors.append(item.text) if item.type == "error" else None,
    )

    def layout():
        assert p.evaluate("document.documentElement.scrollWidth<=innerWidth")
        assert not p.locator("script[src]").count()

    def find(row):
        p.locator("#row").fill(str(row))
        p.locator("#row").press("Enter")

    def family(name):
        p.locator('#families button[data-family="' + name + '"]').click()
        expect(p.locator("#review h2")).to_have_text(name)
        layout()

    source = (root / "report.html").resolve(strict=True).as_uri()
    coverage = (root / "coverage.html").resolve(strict=True).as_uri()
    p.goto(source)
    p.locator("#matrixLink").click()
    expect(p).to_have_url(coverage)
    metadata = json.loads((root / "sources.json").read_bytes())
    proof = json.loads(p.locator("#matrixData").text_content())
    assert proof["summary"] == metadata["overview"]["coverage"]
    assert proof["index_sha256"] == metadata["overview"]["index_sha256"]
    catalog = metadata["catalog"]
    original = json.loads((root / "source-receipt.json").read_bytes())
    assert (
        original["files"]["coverage.html"]["sha256"]
        == hashlib.sha256((root / "coverage.html").read_bytes()).hexdigest()
    )
    assert p.locator(".metric strong").all_text_contents() == [
        "214 / 1,719",
        "1,505",
        "493 / 2,697",
        "192 / 248",
    ]
    expect(p.locator("#families button")).to_have_count(23)
    family("cisco@ios-xe")
    assert p.locator(".lookup").evaluate(
        "(el)=>el.querySelector('label').offsetHeight<24 && el.querySelector('button').offsetHeight<46"
    )
    find(6)
    box = p.locator("#ruling")
    expect(box.locator(".cmd")).to_have_text("show ip interface")
    expect(box).to_contain_text("296")
    find(0)
    expect(box).to_contain_text("Enter a row number")
    find(300)
    expect(box.locator("a")).to_have_count(0)
    find(2)
    expect(box).to_contain_text("Bracketed form")
    expect(box.locator("a")).to_have_count(0)
    p.locator("#search").fill("no_such_family")
    expect(p.locator("#families button")).to_have_count(0)
    p.locator("#search").fill("cisco_ios")
    expect(p.locator("#families button")).to_have_count(2)
    p.locator("#reset").click()
    for option in ("name", "count", "gaps", "ratio", "rows"):
        p.locator("#order").select_option(option)
        expect(p.locator("#families button")).to_have_count(23)
    # Check every rendered position against the pinned record, independently
    # of the code used by the browser to assign colors and labels.
    seen = matches = 0
    for label, groups in catalog["family_positions"].items():
        family(label)
        classes = p.locator("#map button").evaluate_all(
            "(items)=>items.map(b=>[b.textContent,b.className])"
        )
        spec = catalog["families"][label]
        hit = {
            n
            for key in ("fixed", "native")
            for item in catalog[key]
            for link in item["matrix"]
            if link["family"] == label
            for n in link["rows"]
        }
        marks = {
            n
            for group in groups["cli"]
            if group["angle"] or group["square"]
            for n in group["rows"]
        }
        api = set(groups["api_only"])
        assert len(classes) == spec["rows"]
        for n, (text, color) in enumerate(classes, 1):
            assert text == str(n)
            expected = (
                "api"
                if n in api
                else "match"
                if n in hit
                else "notation"
                if n in marks
                else "other"
            )
            assert color == expected, (label, n)
        seen += len(classes)
        matches += len(hit)
        if api:
            find(min(api))
            expect(box).to_contain_text("API only")
            expect(box.locator("a")).to_have_count(0)
        if groups["dual"]:
            find(groups["dual"][0])
            expect(box).to_contain_text("CLI and API")
        link = p.locator("#review a").first
        expect(link).to_have_attribute("href", spec["url"])
        expect(link).to_have_attribute("rel", "noopener noreferrer")
        expect(link).to_have_attribute("referrerpolicy", "no-referrer")
    assert (seen, matches) == (2875, 493)
    family("juniper@junos")
    find(20)
    expect(box.locator("a")).to_have_count(2)
    family("cisco@ios")
    find(126)
    expect(box).to_contain_text("No exact match")
    expect(box.locator("a")).to_have_count(0)
    p.locator("#map button").nth(5).click()
    expect(box).to_contain_text("Row 6")
    with p.expect_download() as output:
        p.locator('a[download="coverage.csv"]').click()
    raw = output.value.path().read_bytes()
    assert raw == (root / "coverage.csv").read_bytes()
    csv_rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
    assert len(csv_rows) == 23 and sum(int(v["exact_texts"]) for v in csv_rows) == 214
    p.locator("#method").click()
    expect(p.locator("#methodology")).to_contain_text("978 repeated")
    expect(p.locator("#index")).to_have_text(proof["index_sha256"])
    box.locator("a").first.click()
    expect(p.locator("#detail .head")).to_have_text("show ip interface")
    expect(p.locator(".result[aria-current=true]")).to_contain_text("ip_interfaces")
    p.locator("#explain").click()
    expect(p.locator("#caseCounts")).to_contain_text("636 public inputs")
    layout()
    assert [url.split("#")[0] for url in requests] == [
        source,
        coverage,
        (root / "coverage.csv").resolve().as_uri(),
        source,
    ], requests
    assert not errors, errors
    p.close()
    print(
        f"{w}x{h} passed. Full 2,875-row family map, 493 exact positions, 23 reference links, source jump and CSV. Local documents only."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Use normal assertions.")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    options = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=options.chromium, headless=True)
        for size in ((1460, 1070), (1024, 760), (390, 844)):
            scenario(browser, options.folder, *size)
        browser.close()
