"""Exercise the selected-source example and its evidence entirely offline."""

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def check(browser, folder, w, h):
    root = folder.parent
    page = browser.new_page(viewport={"width": w, "height": h}, offline=True)
    page.set_default_timeout(7500)
    requests, expected, problems = [], [], []
    page.on("request", lambda req: requests.append(req.url))
    page.on("pageerror", lambda error: problems.append(str(error)))
    page.on(
        "console",
        lambda item: problems.append(item.text) if item.type == "error" else None,
    )

    def visible():
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        assert not page.locator("script[src]").count()

    def visit(file, link=None):
        url = file.resolve(strict=True).as_uri()
        expected.append(url)
        if link is not None:
            link.click()
            expect(page).to_have_url(url)
        else:
            page.goto(url)
        visible()

    def read(which):
        visit(which / "report.html")
        data = json.loads(page.locator("#data").text_content())
        assert len(data.pop("labels")) == 8
        saved = (which / "batch-result.json").read_bytes()
        actual = json.loads(saved)
        assert (
            hashlib.sha256(saved).hexdigest()
            == (which / "batch.sha256").read_text().strip()
        )
        assert actual == {
            **data,
            "artifacts": {
                name: hashlib.sha256((which / name).read_bytes()).hexdigest()
                for name in ("report.html", "jobs.csv")
            },
        }
        return data

    def download(which):
        expected.append((which / "jobs.csv").resolve(strict=True).as_uri())
        with page.expect_download() as output:
            page.locator('a[download="jobs.csv"]').click()
        raw = output.value.path().read_bytes()
        assert raw == (which / "jobs.csv").read_bytes()
        return list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))

    def listed():
        return page.locator(".metric b").all_text_contents()

    rows = page.locator("#repeat .reSelect")
    inspect = page.locator("#inspect")
    jobs = page.locator("#jobs button")
    parent = read(folder / "before")
    assert "repeat" not in parent
    expect(rows).to_have_count(0)
    assert listed() == ["3 / 3", "10", "24 / 27", "1"]
    assert "previous_state" not in download(folder / "before")[0]
    selected = folder / "selected"
    current = read(selected)
    expect(page.locator("h1")).to_have_text("Selected sources")
    expect(rows).to_have_count(2)
    expect(page.locator(".reCount")).to_have_text("2 of 3 repeated")
    expect(page.locator(".reHeader")).to_contain_text("1 previous source was left out")
    assert listed() == ["2 / 2", "5", "10 / 11", "0"]
    assert (
        current["repeat"]["result_sha256"]
        == (folder / "before" / "batch.sha256").read_text().strip()
    )
    assert current["repeat"]["plan_sha256"] == parent["plan_sha256"]
    assert "Fabric" not in page.locator("#repeat").inner_text()
    for i, (name, key, pos) in enumerate(
        (("Chassis", "vc_topology", 1), ("Forwarding", "fib", 3))
    ):
        row = rows.nth(i)
        expect(row.locator(".reName strong")).to_have_text(name)
        expect(row.locator(".reName")).to_contain_text(f"Previous {pos}")
        expect(row.locator(".now_accepted .reFact")).to_have_text("Device 1 · " + key)
        expect(row.locator(".gain")).to_have_text("1 now accepted")
        expect(row.locator(".new_gap")).to_have_count(0)
    expect(rows.last.locator(".still_unavailable .reFact")).to_contain_text(
        "cef_detail · incomplete output"
    )
    assert page.locator(".reList").evaluate("(el)=>el.scrollWidth<=el.clientWidth")
    page.locator("details summary").click()
    for digest in (
        current["plan_sha256"],
        current["repeat"]["result_sha256"],
        parent["plan_sha256"],
    ):
        expect(page.locator("details")).to_contain_text(digest)
    exported = download(selected)
    assert [v["name"] for v in exported] == ["Chassis", "Forwarding"]
    assert [v["now_accepted"] for v in exported] == ["1", "1"]
    assert [v["previous_snapshot_sha256"] for v in exported] == [
        parent["jobs"][i]["snapshot_sha256"] for i in (0, 2)
    ]
    page.locator("#query").fill("no-such-source")
    expect(jobs).to_have_count(0)
    for i in (0, 1):
        rows.nth(i).focus()
        rows.nth(i).press("Enter")
        expect(jobs).to_have_count(2)
        expect(inspect.locator("h2")).to_have_text(current["jobs"][i]["name"])
        expect(inspect.locator("code")).to_have_text(
            current["jobs"][i]["snapshot_sha256"]
        )
        if w < 900:
            expect(inspect).to_be_focused()
        visible()
    visit(selected / "inventory/reports/2.html", inspect.locator("a"))
    expect(page.locator("#ffDevice")).to_have_count(1)
    read(selected)
    visit(selected / "inventory/report.html", page.locator("#inventory"))
    expect(page.locator("body")).to_contain_text("Forwarding")
    expect(page.locator("body")).to_contain_text("Chassis")
    assert "Fabric" not in page.locator("body").inner_text()
    nested = read(root / "Repeat-Next")
    expect(rows).to_have_count(1)
    expect(rows.first).to_contain_text("Original 3 · Previous 2 → Current 1")
    expect(rows.first).to_contain_text("Same coverage")
    assert nested["repeat"]["original_jobs"] == 3
    independent = read(root / "Repeat-Controller")
    assert independent["summary"]["receipts"] == 1
    expect(rows.first).to_contain_text("Counts only")
    expect(rows.first).to_contain_text("Controller inventory")
    expect(rows.locator(".reFact")).to_have_count(0)
    recovered = read(root / "Repeat-After")
    assert recovered["repeat"]["recovered"]
    expect(page.locator(".reFoot")).to_contain_text("Recovered parent")
    expect(rows.last).to_contain_text("No sealed return")
    expect(rows.last).to_contain_text("Return unavailable")
    expect(rows.last.locator(".reFact")).to_have_count(0)
    expect(rows.first.locator(".reFact")).to_contain_text("vc_topology")
    trade = root / "Repeat-Trade/selected"
    read(trade)
    expect(rows.first.locator(".gain")).to_have_text("1 now accepted")
    expect(rows.first.locator(".loss")).to_have_text("1 new gap")
    expect(rows.first.locator(".new_gap .reFact")).to_contain_text("vc_ports")
    expect(rows.first.locator(".now_accepted .reFact")).to_contain_text("vc_topology")
    both = download(trade)[0]
    assert both["parsed"] == both["previous_parsed"] == "3"
    assert both["new_gap"] == both["now_accepted"] == "1"
    visit(root / "Repeat-Sources/report.html")
    references = json.loads(page.locator("#evidence").text_content())
    assert references["overview"]["plan_sha256"] == current["plan_sha256"]
    expect(page.locator("#job option")).to_have_count(3)
    for i, n in ((1, 4), (2, 7)):
        page.locator("#job").select_option(str(i))
        expect(page.locator(".result")).to_have_count(n)
        expect(page.locator("#detail")).to_contain_text("File import only")
        visible()
    assert requests == expected, (requests, expected)
    assert not problems, problems
    page.close()
    print(
        f"{w}x{h} passed. Two earlier positions, separate gaps, nested selection, source references, recovery, controller and three CSV downloads. Local documents only."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Use normal Python assertions.")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium, headless=True)
        for width, height in ((1440, 960), (1024, 770), (390, 844)):
            check(browser, args.folder, width, height)
        browser.close()
