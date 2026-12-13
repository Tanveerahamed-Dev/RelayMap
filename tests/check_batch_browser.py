"""Check local source links, separate table/receipt counts, and honest recovery."""

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def scenario(browser, opts, w, h):
    p = browser.new_page(viewport={"width": w, "height": h}, offline=True)
    p.set_default_timeout(7500)
    seen, visited, errors = [], [], []
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    p.on("request", lambda r: seen.append(r.url))

    def accessible():
        assert p.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def open_url(path):
        uri = path.resolve(strict=True).as_uri()
        visited.append(uri)
        p.goto(uri)
        accessible()

    def open_report(folder):
        open_url(folder / "report.html")
        value = json.loads(p.locator("#data").text_content())
        actual = json.loads((folder / "batch-result.json").read_bytes())
        expected_labels = {
            "devices": "Devices",
            "toolkit": "Cisco toolkit",
            "dashboard": "Dashboard",
            "manager": "SD-WAN Manager",
            "manager_export": "Manager export",
            "catalyst": "Catalyst Center",
        }
        # The HTML contains the full source list for the recorded release, even
        # if a particular job does not use one of the adapters.
        assert value["collector"] == actual["collector"]
        if actual["collector"] == "0.29.0":
            assert not {"apic", "apic_export"}.intersection(
                job["type"] for job in actual["jobs"]
            )
        else:
            expected_labels.update(apic="Cisco APIC", apic_export="APIC export")
        assert value.pop("labels") == expected_labels
        digests = {
            n: hashlib.sha256((folder / n).read_bytes()).hexdigest()
            for n in ("jobs.csv", "report.html")
        }
        assert actual == {**value, "artifacts": digests}
        assert (folder / "batch.sha256").read_text().strip() == hashlib.sha256(
            (folder / "batch-result.json").read_bytes()
        ).hexdigest()
        assert not p.locator("script[src]").count()
        return actual

    def follow(folder, path, locator):
        expected = (folder / path).resolve(strict=True).as_uri()
        visited.append(expected)
        locator.click()
        expect(p).to_have_url(expected)
        accessible()

    def export(folder):
        visited.append((folder / "jobs.csv").resolve(strict=True).as_uri())
        with p.expect_download() as dl:
            p.get_by_text("Export CSV", exact=False).click()
        raw = dl.value.path().read_bytes()
        assert raw == (folder / "jobs.csv").read_bytes()
        return list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))

    jobs = p.locator("#jobs button")
    inspect = p.locator("#inspect")
    select = p.locator("#filter")
    home = opts.folder
    approved = open_report(home)
    expect(jobs).to_have_count(4)
    expect(p.locator("#jobs svg")).to_have_count(4)
    assert p.locator(".metric b").all_text_contents() == [
        "4 / 4",
        "16",
        "78 / 82",
        "39",
    ]
    expect(p.locator("#caution")).to_contain_text("21")
    assert [r["findings"] for r in approved["jobs"]] == [11, 0, 6, 4]
    assert [r["name"] for r in export(home)] == ["Access", "Wireless", "WAN", "Fabric"]
    select.select_option("review")
    expect(jobs).to_have_count(3)
    select.select_option("clear")
    expect(jobs).to_have_count(1)
    expect(inspect).to_contain_text("Wireless")
    expect(inspect).to_contain_text("28")
    p.locator("#clear").click()
    p.locator("#query").fill("no-matches")
    expect(jobs).to_have_count(0)
    expect(inspect).to_contain_text("No matching jobs")
    p.locator("#clear").click()
    for index, job in enumerate(approved["jobs"]):
        jobs.nth(index).click()
        expect(inspect.locator("h2")).to_have_text(job["name"])
        expect(inspect.locator("code")).to_have_text(job["snapshot_sha256"])
        expected = "inventory/reports/" + str(index + 1) + ".html"
        assert (home / expected).is_file()
        expect(inspect.locator("a")).to_have_attribute("href", expected)
        if w < 900:
            inspect.locator(".back").click()
    jobs.first.click()
    follow(home, "inventory/reports/1.html", inspect.locator("a"))
    expect(p.locator("#extra")).to_contain_text("Cisco access")
    open_report(home)
    follow(home, "inventory/report.html", p.locator("#inventory"))
    expect(p.locator("body")).to_contain_text("Wireless")

    recovery = open_report(opts.recovered)
    expect(jobs).to_have_count(4)
    expect(p.locator("#jobs svg")).to_have_count(0)
    expect(p.locator("#timing")).to_contain_text("No dispatch times")
    assert recovery["recovered"] and recovery["summary"]["reports"] == 2
    select.select_option("gap")
    expect(jobs).to_have_count(2)
    for candidate in (jobs.first, jobs.last):
        candidate.click()
        expect(inspect.locator("a")).to_have_count(0)
    select.select_option("eligible")
    expect(jobs).to_have_count(2)
    jobs.last.click()
    expect(inspect.locator("h2")).to_have_text("WAN")
    expect(inspect.locator("a")).to_have_attribute("href", "inventory/reports/2.html")
    follow(opts.recovered, "inventory/reports/2.html", inspect.locator("a"))
    expect(p.locator("body")).to_contain_text("Manager")
    open_url(opts.sources / "report.html")
    model = json.loads(p.locator("#evidence").text_content())
    assert model["overview"]["plan_sha256"] == approved["plan_sha256"]
    picker = p.locator("#job")
    expect(picker).to_be_visible()
    for pos, count in ((1, 12), (2, 16), (3, 6), (4, 7)):
        picker.select_option(str(pos))
        expect(p.locator(".result")).to_have_count(count)
        expect(p.locator("#detail")).to_contain_text(f"Job {pos} · local files")
        if pos == 3:
            expect(p.locator("#detail")).to_contain_text(
                "No controller request is planned"
            )
            assert all(
                "Saved export" in s
                for s in p.locator(".result strong").all_text_contents()
            )
            assert all(
                "data ›" not in s
                for s in p.locator("#detail .fields span").all_text_contents()
            )
            p.locator("#search").fill("GET")
            expect(p.locator(".result")).to_have_count(0)
            p.locator("#search").fill("")
        if pos == 2:
            expect(p.locator("#detail")).to_contain_text("File import only")
            p.locator("#search").fill("GET")
            expect(p.locator(".result")).to_have_count(16)
            p.locator("#search").fill("")
        accessible()
    p.locator("#tabs button").filter(has_text="CLI").click()
    expect(picker).not_to_be_visible()
    assert not errors, (errors,)
    assert seen == visited, (seen, visited)
    p.close()
    print(
        f"{w}x{h} passed. Four sources, two recovered returns, all source positions, CSV, controller and CLI evidence. Local documents only."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions.")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--recovered", type=Path, required=True)
    parser.add_argument("--sources", type=Path, required=True)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    with sync_playwright() as driver:
        test = driver.chromium.launch(executable_path=args.chromium, headless=True)
        for size in ((1440, 960), (1024, 770), (390, 844)):
            scenario(test, args, *size)
        test.close()
