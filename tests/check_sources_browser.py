"""Exercise the offline evidence browser and its links without sending a request."""

import argparse
import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


def exercise(browser, options, width, height):
    page = browser.new_page(viewport={"width": width, "height": height}, offline=True)
    page.set_default_timeout(6000)
    errors, requests, visited = [], [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("request", lambda r: requests.append(r.url))
    matches = page.locator(".result")
    chosen = page.locator("#detail")
    search = page.locator("#search")
    filter_box = page.locator("#filter")

    def visible():
        assert page.evaluate("document.body.scrollWidth<=innerWidth")
        assert chosen.evaluate("e=>e.scrollWidth<=e.clientWidth+1")

    def open_local(folder):
        uri = (folder / "report.html").resolve(strict=True).as_uri()
        visited.append(uri)
        page.goto(uri)
        visible()
        expected = json.loads((folder / "sources.json").read_bytes())
        assert expected == json.loads(page.locator("#evidence").text_content())
        return expected

    def tab(name):
        page.locator("#tabs button").filter(has_text=name).click()
        visible()

    def count(n):
        expect(page.locator("#found")).to_have_text(f"{n} of 245 records")

    def select(label):
        filter_box.select_option(label=label)
        visible()

    base = open_local(options.folder)
    assert not base["plan"]
    db = base["catalog"]
    assert len(db["fixed"]) == 245
    expect(matches).to_have_count(65)
    page.locator("#explain").click()
    expect(page.locator("#about")).to_be_visible()
    cases = [fixture for row in db["fixed"] for fixture in row["fixtures"]]
    exact = sum(f["outcome"] == "exact" for f in cases)
    refused = sum(f["outcome"] == "refused" for f in cases)
    expect(page.locator("#caseCounts")).to_contain_text(f"{len(cases)} public inputs")
    expect(page.locator("#caseCounts")).to_contain_text(f"{exact} exact YAML matches")
    expect(page.locator("#caseCounts")).to_contain_text(
        f"{refused} full inputs refused"
    )
    expect(page.locator("#digests")).to_contain_text(base["overview"]["index_sha256"])
    page.keyboard.press("Escape")
    expect(page.locator("#about")).not_to_be_visible()
    page.locator(".pager").get_by_text("Next", exact=False).click()
    expect(page.locator("#found")).to_contain_text("66–130")
    page.locator(".pager").get_by_text("Previous", exact=False).click()
    select("No exact row")
    count(56)
    expect(chosen).to_contain_text("No identical CLI string")
    assert all("No exact row" in text for text in matches.all_inner_texts())
    select("Exact matrix row")
    expect(page.locator("#found")).to_have_text("1–65 of 189 records")
    select("Index prefix only")
    count(4)
    expect(chosen).to_contain_text("matches a prefix only")
    select("Joined templates")
    count(3)
    matches.filter(has_text="module").first.click()
    expect(chosen.locator(".labels a")).to_have_count(4)
    select("Excerpt checked")
    matches.first.click()
    chosen.get_by_role("button", name="Sample checks", exact=False).click()
    expect(chosen).to_contain_text("Full input refused")
    expect(chosen).to_contain_text("Separate one-row check")
    expect(
        chosen.locator(".links a").filter(has_text="Separate").first
    ).to_have_attribute("rel", "noopener noreferrer")
    if width < 760:
        chosen.locator(".back").click()
    page.locator("#clear").click()
    page.locator("#platform").select_option("cisco_viptela")
    search.fill("proxy")
    count(1)
    expect(chosen.locator(".fields a.match").first).to_have_text("PROXY")
    search.fill("no_<tag>_match")
    expect(matches).to_have_count(0)
    expect(chosen.locator("h2")).to_have_text("No matching source")
    page.locator("#clear").click()
    search.fill("cisco_ios config_register")
    expect(chosen.locator(".fields a.match").first).to_have_text("config_register")
    assert "#L" in chosen.locator(".fields a.match").first.get_attribute("href")
    tab("Controllers")
    expect(matches).to_have_count(57)
    select("Export only")
    expect(matches).to_have_count(20)
    search.fill("cisco_apic tnFvBDName")
    expect(matches).to_have_count(1)
    expect(chosen).to_contain_text("Nested export properties only")
    expect(chosen).to_contain_text("fvRsBd › attributes › tnFvBDName")
    search.fill("cisco_sdwan_manager")
    expect(matches).to_have_count(1)
    expect(chosen.locator("h2")).to_have_text("Export only")
    expect(chosen.locator(".fields span")).to_have_count(18)
    search.fill("")
    select("HTTPS GET")
    expect(matches).to_have_count(37)
    search.fill("cisco_apic")
    expect(matches).to_have_count(11)
    search.fill("/api/node/class/fvTenant.json")
    expect(matches).to_have_count(1)
    expect(chosen).to_contain_text("tenant list request")
    search.fill("getDeviceLldpCdp")
    expect(chosen).to_contain_text("ports › lldp › systemName")
    search.fill("get_physical_topology")
    expect(chosen).to_contain_text("response › links › startPortID")
    visible()
    tab("Native CLI")
    expect(matches).to_have_count(7)
    select("IOS health")
    expect(matches).to_have_count(3)
    search.fill("mode_code")
    expect(matches).to_have_count(1)
    expect(chosen.locator("h2")).to_have_text("show ntp associations")
    expect(chosen).to_contain_text("Exact CLI · row 123")
    expect(chosen).to_contain_text("Exact CLI · row 136")
    expect(chosen).to_contain_text("disp")
    visible()
    search.fill("")
    select("Chassis tables")
    expect(matches).to_have_count(3)
    search.fill("vc_ports")
    expect(matches).to_have_count(1)
    expect(chosen.locator("h2")).to_have_text(
        "show virtual-chassis vc-port all-members"
    )
    expect(chosen).to_contain_text("Exact CLI · row 175")
    expect(chosen).to_contain_text("neighbor_interface")
    search.fill("")
    select("Version sections")
    expect(matches).to_have_count(1)
    expect(chosen).to_contain_text("numbered FPC or node")
    visible()
    tab("Session")
    select("HTTPS POST")
    expect(matches).to_have_count(2)
    expect(chosen).to_contain_text("ins_api › input")
    select("SSH setup")
    expect(matches).to_have_count(4)
    tab("Scoped requests")
    select("VLAN")
    expect(matches).to_have_count(2)
    matches.last.click()
    expect(chosen).to_contain_text("Worked example only")
    chosen.get_by_role(
        "button", name="Open the reused parser fields", exact=False
    ).click()
    expect(chosen).to_contain_text("cisco_ios / stp")
    visible()
    if width == 1500:
        exhaustive(page, db)
    route = open_local(options.routes)
    expect(matches).to_have_count(16)
    for name, n in (("BLUE", 4), ("RED", 2), ("AMBER", 2)):
        search.fill(name)
        observed = page.locator(".result strong").all_text_contents()
        expected = [
            s["request"]
            for g in route["plan"]["groups"]
            for s in g["steps"]
            if name in s["request"]
        ]
        assert len(observed) == n and observed == expected, observed
    search.fill("RED")
    matches.last.click()
    expect(chosen).to_contain_text("bgp ≤ 40,000")
    assert "BLUE" not in chosen.inner_text()
    visible()
    automatic = open_local(options.automatic)
    group = automatic["plan"]["groups"][0]
    assert len(group["steps"][0]["sources"]) == 8
    expect(chosen.locator(".notice .links button")).to_have_count(8)
    expect(chosen.locator(".fields")).to_have_count(0)
    select("Profile branch")
    expect(matches).to_have_count(len(group["steps"]) - 1)
    expect(chosen).to_contain_text("Only after matching")
    control = open_local(options.center)
    expect(matches).to_have_count(7)
    assert [
        s["request"] for s in control["plan"]["groups"][0]["steps"]
    ] == page.locator(".result strong").all_text_contents()
    matches.last.click()
    expect(chosen).to_contain_text("response › nodes › id")
    visible()
    assert requests == visited, (len(requests), len(visited))
    assert not errors, errors
    page.close()
    print(
        f"{width}x{height} passed. Four documents, no automatic network requests, field links, VRF isolation, identification and GET review."
    )


def exhaustive(page, db):
    """Cross-check every rendered key. No outbound link needs to be followed."""
    rows = page.evaluate("""
    () => {
      const all=[];
      for(const tab of document.querySelectorAll('#tabs button')){
        tab.click();
        let more=true;
        while(more){
          const list=[...document.querySelectorAll(".result")];
          for(const entry of list){
            entry.click();
            const panel=document.querySelector("#detail");
            if(panel.scrollWidth>panel.clientWidth+1)throw Error("Overflow in "+entry.dataset.record);
            const select=q=>[...panel.querySelectorAll(q)];
            const links=select("a");
            if(links.some(a=>a.target!=="_blank"||a.rel!=="noopener noreferrer"||a.referrerPolicy!=="no-referrer"))throw Error("Link metadata");
            all.push([panel.querySelector("h2").textContent,select(".fields a,.fields span").map(n=>n.textContent),
                     select("a").map(n=>n.getAttribute("href"))]);
          }
          const next=document.querySelector(".pager button:last-child");
          more=next && !next.disabled;
          if(more)next.click();
        }
      }
      return all;
    }""")
    records = [
        r
        for group in ["fixed", "native", "controller", "selection", "transport"]
        for r in db[group]
    ]
    assert len(rows) == len(records) == 326
    base = "https://github.com/networktocode/ntc-templates/blob/" + db["ntc"] + "/"
    bindings = fixtures = links = 0
    for (title, fields, urls), record in zip(rows, records, strict=True):
        expected = (
            record.get("command")
            or record.get("example")
            or (
                record["method"] + " " + record["path"]
                if record.get("method")
                else "Export only"
            )
        )
        assert title == expected, (title, expected)
        for url in urls:
            u = urlsplit(url)
            assert u.scheme == "https" and u.netloc in {
                "github.com",
                "developer.cisco.com",
                "matrix.ipfabric.io",
                "manual.mikrotik.com",
                "www.cisco.com",
                "www.arista.com",
                "www.juniper.net",
            }
        links += len(urls)
        assert {s["url"] for s in record["references"]} <= set(urls)
        if "templates" in record:
            assert list(dict.fromkeys(fields)) == record["fields"]
            bindings += len(record["fields"])
            assert (
                base + "ntc_templates/templates/index#L" + str(record["index_line"])
                in urls
            )
            for t in record["templates"]:
                for decl in t["declarations"]:
                    assert (
                        base
                        + "ntc_templates/templates/"
                        + t["name"]
                        + "#L"
                        + str(decl["line"])
                        in urls
                    )
            for f in record["fixtures"]:
                fixtures += 1
                assert (
                    base + f["input"] in urls
                    and base + f["input"][:-4] + ".yml" in urls
                )
        else:
            assert Counter(fields) == Counter(
                " › ".join(p) if isinstance(p, list) else p
                for p in record.get("fields", [])
            )
    assert (bindings, fixtures) == (2560, 636)
    print(
        f"Verified all {len(rows)} catalog rows, {bindings} fixed CLI field bindings, {fixtures} sample pairs and {links} rendered link targets."
    )


def main():
    if not __debug__:
        raise SystemExit("Run this check with assertions enabled.")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--routes", required=True, type=Path)
    parser.add_argument("--automatic", required=True, type=Path)
    parser.add_argument("--center", required=True, type=Path)
    parser.add_argument("--chromium")
    options = parser.parse_args()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=options.chromium, headless=True)
        for w, h in ((1500, 950), (1024, 768), (390, 844)):
            exercise(browser, options, w, h)
        browser.close()


if __name__ == "__main__":
    main()
