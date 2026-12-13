"""Navigation contract for the direct-device lab and its optional views."""

import json
from ipaddress import IPv4Network

BASE = frozenset(
    [
        "inventory",
        "rounds",
        "connections",
        "gaps",
        "topology",
        "neighbors",
        "interfaces",
        "addresses",
        "components",
        "peers",
        "tables",
        "path",
        "endpoint",
        "review",
        "checks",
        "changes",
        "search",
    ]
)


def check_device_views(page, *extras):
    expected = BASE.union(extras)
    buttons = page.locator("#views button")
    actual = [item.get_attribute("data-view") for item in buttons.all()]
    assert len(actual) == len(set(actual)), actual
    assert set(actual) == expected, (expected - set(actual), set(actual) - expected)
    assert all(
        item.is_visible() for item in buttons.all() if page.viewport_size["width"] > 900
    )
    assert buttons.filter(has_text="Discovery rounds").count() == 1


def check_routing_interfaces(page, snapshot):
    """Both routing labs have two Nexus gateways, without a membership table."""
    expected = {}
    for device in snapshot["devices"]:
        for result in device["results"]:
            assert result["dataset"] != "vrf_interfaces"
            if result["dataset"] != "ip_interfaces":
                continue
            assert result["status"] == "ok" and len(result["rows"]) == 2
            for number, row in enumerate(result["rows"], 1):
                key = (device["name"], row["interface"])
                assert key not in expected
                prefix = IPv4Network(row["subnet"]).prefixlen
                expected[key] = (
                    f"{row['ip_address']}/{prefix}",
                    row["vrf"],
                    number,
                    result["sha256"],
                )
    assert len(expected) == 4
    assert {key[0] for key in expected} == {"blue-gw", "red-gw"}
    assert {v[1] for v in expected.values()} == {"BLUE", "RED"}

    data = json.loads(page.locator("#snapshot").text_content())["runs"][0]["ipv4"]
    assert data["counts"]["unconfirmed"] == 4
    assert len(data["rows"]) == page.locator("#table tbody tr").count() == 4
    pane = page.locator("#ipaBody")
    assert pane.is_visible()
    for position, row in enumerate(data["rows"]):
        address, vrf, number, digest = expected.pop((row["device"], row["interface"]))
        assert row["state"] == "unconfirmed"
        assert row["reasons"] == ["membership_row_missing"]
        assert row["addresses"] == [address] and row["interface_vrf"] == vrf
        assert row["membership_vrf"] is None
        page.locator("#ipaPick").select_option(str(position))
        display, membership = pane.locator(".ipaCell").all()[:2]
        assert address in display.inner_text() and vrf in display.inner_text()
        assert membership.locator("button").count() == 0
        pane.locator(".ipaFoot button").click()
        proof = page.locator("#detail .ipaProof")
        assert proof.count() == 1 and proof.is_visible()
        assert digest in proof.inner_text() and f"row {number}" in proof.inner_text()
        page.locator("#close").click()
    assert not expected
