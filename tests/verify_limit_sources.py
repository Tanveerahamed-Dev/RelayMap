"""Compare count decisions with pinned Cisco Genie and NTC test data. No SDK code runs."""

import argparse
import ast
import collections
import json
import re
import subprocess
from pathlib import Path

import yaml

from relaymap import route_limits as limits
from relaymap.catalog import parse
from tests.test_catalog import COMMIT

GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
PREFIX = "src/genie/libs/parser/"
IOS = limits.IOS
NX = limits.NX
XR = limits.XR


def git(root, *args):
    return subprocess.check_output(["git", "--no-lazy-fetch", "-C", str(root), *args])


def get(root, path):
    return git(root, "show", GENIE + ":" + path).decode("utf8")


def declarations(root):
    scripts = {"iosxe": (IOS, 2437), "nxos": (NX, 358), "iosxr": (XR, 1869)}
    total = 0
    for os, (platform, line) in scripts.items():
        tree = ast.parse(get(root, PREFIX + os + "/show_routing.py"))
        (expr,) = [
            a
            for a in ast.walk(tree)
            if isinstance(a, ast.Assign)
            and a.lineno == line
            and any(
                isinstance(t, ast.Name) and t.id == "cli_command" for t in a.targets
            )
        ]
        values = ast.literal_eval(expr.value)
        setting = [limits.command(platform, limits.SUMMARY)]
        if platform != XR:
            setting.append(limits.command(platform, "route_summary.VRF-1"))
        assert sorted(v.format(vrf="VRF-1") for v in values) == sorted(setting), os
        total += len(setting)
    assert total == 5
    print("Five reviewed route-summary command forms match the pinned Cisco source.")


def fixture_paths(root, os):
    label = "ShowRouteSummary" if os == "iosxr" else "ShowIpRouteSummary"
    folder = PREFIX + os + "/tests/" + label + "/cli/equal/"
    data = git(root, "ls-tree", "-r", "--name-only", GENIE, "--", folder)
    return set(data.decode().splitlines())


def projection(root, path):
    source = get(root, path.replace("_output.txt", "_expected.py"))
    (assignment,) = [
        t
        for t in ast.parse(source).body
        if isinstance(t, ast.Assign)
        and any(
            isinstance(a, ast.Name) and a.id == "expected_output" for a in t.targets
        )
    ]
    return ast.literal_eval(assignment.value)


def check_case(platform, key, body, total, bgp):
    rule = limits.Limit(key, total, bgp)
    rows = parse(platform, rule.summary, body)
    result = limits.assess(
        platform, rule, {"dataset": rule.summary, "rows": rows, "status": "ok"}
    )
    assert (
        result["total"] == total and result["bgp"] == bgp and result["reason"] is None
    ), (key, result)
    if total > 0:
        blocked = limits.assess(
            platform,
            limits.Limit(key, total - 1, None),
            {"dataset": rule.summary, "rows": rows, "status": "ok"},
        )
        assert blocked["reason"] == "total_route_limit"
    if bgp is not None and bgp > 0:
        blocked = limits.assess(
            platform,
            limits.Limit(key, None, bgp - 1),
            {"dataset": rule.summary, "rows": rows, "status": "ok"},
        )
        assert blocked["reason"] == "bgp_route_limit"
    if bgp is None:
        no_count = limits.assess(
            platform,
            limits.Limit(key, None, 0),
            {"dataset": rule.summary, "rows": rows, "status": "ok"},
        )
        assert no_count["reason"] == "bgp_count_unknown"
    return rows


def refusal(platform, key, body, reason):
    rule = limits.Limit(key, limits.MAX_COUNT, None)
    try:
        rows = parse(platform, rule.summary, body)
    except ValueError as exc:
        assert str(exc) == reason, (key, str(exc))
        return
    result = limits.assess(
        platform, rule, {"dataset": rule.summary, "rows": rows, "status": "ok"}
    )
    assert result["reason"] == reason, (reason, result)
    return rows


def checked_ios(expected, raw, platform, requested):
    (reference,) = expected["vrf"].values()
    total = reference["total_route_source"]
    bgp = reference["route_source"].get("bgp")
    count = (
        sum(row["networks"] + row["subnets"] for row in bgp.values()) if bgp else None
    )
    rows = check_case(
        platform, requested, raw, total["networks"] + total["subnets"], count
    )
    assert rows[-1]["route_source"] == "Total"
    for key in ("networks", "subnets"):
        assert int(rows[-1][key]) == total[key]
    return len(rows)


def check_nx_blocks(raw, expected):
    refusal(NX, "routes", raw, "summary_scope_unconfirmed")
    chunks = re.split(rb'(?m)(?=^IP Route Table for VRF ")', raw)
    counts = collections.Counter()
    for part in chunks:
        if not part.strip():
            continue
        name = part.splitlines()[0].decode().split('"')[1]
        info = expected["vrf"][name]
        quantity = sum(info["best_paths"].values()) + sum(info["backup_paths"].values())
        key = "routes." + name if name != "default" else "routes"
        if quantity != info["total_paths"]:
            assert quantity == 1026 and info["total_paths"] == 20
            rows = refusal(NX, key, part, "summary_count_mismatch")
            counts["inconsistent"] += 1
        else:
            rows = check_case(NX, key, part, quantity, None)
            counts["checked"] += 1
        assert rows == [{"vrf": {name: info}}]
    assert counts == {"checked": 3, "inconsistent": 1}
    print(
        "NX-OS multi-scope input withheld. Three individual sections balanced. An inconsistent 1026 versus 20 section could not release a read."
    )


def cisco(root):
    declarations(root)
    outcomes = collections.Counter()
    for family, platform in (("ios", IOS), ("iosxe", IOS), ("iosxr", XR), ("nxos", NX)):
        paths = fixture_paths(root, family)
        for path in sorted(p for p in paths if p.endswith("_output.txt")):
            sidecar = path.replace("_output.txt", "_arguments.json")
            args = json.loads(get(root, sidecar)) if sidecar in paths else {}
            table = "routes." + args["vrf"] if args.get("vrf") else "routes"
            text = get(root, path).strip().splitlines()
            first = text[0].lstrip("#")
            if first.startswith("show "):
                assert first == limits.command(
                    platform, limits.Limit(table, None, 0).summary
                )
                text.pop(0)
            raw = "\n".join(text).encode() + b"\n"
            expected = projection(root, path)
            if platform == XR:
                rows = check_case(platform, table, raw, 16, 6)
                assert rows == [expected]
            elif platform == NX and path.endswith("_1_output.txt"):
                check_nx_blocks(raw, expected)
                outcomes["withheld"] += 1
                continue
            elif platform == NX:
                (name,) = expected["vrf"]
                # The transcript has a named heading and no argument sidecar.
                # This validates the layout only, never which request produced it.
                rows = check_case(platform, "routes." + name, raw, 332, None)
                assert rows == [expected]
                assert refusal(platform, "routes", raw, "summary_scope_unconfirmed")
            elif family == "ios" and path.endswith("_3_output.txt"):
                refusal(platform, table, raw, "unrecognized_output")
                outcomes["withheld"] += 1
                continue
            elif family == "iosxe" and path.endswith("_3_output.txt"):
                assert args["vrf"] == "VRF-1" and b"Default-IP-Routing-Table" in raw
                refusal(platform, table, raw, "summary_scope_unconfirmed")
                outcomes["withheld"] += 1
                continue
            else:
                checked_ios(expected, raw, platform, table)
            outcomes["accepted"] += 1
    assert outcomes == {"accepted": 8, "withheld": 3}, outcomes
    print(
        "11 fixture positions. Eight accepted, three whole inputs withheld. The IOS and IOS XE cases include repeated inputs."
    )


def ntc(root):
    section = "tests/cisco_ios/show_ip_route_summary/"
    paths = (
        git(root, "ls-tree", "-r", "--name-only", COMMIT, "--", section)
        .decode()
        .splitlines()
    )
    totals = []
    for path in sorted(p for p in paths if p.endswith(".raw")):
        raw = git(root, "show", COMMIT + ":" + path)
        paired = yaml.safe_load(git(root, "show", COMMIT + ":" + path[:-4] + ".yml"))[
            "parsed_sample"
        ]
        assert parse(IOS, "route_summary", raw) == paired
        if path.endswith("summary2.raw"):
            refusal(IOS, "routes", raw, "summary_scope_unconfirmed")
            totals.append(None)
        else:
            amount = int(paired[-1]["networks"]) + int(paired[-1]["subnets"])
            assert check_case(IOS, "routes", raw, amount, None) == paired
            totals.append(amount)
    assert totals == [3085, None, 10], totals
    print(
        "Three pinned NTC IOS responses reproduced the expected rows. Counts of 3085 and 10 checked. No scope label on the remaining response."
    )


if __name__ == "__main__":
    if not __debug__:
        raise ValueError("The verification command requires assertions.")
    args = argparse.ArgumentParser()
    args.add_argument("genie", type=Path)
    args.add_argument("ntc", type=Path)
    options = args.parse_args()
    cisco(options.genie)
    ntc(options.ntc)
