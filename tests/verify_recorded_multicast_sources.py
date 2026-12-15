"""Offline checks of all public examples in three pinned Cisco Genie directories.

No upstream parser or test module is executed. Variant arguments qualify only
the example's body layout and never authorize a saved request or another VRF.
"""

import argparse
import ast
import hashlib
import json
import subprocess
import unittest
from collections import Counter
from pathlib import Path

from relaymap import recorded_multicast as m

GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
CASES = (
    (
        "iosxe",
        "ShowIpPimInterface",
        "golden_output_interface_1",
        "ea1e754c9bc0e03a1bb39afbf804723bf0f3abd5",
        "5e607ffcbcafde475c656e72cd5b2903356866ab",
        None,
    ),
    (
        "iosxe",
        "ShowIpPimInterface",
        "golden_output_interface_2",
        "2965d763a3918adbd9c8320ebdc6350ae09fbaed",
        "133913ca25e5a6b173bd8aa60a8007e20356e21e",
        "9b596727bf0847ad59ec7c74d0c85619fd9c47dc",
    ),
    (
        "iosxe",
        "ShowIpPimNeighbor",
        "golden_output_1",
        "f5dbc7e0f5da61ffe6c278c41d72d2e943a65e33",
        "30814e5ab665a700aeedd5ffcf8657d2f0381833",
        "a077c06034d48cffc0c8ce8d06c6e354666b84a1",
    ),
    (
        "iosxe",
        "ShowIpPimNeighbor",
        "golden_output",
        "5d68b5abf39ff3c42df895136825c9c71b646bd4",
        "1d9c21c947818ca29a062f739252712c937bb80c",
        None,
    ),
    (
        "iosxe",
        "ShowIpIgmpGroupsDetail",
        "golden_output_1",
        "f45f58efca6d2c6bf762bf07249fc9ec6f8cfeb0",
        "b9fba70edbdc6d7ddf02895c90ecd6d973085747",
        "9b596727bf0847ad59ec7c74d0c85619fd9c47dc",
    ),
    (
        "iosxe",
        "ShowIpIgmpGroupsDetail",
        "golden_output_2",
        "27170e3e26eaf08ec4bf460d3ae86a76985a2b01",
        "5ef92bb6acd3ec48d6551a96b788f77914b75b75",
        "ea38dea9de3c6d414b49edb51b47fbe64ecc92f5",
    ),
    (
        "iosxe",
        "ShowIpIgmpGroupsDetail",
        "golden_output_3",
        "a9b979f94b8e7b37e1f76422aef726c6faf769a3",
        "139b91b487ca6c5a117032a78f9bafbd671134e7",
        None,
    ),
    (
        "iosxe",
        "ShowIpIgmpGroupsDetail",
        "golden_output_c9500_v3_exp",
        "b07b1eed710800c476f4b5dec38967c7ec5e0837",
        "57ca1787c5d3cfe88db09af552478dd51a0e59a5",
        None,
    ),
    (
        "iosxe",
        "ShowIpIgmpGroupsDetail",
        "golden_output",
        "d73c525abfb862a287b27d89723b091d9877672e",
        "1236a1f6c76b48bb2e6d97c4b03cf1427c0e6163",
        None,
    ),
    (
        "ios",
        "ShowIpPimInterface",
        "golden_output_interface_1",
        "ea1e754c9bc0e03a1bb39afbf804723bf0f3abd5",
        "5e607ffcbcafde475c656e72cd5b2903356866ab",
        None,
    ),
    (
        "ios",
        "ShowIpPimInterface",
        "golden_output_interface_2",
        "2965d763a3918adbd9c8320ebdc6350ae09fbaed",
        "133913ca25e5a6b173bd8aa60a8007e20356e21e",
        "9b596727bf0847ad59ec7c74d0c85619fd9c47dc",
    ),
    (
        "ios",
        "ShowIpPimNeighbor",
        "golden_output",
        "5d68b5abf39ff3c42df895136825c9c71b646bd4",
        "1d9c21c947818ca29a062f739252712c937bb80c",
        None,
    ),
    (
        "ios",
        "ShowIpIgmpGroupsDetail",
        "golden_output_1",
        "f45f58efca6d2c6bf762bf07249fc9ec6f8cfeb0",
        "b9fba70edbdc6d7ddf02895c90ecd6d973085747",
        "9b596727bf0847ad59ec7c74d0c85619fd9c47dc",
    ),
    (
        "ios",
        "ShowIpIgmpGroupsDetail",
        "golden_output_3",
        "a9b979f94b8e7b37e1f76422aef726c6faf769a3",
        "139b91b487ca6c5a117032a78f9bafbd671134e7",
        None,
    ),
    (
        "ios",
        "ShowIpIgmpGroupsDetail",
        "golden_output",
        "d73c525abfb862a287b27d89723b091d9877672e",
        "1236a1f6c76b48bb2e6d97c4b03cf1427c0e6163",
        None,
    ),
)
KIND = {
    "ShowIpPimInterface": m.INTERFACES,
    "ShowIpPimNeighbor": m.PEERS,
    "ShowIpIgmpGroupsDetail": m.GROUPS,
}
# Mapping of the flags exercised in the pinned expected dictionaries.
SYMBOLS = {
    "B": "bidir_capable",
    "DR": "designated_router",
    "S": "state_refresh_capable",
    "P": "proxy_capable",
    "G": "genid_capable",
}
MODES = {"S": "sparse-mode", "D": "dense-mode", "SD": "sparse-dense-mode"}


def _blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def _model(raw):
    (item,) = ast.parse(raw).body
    if (
        not isinstance(item, ast.Assign)
        or len(item.targets) != 1
        or not isinstance(item.targets[0], ast.Name)
        or item.targets[0].id != "expected_output"
    ):
        raise ValueError("unexpected reference shape")
    return ast.literal_eval(item.value)


def _peer(check, rows, notes, data):
    expected = {
        (name, ip): entry
        for name, values in data["interfaces"].items()
        for ip, entry in values["address_family"]["ipv4"]["neighbors"].items()
    }
    check.assertEqual(len(rows), len(expected))
    for row, note in zip(rows, notes, strict=True):
        payload = expected.pop((row["intf"], row["nei_address"]))
        check.assertEqual(row["intf"], payload["interface"])
        check.assertEqual(row["uptime"], payload["up_time"])
        check.assertEqual(row["ver"], payload["version"])
        check.assertEqual(row["expires"], payload["expiration"])
        check.assertEqual(row["dr_prio"], str(payload["dr_priority"]))
        flags = {code for code, key in SYMBOLS.items() if payload.get(key)}
        check.assertEqual(set(row["mode"].split()), flags)
        check.assertEqual(
            note["state"], "dr_marker" if "DR" in flags else "no_dr_marker"
        )
    check.assertFalse(expected)


def _interface(check, rows, notes, data):
    expected = {k: v["address_family"]["ipv4"] for k, v in data["interfaces"].items()}
    check.assertEqual(len(rows), len(expected))
    for row, note in zip(rows, notes, strict=True):
        payload = expected.pop(row["interface"])
        check.assertEqual([row["address"]], payload["address"])
        check.assertEqual(row["version"], str(payload["version"]))
        check.assertEqual(MODES[row["mode"]], payload["mode"])
        check.assertEqual(row["nbr_count"], str(payload["neighbor_count"]))
        check.assertEqual(row["query_interval"], str(payload["hello_interval"]))
        check.assertEqual(row["dr_priority"], str(payload["dr_priority"]))
        check.assertEqual(row["dr_address"], payload["dr_address"])
        local = payload["dr_address"] in payload["address"]
        check.assertEqual(
            note["state"], "dr_address_matches" if local else "dr_address_differs"
        )
    check.assertFalse(expected)


def _groups(check, rows, notes, data, counts):
    expected = {
        (name, ip): entry
        for name, values in data["interface"].items()
        for ip, entry in values["group"].items()
    }
    check.assertEqual(len(rows), len(expected))
    for row, note in zip(rows, notes, strict=True):
        payload = expected.pop((row["intf"], row["group"]))
        check.assertEqual(row["flags"], payload.get("flags", ""))
        check.assertEqual(row["group_mode"].lower(), payload["group_mode"])
        check.assertEqual(row["expire"], payload.get("expire", ""))
        for field in ("last_reporter", "up_time"):
            check.assertEqual(row[field], payload[field])
        peers = dict(payload.get("source", {}))
        check.assertEqual(len(note["source"]), len(peers))
        check.assertEqual(
            note["state"], "source_table" if peers else "explicit_no_sources"
        )
        for extra in note["source"]:
            source = peers.pop(extra["source"])
            check.assertEqual(tuple(extra), m.SOURCE_COLUMNS)
            for key in ("up_time", "v3_exp", "csr_exp"):
                check.assertEqual(extra[key], source[key])
            check.assertEqual(extra["forward"], "Yes" if source["forward"] else "No")
            check.assertEqual(extra["source_flags"], source["flags"])
            counts["source rows"] += 1
            counts["cells"] += len(extra)
        check.assertFalse(peers)
    check.assertFalse(expected)


def verify(read):
    checks = unittest.TestCase()
    counts = Counter()
    seen = set()
    for family, domain, stem, input_pin, output_pin, arg_pin in CASES:
        path = f"src/genie/libs/parser/{family}/tests/{domain}/cli/equal/{stem}"
        raw, model = read(path + "_output.txt"), read(path + "_expected.py")
        checks.assertEqual((_blob(raw), _blob(model)), (input_pin, output_pin))
        seen.add(input_pin)
        counts["input paths"] += 1
        arguments = {}
        if arg_pin:
            arg_raw = read(path + "_arguments.json")
            checks.assertEqual(_blob(arg_raw), arg_pin)
            arguments = json.loads(arg_raw)
            checks.assertIn(set(arguments), ({"ip"}, {"vrf"}))
            counts["argument examples"] += 1
        gold = _model(model)
        (scope,) = gold["vrf"]
        checks.assertEqual(scope, arguments.get("vrf", "default"))
        data = gold["vrf"][scope]
        key = KIND[domain]
        rows = m.parse(key, raw)
        notes = m.annotations(key, raw, rows)
        checks.assertTrue(rows)
        checks.assertEqual(len(rows), len(notes))
        for row in rows:
            checks.assertEqual(tuple(row), m.COLUMNS[key])
            checks.assertTrue(all(type(v) is str for v in row.values()))
            counts[key] += 1
            counts["cells"] += len(row)
        if key == m.PEERS:
            _peer(checks, rows, notes, data)
        elif key == m.INTERFACES:
            _interface(checks, rows, notes, data)
            with checks.assertRaises(ValueError):
                m.confirm_interfaces(raw, rows, 2, None)
        else:
            _groups(checks, rows, notes, data, counts)
            if "ip" in arguments:
                checks.assertEqual({r["group"] for r in rows}, {arguments["ip"]})
        for other in set(m.COLUMNS) - {key}:
            with checks.assertRaises(ValueError):
                m.parse(other, raw)
            counts["wrong roles refused"] += 1
        with checks.assertRaises(ValueError):
            m.parse(key, raw + b"\n" + raw)
        counts["combined replies refused"] += 1
    counts["distinct inputs"] = len(seen)
    checks.assertEqual(
        dict(counts),
        {
            "input paths": 15,
            "argument examples": 6,
            "distinct inputs": 9,
            "cells": 635,
            m.PEERS: 5,
            m.INTERFACES: 8,
            m.GROUPS: 56,
            "source rows": 24,
            "wrong roles refused": 30,
            "combined replies refused": 15,
        },
    )
    return dict(counts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("genie", type=Path)
    args = parser.parse_args()
    print(
        verify(
            lambda name: subprocess.check_output(
                [
                    "git",
                    "--no-lazy-fetch",
                    "-C",
                    str(args.genie),
                    "cat-file",
                    "blob",
                    GENIE + ":" + name,
                ]
            )
        )
    )
