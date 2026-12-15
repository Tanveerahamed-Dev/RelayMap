"""Check pinned Cisco CEF data and explicit unsupported cases without device access."""

import argparse
import ast
import hashlib
import ipaddress
import json
import re
import subprocess
import unittest
from pathlib import Path

import yaml

from relaymap import recorded_cef as cef
from relaymap.catalog import parse
from relaymap.forwarding_tables import DETAIL, IOS

NTC = "e60dae39a28d148253e751176bd3ff15e35bfd56"
GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
NTC_CASES = (
    (
        "show_ip_cef_detail_c2800_v1",
        "e00ebfc6b22f597da329c9d29b88f1a0f3a6a74d",
        "4755855df9a58c9161682f6bc8582568da2199fa",
    ),
    (
        "show_ip_cef_detail_c2800_v2",
        "ee87db7c7ab0bb9ecb1a20b6342fb3d9c36759eb",
        "c57bca253a9d660a919a2054751a0b08ca5e5287",
    ),
    (
        "show_ip_cef_detail_c2900_v1",
        "bc5c47513f7ae1b8b3878e1b0b1099defe531ce9",
        "d04a19a1f37af9828f690260cae3da16f1115f1a",
    ),
    (
        "show_ip_cef_detail_c3750",
        "69f7888914091d4ecd70c253eb7a79c5656a1af8",
        "5ab9ad7acc3cb7b4cb44b492ae6af2bed3b91c6e",
    ),
    (
        "show_ip_cef_detail_c3850_v1",
        "825c6c714aa2d122d1e422b6c7121de7e39c86fc",
        "07d2f3e491da6689ffd97de2aa4e68bcf56a69d6",
    ),
    (
        "show_ip_cef_detail_c3850_v2",
        "0e2d2668203df0e61987395b46a8d775c1f76ccb",
        "ca49874a0d25564354a191ce70460fece1387bcf",
    ),
)
GENIE_CASES = (
    (
        1,
        "cd3f57c232c5f7ea58c35d27736553c9ff6ca18e",
        "6be5be09b99dd9c6970b70a87728ff0ee74ff93f",
        "a2d68159b0e09c3839f27e1476f440ec7ef87ace",
    ),
    (
        2,
        "23ccc4933fc0ccc18279de1dd1d621f77b7bd588",
        "ee8e80534f0de3955a017c72776d6ffba69243c2",
        "b986b01c985adfb2f8b7c1aa8c4999c999451fd6",
    ),
    (
        3,
        "c9a87db4affef8f1922500127dc2e936062a1fb5",
        "4ff5788bed586db428d9084307c971b7026d9d34",
        "2318cb6868f27d5f29d8296ba36fb80e754e5bb6",
    ),
    (
        4,
        "e6eb953229c2fab6d205d3d99788670dad2a34d2",
        "368b783a1b094f5fd80376654d85be93fe67709b",
        "4848662b466b8a96b19854707842e42faad5fb1d",
    ),
    (
        5,
        "eeb1a90e03fa669cfde92a9d04aa66c605fc2b07",
        "883669d60ede212ff698857c7f73f32eef10829a",
        "c51861f5309a46561ea986bb0644846dde5727bd",
    ),
)


def _check(data, blob):
    if (
        hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        != blob
    ):
        raise ValueError("unexpected Git object")
    return data


def _literal(raw):
    (assignment,) = ast.parse(raw).body
    if (
        not isinstance(assignment, ast.Assign)
        or len(assignment.targets) != 1
        or not isinstance(assignment.targets[0], ast.Name)
        or assignment.targets[0].id != "expected_output"
    ):
        raise ValueError("unrecognized public reference")
    return ast.literal_eval(assignment.value)


def verify(ntc, genie):
    checks = unittest.TestCase()
    template = _check(
        ntc("ntc_templates/templates/" + cef._TEMPLATE),
        "1f08d439636146fd06b14e9a0751ed92d27128e2",
    )
    checks.assertEqual(hashlib.sha256(template).hexdigest(), cef._PIN)
    checks.assertEqual(
        tuple(
            v.lower()
            for v in re.findall(
                r"^Value (?:Required|List) (\S+) ", template.decode(), re.MULTILINE
            )
        ),
        cef.COLUMNS,
    )
    terminals = 0
    for stem, raw_pin, expected_pin in NTC_CASES:
        path = "tests/cisco_ios/show_ip_cef_detail/" + stem
        raw = _check(ntc(path + ".raw"), raw_pin)
        expected = yaml.safe_load(_check(ntc(path + ".yml"), expected_pin))[
            "parsed_sample"
        ]
        # Reject all as candidates for this additional, labeled layout. Preserve
        # the accepted standard reading and the five existing refusals.
        with checks.assertRaises(ValueError):
            cef._read(raw)
        if stem != "show_ip_cef_detail_c3850_v2":
            with checks.assertRaises(ValueError):
                parse(IOS, DETAIL, raw)
            continue
        checks.assertEqual(parse(IOS, DETAIL, raw), expected)
        lines = raw.decode().splitlines()
        for first in range(len(lines)):
            name = lines[first].partition(",")[0]
            if name not in cef._SPECIAL:
                continue
            (match,) = [
                r
                for r in expected
                if r["ip_address"] + "/" + r["prefix_length"] == name
            ]
            entry = cef._section(lines[first : first + 3], "3")
            checks.assertEqual(entry.row, match)
            terminals += 1
    checks.assertEqual(terminals, 7)
    problems = []
    for case, args_pin, raw_pin, expected_pin in GENIE_CASES:
        stem = f"src/genie/libs/parser/iosxe/tests/ShowIpCefDetail/cli/equal/golden_output_{case}_"
        args = json.loads(_check(genie(stem + "arguments.json"), args_pin))
        raw = _check(genie(stem + "output.txt"), raw_pin)
        model = _literal(_check(genie(stem + "expected.py"), expected_pin))
        with checks.assertRaises(ValueError):
            cef._read(raw)
        vrf = args.get("vrf", "default")
        output = model["vrf"][vrf]["address_family"]["ipv4"]["prefix"]
        (prefix,) = output
        reported = re.findall(rb"^(\d+(?:\.\d+){3}/\d+), epoch", raw, re.MULTILINE)
        checks.assertEqual(reported, [prefix.encode()])
        if str(ipaddress.IPv4Network(args["prefix"])) != prefix:
            problems.append(case)
        if case == 1:
            checks.assertEqual(len(output[prefix]["nexthop"]), 4)
            checks.assertEqual(raw.count(b"repair: attached-nexthop "), 4)
    # The fifth published argument and printed prefix differ. Do not
    # reinterpret a scoped display as a complete table or command transcript.
    checks.assertEqual(problems, [5])
    return {
        "NTC cases": len(NTC_CASES),
        "terminal actions": terminals,
        "prefix-specific examples held": len(GENIE_CASES),
        "argument discrepancies": problems,
    }


def _blob(folder, pin):
    def read(path):
        return subprocess.check_output(
            [
                "git",
                "--no-lazy-fetch",
                "-C",
                str(folder),
                "cat-file",
                "blob",
                pin + ":" + path,
            ]
        )

    return read


if __name__ == "__main__":
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("ntc", type=Path)
    options.add_argument("genie", type=Path)
    args = options.parse_args()
    print(verify(_blob(args.ntc, NTC), _blob(args.genie, GENIE)))
