"""Independently check named route sections of pinned NTC raw and YAML samples."""

import re
import sys
import unittest
from collections import Counter
from pathlib import Path

import yaml

from relaymap.catalog import parse
from relaymap.scopes import PROFILES
from tests.test_profiles import _objects


def verify(repo):
    tests = unittest.TestCase()
    tables = Counter()
    rows = Counter()
    gaps = []
    heading = re.compile(
        rb'(?m)^(IP Route Table for VRF\s+"|VRF(?: name)?:[ \t]+|Routing Table:[ \t]+)([^"\s]+)'
    )
    for (platform, key), path, raw, provided in _objects(repo):
        if key != "routes" or platform not in PROFILES:
            continue
        matches = list(heading.finditer(raw))
        reference = yaml.safe_load(provided)["parsed_sample"]
        for n, m in enumerate(matches):
            vrf = m[2].decode("utf-8")
            if vrf == "default":
                continue
            dataset = "routes." + vrf
            end = matches[n + 1].start() if n + 1 < len(matches) else len(raw)
            section = raw[m.start() : end]
            expected = [r for r in reference if r["vrf"] == vrf]
            if not expected:
                gaps.append((path.rsplit("/", 1)[-1], vrf))
                with tests.assertRaisesRegex(ValueError, "^unrecognized_output$"):
                    parse(platform, dataset, section)
                continue
            tests.assertEqual(parse(platform, dataset, section), expected, path)
            with tests.assertRaises(ValueError):
                parse(platform, "routes.UNSELECTED", section)
            tables[platform] += 1
            rows[platform] += len(expected)
            print(platform, vrf, len(expected), "matched rows")
    tests.assertEqual(gaps, [("cisco_ios_show_ip_route_wildcard.raw", "Mgmt")])
    tests.assertEqual(tables, {"cisco_ios": 3, "cisco_nxos": 5, "arista_eos": 2})
    tests.assertEqual(rows, {"cisco_ios": 42, "cisco_nxos": 42, "arista_eos": 21})
    print(
        tables.total(),
        "named sections,",
        rows.total(),
        "rows. One empty section declined.",
    )


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
