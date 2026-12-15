"""Check public CEF field roles with a local Cisco reference and pinned Git data."""

import argparse
import hashlib
import html
import re
import unittest
from pathlib import Path

from relaymap import recorded_scoped_cef as reader
from tests import verify_recorded_cef_sources as cef
from tests.verify_forwarding_sources import PAGES


def verify(page, ntc, genie):
    checks = unittest.TestCase()
    checks.assertEqual(hashlib.sha256(page).hexdigest(), PAGES["cef-reference"])
    lines = [
        html.unescape(re.sub(r"<[^>]+>", "", text)).replace("\r", "").strip("\n")
        for text in re.findall(
            r"<pre[^>]*>(.*?)</pre>", page.decode(), re.DOTALL | re.IGNORECASE
        )
    ]
    (at,) = [
        i
        for i, line in enumerate(lines)
        if line.startswith("  local label info: other/")
    ]
    excerpt = lines[at : at + 3]
    checks.assertEqual(
        hashlib.sha256("\n".join(excerpt).encode()).hexdigest(),
        "efacba63a8d714a3e40186c1ff40fddd0740aa08151ffc9cfd128e6ffc98886d",
    )
    # Assess literal cells with their original nesting. This display targets
    # one prefix and contains a repair branch outside the supported layout.
    checks.assertEqual(reader._OTHER.fullmatch(excerpt[0])[1], "24")
    checks.assertEqual(reader._VIA.fullmatch(excerpt[1]).groups(), ("10.6.16.6", "23"))
    checks.assertEqual(
        reader.cef._HOP.fullmatch(excerpt[2][2:]).groups(),
        ("10.2.3.3", "Ethernet1/0", "17"),
    )
    checks.assertIsNone(reader._VIA.fullmatch(lines[at + 3]))
    with checks.assertRaises(ValueError):
        reader._read("\n".join(lines[at - 1 : at + 5]).encode())
    result = cef.verify(ntc, genie)
    for stem, read_pin, _ in cef.NTC_CASES:
        data = cef._check(
            ntc("tests/cisco_ios/show_ip_cef_detail/" + stem + ".raw"), read_pin
        )
        with checks.assertRaises(ValueError):
            reader._read(data)
    for case, _, read_pin, _ in cef.GENIE_CASES:
        data = cef._check(
            genie(
                f"src/genie/libs/parser/iosxe/tests/ShowIpCefDetail/cli/equal/golden_output_{case}_output.txt"
            ),
            read_pin,
        )
        with checks.assertRaises(ValueError):
            reader._read(data)
    return {**result, "isolated Cisco cells": 6, "other whole displays held": 12}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cisco_reference", type=Path)
    parser.add_argument("ntc", type=Path)
    parser.add_argument("genie", type=Path)
    args = parser.parse_args()
    print(
        verify(
            args.cisco_reference.read_bytes(),
            cef._blob(args.ntc, cef.NTC),
            cef._blob(args.genie, cef.GENIE),
        )
    )
