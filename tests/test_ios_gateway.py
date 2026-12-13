"""Gateway-only displays are observations, never route or session evidence."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import ios_gateway
from relaymap.analysis import lookup
from relaymap.catalog import parse
from relaymap.engine import Files, run, verify
from relaymap.inventory import inventory
from relaymap.paths import route_candidates

# Documentation address substituted into the Cisco Genie display linked
# from docs/ios-gateway.md. No router or gateway is contacted.
DISPLAY = (
    b"Default gateway is 192.0.2.9",
    b"Host               Gateway           Last Use    Total Uses  Interface",
    b"ICMP redirect cache is empty",
)


class GatewayDisplay(unittest.TestCase):
    def test_three_line_display_with_normal_terminal_line_endings(self):
        for newline in (b"\n", b"\r\n", b"\r\r\n"):
            for lines in (DISPLAY, (b"", DISPLAY[0], b"", *DISPLAY[1:], b"")):
                with self.subTest(newline=newline, count=len(lines)):
                    body = newline.join(lines)
                    self.assertEqual(
                        ios_gateway.diagnostic("cisco_ios", "routes", body),
                        "default_gateway_only",
                    )
                    with self.assertRaisesRegex(ValueError, "^unrecognized_output$"):
                        parse("cisco_ios", "routes", body)

    def test_missing_repeated_reordered_or_extra_lines_stay_unclassified(self):
        for i in range(3):
            for replacement in ((), (DISPLAY[i], DISPLAY[i])):
                body = b"\n".join(DISPLAY[:i] + replacement + DISPLAY[i + 1 :])
                self.assertIsNone(ios_gateway.diagnostic("cisco_ios", "routes", body))
        for body in (
            b"\n".join(reversed(DISPLAY)),
            b"\n".join(DISPLAY)[:-1],
            b"\n".join(DISPLAY) + b"\n--More--",
            b"\n".join(DISPLAY) + b"\n" + DISPLAY[0],
            b"\n".join(DISPLAY).replace(b"Total Uses", b""),
        ):
            self.assertIsNone(ios_gateway.diagnostic("cisco_ios", "routes", body))

    def test_only_the_exact_profile_and_selection_qualify(self):
        body = b"\n".join(DISPLAY)
        for profile, dataset in (
            ("cisco_ios", "arp"),
            ("cisco_ios", "routes.BLUE"),
            ("cisco_nxos", "routes"),
            ("cisco_xr", "routes"),
        ):
            self.assertIsNone(ios_gateway.diagnostic(profile, dataset, body))
        for invalid in (
            b"",
            b"192.0.2.999",
            b"0.0.0.0",
            b"224.0.0.1",
            b"255.255.255.255",
        ):
            self.assertIsNone(
                ios_gateway.diagnostic(
                    "cisco_ios", "routes", body.replace(b"192.0.2.9", invalid)
                )
            )

    def test_sealed_direct_replay_preserves_the_original_failure_and_no_discovery(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        devices = inventory(
            {
                "devices": [
                    {
                        "name": "seed",
                        "host": "192.0.2.1",
                        "platform": "cisco_ios",
                        "datasets": ["routes"],
                    },
                    {
                        "name": "candidate",
                        "host": "192.0.2.9",
                        "platform": "cisco_ios",
                        "datasets": ["routes"],
                        "seed": False,
                        "via": ["route_next_hop"],
                    },
                ]
            }
        )
        source = folder / "input"
        (source / "seed").mkdir(parents=True)
        body = b"\r\n".join(DISPLAY)
        (source / "seed" / "routes.txt").write_bytes(body)
        out = folder / "result"
        snap = run(devices, Files(source), out, workers=1)
        self.assertEqual(snap, verify(out))
        self.assertEqual((out / "raw" / "0-routes.bin").read_bytes(), body)
        (result,) = snap["devices"][0]["results"]
        self.assertEqual(
            (result["status"], result["error"], result["rows"]),
            ("failed", "unrecognized_output", []),
        )
        self.assertIsNone(snap["devices"][1]["depth"])
        self.assertEqual(snap["discovery"][1]["eligible_rows"], 0)
        self.assertEqual(lookup(snap, "seed", "203.0.113.7")["status"], "unknown")
        (branch,) = route_candidates(snap, "seed", "203.0.113.7")["branches"]
        self.assertEqual(branch["stop"], "unrecognized_output")
        self.assertEqual(branch["steps"], [])
