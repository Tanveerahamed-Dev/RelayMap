"""ASA route replay. Shape from Cisco support document 118050, BGP Routes."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.engine import Files, run, verify
from relaymap.inventory import inventory
from relaymap.routing import prefix

# Documentation addresses stand in for endpoints. The timing and metric layout
# is the one in the vendor example linked from docs/discovery.md.
HEADER = "Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP\nGateway of last resort is 192.0.2.1 to network 0.0.0.0\n"
BGP = "B        198.51.100.0 255.255.255.0 [20/0] via 203.0.113.2, 00:05:48"
STATIC = "S        192.0.2.0 255.255.255.0 [1/0] via 203.0.113.1, outside"


def response(*lines):
    return (HEADER + "\n".join(lines) + "\n").encode()


class AsaBgp(unittest.TestCase):
    def test_peer_address_and_uptime_do_not_manufacture_an_interface(self):
        rows = parse("cisco_asa", "routes", response(BGP, STATIC))
        self.assertEqual(len(rows), 2)
        self.assertEqual(
            (rows[0]["nexthopif"], rows[0]["nexthopip"], rows[0]["uptime"]),
            ("", "203.0.113.2", "00:05:48"),
        )
        self.assertEqual(rows[1]["nexthopif"], "outside")
        self.assertEqual(str(prefix("cisco_asa", rows[0])), "198.51.100.0/24")

    def test_other_missing_or_clipped_fields_reject_the_response(self):
        for bad in (
            BGP[:-1],
            BGP[:-3],
            BGP[:-10],
            BGP.replace("05:48", "65:48"),
            BGP.replace("203.0.113.2", "300.0.113.2"),
            BGP.replace("B ", "S "),
            BGP.replace("255.255.255.0 ", ""),
            BGP.replace("B ", "O "),
            BGP.replace("via ", "via? "),
            BGP.replace("B ", "B*"),
            BGP.replace("00:05:48", "1d2h"),
            BGP + " trailing-data",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse("cisco_asa", "routes", response(STATIC, bad))

    def test_no_port_cannot_qualify_a_conditional_target(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("network")))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        content = response(BGP, STATIC)
        (root / "source").mkdir()
        (root / "source/routes.txt").write_bytes(content)
        devices = inventory(
            {
                "devices": [
                    {
                        "name": "source",
                        "platform": "cisco_asa",
                        "host": "192.0.2.9",
                        "datasets": ["routes"],
                    },
                    *[
                        {
                            "name": name,
                            "platform": "cisco_asa",
                            "host": ip,
                            "datasets": ["routes"],
                            "seed": False,
                            "via": ["route_next_hop"],
                        }
                        for name, ip in (
                            ("peer", "203.0.113.2"),
                            ("gateway", "203.0.113.1"),
                        )
                    ],
                ]
            }
        )
        read = []

        class Read(Files):
            def collect(self, device, limit, stop):
                read.append(device.name)
                yield from super().collect(device, limit, stop)

        out = root / "result"
        result = run(devices, Read(root), out, workers=1)
        self.assertEqual(read, ["source", "gateway"])
        self.assertEqual(result, verify(out))
        self.assertEqual((out / "raw/0-routes.bin").read_bytes(), content)
