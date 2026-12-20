"""Offline simulations adapted from NTC 9.1.0. See docs/endpoint.md for provenance."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from relaymap.cli import main
from relaymap.endpoint import locate
from relaymap.engine import Files, digest, run, verify
from relaymap.inventory import Device, inventory, read_json

DEMO = Path(__file__).resolve().parents[1] / "examples" / "demo"
IP = "192.0.2.11"
MAC = "02:00:00:00:00:ab"

# Deliberately repeat one IOS row and reuse an IPv4 address in two EOS VRFs.
IOS = {
    "arp": b"""Protocol  Address              Age(min)       Hardware Addr     Type      Interface
Internet  192.0.2.11           -              0200.0000.00ab    ARPA      Vlan10
""",
    "mac": b"""Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
  10    0200.0000.00ab    DYNAMIC     Gi1/0/7
  10    0200.0000.00ab    DYNAMIC     Gi1/0/7
  20    0200.0000.00ab    DYNAMIC     Gi1/0/3
""",
    "ports": b"""Port      Name               Status       Vlan       Duplex  Speed Type
Gi1/0/7   AccessPoint        connected    10         a-full a-1000 10/100/1000BaseTX
""",
}
NX = {
    "arp": b"""Address         Age       MAC Address     Interface
192.0.2.12      00:00:57  0200.0000.00ab  Ethernet1/41
192.0.2.13      -         INCOMPLETE      Vlan1425
""",
    "mac": b"""     VLAN       MAC Address       Type     age    Secure  NTFY     Ports
------------+-----------------+----------+-------+------+------+------------------
*    145        0200.0000.00ab   static     -        F      F    Drop
""",
}
EOS = {
    "arp": b"""VRF: MGMT
Address         Age (sec)  Hardware Addr   Interface
192.0.2.11          0:00:00  0200.0000.00ab  Vlan1

VRF: default
Address         Age (sec)  Hardware Addr   Interface
192.0.2.11               0 0200.0000.00cd  Vlan101, Port-Channel2
""",
    "mac": b"""Vlan    mac Address       Type        Ports      Moves   Last Move
----    -----------       ----        -----      -----   ---------
   3    0200.0000.00cd    STATIC      Et7
""",
}
JUNOS = {
    "arp": b"""MAC Address       Address         Interface     Flags
02:00:00:00:00:ab 192.0.2.14      vlan.20        none
Total entries: 1
""",
    "mac": b"""MAC flags (S - static MAC, D - dynamic MAC, L - locally learned, P - Persistent static
SE - statistics enabled, NM - non configured MAC, R - remote PE MAC, O - ovsdb MAC)

Ethernet switching table : 2 entries, 2 learned
Routing instance : default-switch
Vlan MAC MAC Age Logical
name address flags interface
BD-903691 02:00:00:00:00:ab D - ae2.0
Vlan3117 02:00:00:00:00:cd D - xe-0/0/3.0
""",
}


class EndpointTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.out = self.root / "run"

    def capture(self, *cases):
        devices = []
        for i, (platform, responses) in enumerate(cases, start=1):
            name = f"device-{i}"
            devices.append(Device(name, f"198.51.100.{i}", platform, tuple(responses)))
            folder = self.root / name
            folder.mkdir()
            for dataset, body in responses.items():
                (folder / f"{dataset}.txt").write_bytes(body)
        run(devices, Files(self.root), self.out)
        return verify(self.out)

    def test_demo_partial_coverage_and_cli(self):
        with patch("socket.socket", side_effect=AssertionError("offline")):
            run(inventory(read_json(DEMO / "inventory.json")), Files(DEMO / "responses"), self.out)
            with redirect_stdout(io.StringIO()) as stream:
                self.assertEqual(main(["locate", str(self.out), "192.0.2.13"]), 2)
        data = json.loads(stream.getvalue())
        self.assertEqual(data["status"], "partial")
        self.assertEqual([r["device"] for r in data["arp"]], ["core-01"])
        self.assertEqual(data["mac"], [])
        gaps = data["coverage_gaps"]
        self.assertEqual(sum(g["reason"] == "not_requested" for g in gaps), 4)
        self.assertEqual([g["device"] for g in gaps if g["reason"] == "missing_capture"], ["floor-03"])
        self.assertEqual(locate(verify(self.out), "192.0.2.99")["status"], "unknown")

    def test_cli_locate_holds_an_earlier_continuation_match(self):
        from relaymap.engine import recover

        first = Device("earlier", "198.51.100.1", "cisco_ios", ("arp", "mac"))
        second = Device("assigned", "198.51.100.2", "cisco_ios", ("arp", "mac"))
        for device in (first, second):
            folder = self.root / device.name
            folder.mkdir()
            for dataset in ("arp", "mac"):
                body = IOS[dataset]
                if device is second:
                    body = body.replace(b"0200.0000.00ab", b"0200.0000.00cd")
                (folder / f"{dataset}.txt").write_bytes(body)

        class StopSecond(Files):
            def collect(self, device, limit, stop):
                if device.name == second.name:
                    raise InterruptedError("fixture stopped before second device")
                yield from super().collect(device, limit, stop)

        recovered, continued, fresh = (self.root / n for n in ("recovery", "continued", "fresh"))

        def observe(folder, address):
            with redirect_stdout(io.StringIO()) as stream:
                code = main(["locate", str(folder), address])
            return code, json.loads(stream.getvalue())

        with patch("socket.socket", side_effect=AssertionError("offline")):
            with self.assertRaises(InterruptedError):
                run([first, second], StopSecond(self.root), self.out, workers=1)
            recover(self.out, recovered)
            finished = run([first, second], Files(self.root), continued, resume=recovered)
            self.assertEqual(set(finished["continuation"]["retained"]), {"0"})
            run([first, second], Files(self.root), fresh)
            rc, direct = observe(fresh, MAC)
            self.assertEqual((rc, direct["status"]), (0, "matched"))
            rc, assigned = observe(continued, "02:00:00:00:00:cd")
            self.assertEqual((rc, assigned["status"]), (0, "matched"))
            self.assertNotIn("continued_witness_devices", assigned)
            rc, historical = observe(continued, MAC)
            self.assertEqual((rc, historical["status"]), (2, "partial"))
            self.assertEqual(historical["continued_witness_devices"], ["earlier"])
            for key in ("arp", "mac"):
                self.assertEqual([r["sha256"] for r in historical[key]], [r["sha256"] for r in direct[key]])
                self.assertTrue(historical[key])

    def test_same_address_across_scopes_retains_all_rows(self):
        snapshot = self.capture(("cisco_ios", IOS), ("cisco_nxos", NX),
                                ("arista_eos", EOS), ("juniper_junos", JUNOS))
        data = locate(snapshot, IP)
        self.assertEqual(data["status"], "matched")
        self.assertEqual([r["vrf"] for r in data["arp"]], [None, "MGMT", "default"])
        self.assertEqual([r["mac"] for r in data["arp"]], [MAC, MAC, "02:00:00:00:00:cd"])
        self.assertEqual([r["vlan"] for r in data["mac"]], ["10", "10", "20", "145", "3", None, "3117"])
        self.assertEqual(data["mac"][5]["bridge_domain"], "903691")
        self.assertEqual(data["mac"][3]["ports"], ["Drop"])
        self.assertEqual(data["mac"][4]["ports"], ["Et7"])
        self.assertEqual(data["mac"][6]["ports"], ["xe-0/0/3.0"])
        self.assertEqual([r["row_number"] for r in data["mac"][:3]], [1, 2, 3])
        self.assertTrue(all(r["relation"] == "arp_mac_candidate" for r in data["mac"]))
        self.assertEqual(data["arp"][0]["sha256"], digest(IOS["arp"]))
        self.assertEqual(data["mac"][0]["sha256"], digest(IOS["mac"]))
        self.assertEqual(len(data["port_context"]), 1)
        self.assertEqual(data["port_context"][0]["sha256"], digest(IOS["ports"]))
        self.assertEqual(data["coverage_gaps"], [])

    def test_exact_mac_forms_are_equivalent_and_do_not_expand_to_other_macs(self):
        snapshot = self.capture(("arista_eos", EOS), ("juniper_junos", JUNOS))
        data = locate(snapshot, MAC)
        for query in ("0200.0000.00AB", "02-00-00-00-00-ab", "0200000000ab", MAC.upper()):
            self.assertEqual(locate(snapshot, query), data)
        self.assertEqual([row["ip"] for row in data["arp"]], [IP, "192.0.2.14"])
        self.assertEqual([row["ports"] for row in data["mac"]], [["ae2.0"]])
        self.assertEqual(data["mac"][0]["relation"], "exact_mac")
        self.assertEqual(locate(snapshot, "192.0.2.111")["status"], "no_captured_match")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["locate", str(self.out), MAC]), 0)
            self.assertEqual(main(["locate", str(self.out), "192.0.2.111"]), 2)
            self.assertEqual(main(["locate", str(self.out), "invalid"]), 1)

    def test_unresolved_arp_cannot_select_mac_rows(self):
        data = locate(self.capture(("cisco_nxos", NX)), "192.0.2.13")
        self.assertEqual(data["status"], "partial")
        self.assertIsNone(data["arp"][0]["mac"])
        self.assertEqual(data["mac"], [])
        self.assertEqual(data["coverage_gaps"][0]["reason"], "unresolved_arp")

    def test_unreported_destination_stays_unknown(self):
        table = b"""      vlan   mac address    type   learn    age                 ports
-----+----+---------------+-------+-----+----------+-----------------------------
 *      728 0200.0000.00ab   static  Yes       -
"""
        data = locate(self.capture(("cisco_ios", {**IOS, "mac": table})), MAC)
        self.assertEqual(data["status"], "partial")
        self.assertEqual(data["mac"][0]["ports"], [])
        self.assertEqual(data["coverage_gaps"][0]["reason"], "unreported_port")

    def test_parser_failure_preserves_provenance(self):
        body = b"unrecognized format"
        snapshot = self.capture(("cisco_ios", {**IOS, "mac": body}))
        data = locate(snapshot, IP)
        self.assertEqual(data["status"], "partial")
        self.assertEqual(data["coverage_gaps"][0]["sha256"], digest(body))
        self.assertEqual(data["coverage_gaps"][0]["reason"], "unrecognized_output")

    def test_invalid_queries(self):
        for invalid in ("02:00:00-00:00:ab", "0200.0000.00ag", "192.0.2", "192.0.2.0/24",
                        "192.0.2.256", "192.0.2.1 test", "::1", "device", "0", "", None):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                locate({}, invalid)
