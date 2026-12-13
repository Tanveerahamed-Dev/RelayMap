"""Offline checks using synthetic values and the published IOS display shapes."""

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import facts, ios_ip, ip_observations
from relaymap.catalog import parse
from relaymap.engine import Files, run, verify
from relaymap.inventory import Device

# NTC 9.1.0 tests/cisco_ios/show_ip_interface/cisco_ios_show_ip_interface2.raw
# lines 1--3. The following bare header in that source remains unsupported.
SINGLE = b"""GigabitEthernet2/23 is up, line protocol is up
  Inbound  access list is not set
"""
# Cisco Catalyst 6500 Port ACLs, physical port example. The port channel
# below is a simulation using the same two lines with documentation labels.
PAIR = b"""GigabitEthernet6/1 is up, line protocol is up
  Inbound  access list is simple-ip-acl
  Outgoing access list is not set
"""
CHANNEL = b"""Port-channel3 is up, line protocol is up
  Inbound  access list is ACL-IN
  Outgoing access list is ACL-OUT
"""
NUMBERED = b"""Vlan20 is up, line protocol is up
  Internet address is 198.51.100.1/24
  MTU is 1500 bytes
  Helper address is not set
  Directed broadcast forwarding is disabled
  Outgoing access list is not set
  Inbound  access list is not set
  IP fast switching is enabled
"""
REGULAR = b'  VPN Routing/Forwarding "BLUE"\n'
# See the GitHub fixture referenced in docs/ip-interfaces.md, lines 22--24.
EMPTY = b'  Downstream VPN Routing/Forwarding ""\n'
NEXT = b"  IP multicast fast switching is enabled\n"


def rows(raw):
    return parse(ios_ip.PROFILE, ios_ip.IP, raw)


def observations(raw):
    data = rows(raw)
    info = ios_ip.context(raw)
    table = {
        "dataset": ios_ip.IP,
        "rows": data,
        "status": "ok",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "ipv4_context": info,
    }
    device = {"name": "example", "platform": ios_ip.PROFILE, "results": [table]}
    return data, info, list(facts.interfaces(device))


class PortAclSections(unittest.TestCase):
    def test_both_public_shapes_and_synthetic_port_channel(self):
        raw = SINGLE + PAIR + NUMBERED + CHANNEL
        data, info, ports = observations(raw)
        self.assertEqual(
            [r["interface"] for r in data],
            ["GigabitEthernet2/23", "GigabitEthernet6/1", "Vlan20", "Port-channel3"],
        )
        self.assertEqual(
            [(r["inbound_acl"], r["outgoing_acl"]) for r in data],
            [("", ""), ("simple-ip-acl", ""), ("", ""), ("ACL-IN", "ACL-OUT")],
        )
        self.assertEqual(info[0]["inbound_acl"], "not_set")
        self.assertEqual(info[0]["outgoing_acl"], "unreported")
        self.assertEqual(info[1]["inbound_acl"], "interface")
        self.assertEqual(info[1]["outgoing_acl"], "not_set")
        self.assertEqual(info[2]["address_mode"], "numbered")
        for pos in (0, 1, 3):
            self.assertEqual(info[pos]["address_mode"], "unreported")
            self.assertEqual(info[pos]["helper_label"], "unreported")
            self.assertEqual(info[pos]["scope_label"], "unreported")
            self.assertEqual(data[pos]["ip_address"], [])
            self.assertEqual(data[pos]["prefix_length"], [])
            self.assertFalse(data[pos]["mtu"])
            self.assertFalse(data[pos]["vrf"])
            self.assertEqual(ports[pos]["addresses"], [])
            self.assertIsNone(ports[pos]["vrf"])
        self.assertEqual(
            [(a["row"], a["address"]) for a in facts.addresses(ports)],
            [(3, "198.51.100.1")],
        )
        self.assertEqual(rows(raw.replace(b"\n", b"\r\n")), data)
        for key in (ios_ip.GENERAL, ios_ip.VRF):
            with self.assertRaises(ValueError):
                parse(ios_ip.PROFILE, key, raw)

    def test_single_physical_line_needs_reported_address_elsewhere(self):
        for label in (
            b"Ethernet0/1",
            b"GigabitEthernet1/0/1",
            b"TenGigabitEthernet1/0/1",
        ):
            for state in (
                b"up, line protocol is up",
                b"down, line protocol is down",
                b"administratively down, line protocol is down",
            ):
                section = SINGLE.replace(b"GigabitEthernet2/23", label).replace(
                    b"up, line protocol is up", state
                )
                self.assertEqual(
                    rows(NUMBERED + section)[1]["interface"], label.decode()
                )
                with self.assertRaises(ValueError):
                    rows(section)

    def test_partial_rows_other_layouts_and_unknown_values_are_rejected(self):
        head, inbound = SINGLE.splitlines(keepends=True)
        ch, enter, leave = CHANNEL.splitlines(keepends=True)
        for fragment in (
            head,
            head + inbound + inbound,
            head + leave,
            head + leave + enter,
            head + enter,
            ch + enter,
            ch + leave,
            ch + enter + leave + leave,
            ch + enter + leave + b"  MTU is 1500 bytes\n",
            ch + enter + leave + b"  IP fast switching is enabled\n",
            ch + enter + b"\n" + leave,
            CHANNEL.replace(b"ACL-IN", b"not"),
            CHANNEL.replace(b"ACL-OUT", b"not set extra"),
            SINGLE.replace(b"GigabitEthernet2/23", b"Vlan30"),
            SINGLE.replace(b"GigabitEthernet2/23", b"Port-channel2"),
            SINGLE.replace(b"GigabitEthernet2/23", b"Ethernet0/2.1"),
            SINGLE.replace(b"protocol is up", b"protocol is unknown"),
            SINGLE.replace(b"  Inbound  ", b"  Inbound Common "),
            SINGLE + SINGLE,
        ):
            with self.subTest(fragment=fragment), self.assertRaises(ValueError):
                rows(NUMBERED + fragment)
        for raw in (
            SINGLE + PAIR + CHANNEL,
            SINGLE
            + b"Vlan10 is down, line protocol is down\n  Internet protocol processing disabled\n",
            SINGLE + NUMBERED.replace(b"/24", b"/36"),
            SINGLE + NUMBERED.replace(b"  MTU is 1500 bytes\n", b""),
        ):
            with self.assertRaises(ValueError):
                rows(raw)


class DownstreamLabel(unittest.TestCase):
    def test_explicit_empty_downstream_keeps_the_regular_column(self):
        body = NUMBERED + REGULAR + EMPTY + NEXT
        data, info, ports = observations(body)
        self.assertEqual(data, rows(NUMBERED + REGULAR + NEXT))
        self.assertEqual(data[0]["vrf"], "BLUE")
        self.assertEqual(ports[0]["vrf"], "BLUE")
        self.assertEqual(info[0]["scope_label"], "interface")
        self.assertEqual(
            info[0]["display_notes"],
            [
                {
                    "kind": "empty_downstream_vrf",
                    "first": 10,
                    "last": 10,
                    "sha256": hashlib.sha256(EMPTY.rstrip(b"\n")).hexdigest(),
                }
            ],
        )
        self.assertEqual(info, ios_ip.context(body.replace(b"\n", b"\r\r\n")))
        self.assertNotIn("display_notes", ios_ip.context(NUMBERED + REGULAR + NEXT)[0])
        # The two pinned public IOS displays use different indent widths.
        indented = b" " * 8 + EMPTY
        alternate = body.replace(EMPTY, indented)
        self.assertEqual(data, rows(alternate))
        self.assertEqual(
            ios_ip.context(alternate)[0]["display_notes"][0]["sha256"],
            hashlib.sha256(indented.rstrip(b"\n")).hexdigest(),
        )

    def test_only_the_complete_empty_downstream_group_is_accepted(self):
        tunnel = b'  Tunnel VPN Routing/Forwarding "RED"\n'
        for tail in (
            EMPTY + NEXT,
            EMPTY + REGULAR + NEXT,
            REGULAR + EMPTY,
            REGULAR + EMPTY + EMPTY + NEXT,
            REGULAR + EMPTY + b"\n" + NEXT,
            REGULAR + EMPTY + NEXT + REGULAR,
            REGULAR + EMPTY + NEXT + tunnel,
            REGULAR + EMPTY + tunnel + NEXT,
            REGULAR + EMPTY.replace(b'""', b'"D"') + NEXT,
            REGULAR + EMPTY.replace(b'""', b'" "') + NEXT,
            REGULAR + EMPTY.replace(b'""', b"") + NEXT,
            REGULAR + EMPTY.replace(b'""', b'"" suffix') + NEXT,
            REGULAR + EMPTY.replace(b"Forwarding", b"Forward") + NEXT,
            REGULAR + EMPTY.replace(b"VPN", b"") + NEXT,
            REGULAR + EMPTY.replace(b"Downstream ", b"Downstream  ") + NEXT,
            REGULAR + b" " + EMPTY + NEXT,
            REGULAR + EMPTY + NEXT.replace(b"enabled", b"unknown"),
            tunnel + EMPTY + NEXT,
        ):
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                rows(NUMBERED + tail)

    def test_disabled_and_incomplete_sections_do_not_qualify(self):
        for base in (
            b"Vlan20 is up, line protocol is up\n  Internet protocol processing disabled\n",
            NUMBERED.replace(b"  MTU is 1500 bytes\n", b""),
            NUMBERED.replace(b"198.51.100.1", b"198.51.100.500"),
        ):
            with self.assertRaises(ValueError):
                rows(base + REGULAR + EMPTY + NEXT)


class SectionReplay(unittest.TestCase):
    def test_ambiguous_evidence_is_not_promoted_after_file_replay(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )
        inputs = root / "input"
        folder = inputs / "edge"
        folder.mkdir(parents=True)
        raw = SINGLE + NUMBERED + REGULAR + EMPTY + NEXT
        (folder / "ip_interfaces.txt").write_bytes(raw)
        membership = (
            b"Interface              IP-Address       VRF             Protocol\n"
            b"Vlan20                 198.51.100.1     BLUE            up\n"
        )
        (folder / "vrf_interfaces.txt").write_bytes(membership)
        device = Device("edge", "192.0.2.44", ios_ip.PROFILE, (ios_ip.IP, ios_ip.VRF))
        out = root / "snapshot"
        saved = run([device], Files(inputs), out)
        self.assertEqual(verify(out), saved)
        result, member = saved["devices"][0]["results"]
        self.assertEqual((result["status"], member["status"]), ("ok", "ok"))
        self.assertEqual(result["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual((out / "raw/0-ip_interfaces.bin").read_bytes(), raw)
        acl, display = ip_observations.observations(saved)["rows"]
        self.assertEqual(acl["state"], "unconfirmed")
        self.assertEqual(acl["mode"], "unreported")
        self.assertEqual(acl["addresses"], [])
        self.assertIsNone(acl["interface_vrf"])
        self.assertEqual(display["interface_vrf"], display["membership_vrf"])
        self.assertEqual(display["state"], "unconfirmed")
        self.assertIn("additional_display_notes", display["reasons"])
        self.assertEqual(display["evidence"][0]["row"], 2)
        self.assertEqual(result["ipv4_context"][1]["display_notes"][0]["first"], 10)
