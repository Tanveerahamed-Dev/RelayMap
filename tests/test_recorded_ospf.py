"""Local, synthetic detail displays built from the documented IOS field layouts."""

import hashlib
import unittest
from copy import deepcopy
from unittest.mock import patch

from relaymap import recorded_ospf as ospf
from relaymap.catalog import COMMANDS

# Template labels and ordering come from the sources in docs/recorded-ospf.md.
# Device labels, addresses, identifiers and values are simulated.
BROADCAST = b"""GigabitEthernet1/0 is up, line protocol is up
  Internet Address 192.0.2.1/24, Area 0, Attached via Network Statement
  Process ID 12, Router ID 192.0.2.1, Network Type BROADCAST, Cost: 50
  Topology-MTID    Cost    Disabled    Shutdown      Topology Name
     0              50         no          no            Base
  Transmit Delay is 1 sec, State BDR, Priority 5
  Designated Router (ID) 192.0.2.2, Interface address 192.0.2.2
  Backup Designated router (ID) 192.0.2.1, Interface address 192.0.2.1
  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5
    oob-resync timeout 40
    Hello due in 00:00:02
  Supports Link-local Signaling (LLS)
  Cisco NSF helper support enabled
  IETF NSF helper support enabled
  Index 1/3/4, flood queue length 0
  Next 0x0(0)/0x0(0)/0x0(0)
  Last flood scan length is 2, maximum is 6
  Last flood scan time is 0 msec, maximum is 3 msec
  Neighbor Count is 2, Adjacent neighbor count is 1
    Adjacent with neighbor 192.0.2.2 (Designated Router)
  Suppress hello for 0 neighbor(s)
"""
LOOP = b"""Loopback2 is up, line protocol is up
  Internet Address 203.0.113.2/32, Interface ID 7, Area 0.0.0.1
  Attached via Interface Enable
  Process ID 12, Router ID 192.0.2.1, Network Type LOOPBACK, Cost: 1
  Topology-MTID    Cost    Disabled    Shutdown      Topology Name
     0              1          no          no            Base
  Enabled by interface config, including secondary ip addresses
  Loopback interface is treated as a stub Host
"""
DOWN = b"""Tunnel9 is administratively down, line protocol is down
  Interface is unnumbered, Interface ID 9, Area 0
  Using address of Loopback2 (203.0.113.2)
  Attached via Network Statement
  Process ID 12, Router ID 192.0.2.1, Network Type POINT_TO_POINT, Cost: 200
  Topology-MTID    Cost    Disabled    Shutdown      Topology Name
     0              200        no          no            Base
  Transmit Delay is 1 sec, State DOWN
  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5
    oob-resync timeout 40
    No Hellos (Passive interface)
"""


class InterfaceDetails(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def test_full_recorded_fingerprint_only_no_new_route_to_a_device(self):
        self.assertEqual(ospf.DATASET, "ospf_interfaces")
        for family in ("cisco@ios", "cisco@ios-xe", "cisco@ios-xr", None):
            for request in [
                *COMMANDS["cisco_ios"].values(),
                "show ip ospf interface",
                "show ip ospf interface brief",
                "",
                None,
                b"",
            ]:
                self.assertFalse(ospf.identify(family, request))
        self.assertNotIn(ospf.DATASET, COMMANDS["cisco_ios"])
        # Exercise family and byte boundaries without embedding a saved request.
        marker = " " * 16
        with patch.object(
            ospf, "_RECORDED", hashlib.sha256(marker.encode()).hexdigest()
        ):
            for family in ("cisco@ios", "cisco@ios-xe"):
                self.assertTrue(ospf.identify(family, marker))
                self.assertFalse(ospf.identify(family, marker + " "))
            self.assertFalse(ospf.identify("cisco@nx-os", marker))

    def test_roles_and_all_native_counts_stay_separate(self):
        source = BROADCAST + LOOP + DOWN
        data = ospf.parse(source)
        self.assertEqual(len(data), 3)
        self.assertEqual(len(set(ospf.COLUMNS)), len(ospf.COLUMNS))
        for row in data:
            self.assertEqual(tuple(row), ospf.COLUMNS)
            self.assertTrue(all(type(value) is str for value in row.values()))
        first, loop, down = data
        self.assertEqual(
            [
                first[k]
                for k in ("interface", "address", "pid", "cost", "state", "priority")
            ],
            ["GigabitEthernet1/0", "192.0.2.1/24", "12", "50", "BDR", "5"],
        )
        self.assertEqual(
            [
                first[k]
                for k in (
                    "dr_router_id",
                    "bdr_ip_addr",
                    "nbr_count",
                    "adj_nbr_count",
                    "sup",
                )
            ],
            ["192.0.2.2", "192.0.2.1", "2", "1", "0"],
        )
        self.assertEqual(
            (loop["area"], loop["intf_id"], loop["state"]), ("0.0.0.1", "7", "")
        )
        self.assertEqual(
            (down["enable"], down["line_protocol"], down["address"]),
            ("down", "down", "unnumbered"),
        )
        self.assertNotIn("203.0.113.2", down.values())
        for r in (loop, down):
            self.assertEqual(
                (r["nbr_count"], r["adj_nbr_count"], r["sup"]), ("", "", "")
            )
        self.assertEqual(
            ospf.annotations(source, data),
            [{"state": s} for s in ("adjacency_table", "loopback", "down")],
        )
        for newline in (b"\r\n", b"\r\r\n"):
            self.assertEqual(ospf.parse(source.replace(b"\n", newline)), data)
        for newline in (b"\r", b"\r\r\r\n", b"\r\r\r\r\n"):
            with self.assertRaisesRegex(ValueError, "unsupported_control"):
                ospf.parse(source.replace(b"\n", newline))
        altered = deepcopy(data)
        altered[0]["cost"] = "51"
        with self.assertRaisesRegex(ValueError, "recorded_cell_mismatch"):
            ospf.annotations(source, altered)

    def test_passive_and_zero_are_not_missing(self):
        lines = BROADCAST.splitlines(keepends=True)
        raw = BROADCAST.replace(lines[10], b"    No Hellos (Passive interface)\n")
        raw = raw.replace(
            lines[18], b"  Neighbor Count is 0, Adjacent neighbor count is 0\n"
        )
        raw = raw.replace(lines[19], b"")
        (row,) = ospf.parse(raw)
        self.assertEqual((row["nbr_count"], row["adj_nbr_count"]), ("0", "0"))
        self.assertEqual(ospf.annotations(raw, [row]), [{"state": "passive"}])

    def test_short_down_needs_a_later_boundary_or_an_explicit_passive_line(self):
        short = DOWN[: DOWN.index(b"    No Hellos")]
        with self.assertRaisesRegex(ValueError, "ospf_boundary_unconfirmed"):
            ospf.parse(short)
        self.assertEqual(ospf.parse(short + LOOP), ospf.parse(DOWN + LOOP))
        with self.assertRaises(ValueError):
            ospf.parse(short + LOOP.splitlines(keepends=True)[0])
        with self.assertRaises(ValueError):
            ospf.parse(LOOP + short)

    def test_reject_damaged_unsupported_or_duplicate_sections(self):
        lines = BROADCAST.splitlines(keepends=True)
        cases = (
            b"",
            b"\xff",
            b"\0",
            b"X" * 4097,
            b"--More--",
            b"% Invalid input\n",
            BROADCAST + LOOP + BROADCAST,
            BROADCAST + BROADCAST.replace(b"GigabitEthernet", b"gigabitethernet"),
            BROADCAST + lines[0],
            BROADCAST + lines[1],
            BROADCAST + lines[2],
            BROADCAST + b"unexpected table\n",
            BROADCAST.replace(lines[0], b""),
            BROADCAST.replace(lines[2], lines[2] + lines[2]),
            BROADCAST.replace(b"Cost: 50", b"Cost: 51"),
            BROADCAST.replace(b"Area 0", b"Area 4294967296"),
            BROADCAST.replace(b"192.0.2.1/24", b"192.0.2.1/33"),
            BROADCAST.replace(b"192.0.2.1/24", b"192.0.2.500/24"),
            BROADCAST.replace(b"Router ID 192.0.2.1", b"Router ID 192.0.2.2"),
            BROADCAST.replace(b"Priority 5", b"Priority 256"),
            BROADCAST.replace(b"line protocol is up", b"line protocol is down"),
            BROADCAST.replace(b"State BDR", b"State DR"),
            BROADCAST.replace(b"00:00:02", b"00:00:70"),
            BROADCAST.replace(b"Neighbor Count is 2", b"Neighbor Count is 0"),
            BROADCAST.replace(b"neighbor count is 1", b"neighbor count is 2"),
            BROADCAST.replace(lines[19], lines[19] + lines[19]).replace(
                b"neighbor count is 1", b"neighbor count is 2"
            ),
            BROADCAST.replace(b"Suppress hello for 0", b"Suppress hello for 3"),
            BROADCAST.replace(lines[19], lines[19].replace(b"192.0.2.2", b"192.0.2.4")),
            BROADCAST.replace(b"0x0(0)/0x0(0)/0x0(0)", b"0x0(0)/0x0(0)"),
            BROADCAST.replace(b"maximum is 6", b"maximum is 1"),
            LOOP.replace(b"LOOPBACK", b"POINT_TO_POINT"),
            DOWN.replace(b"State DOWN", b"State POINT_TO_POINT"),
        )
        for n, value in enumerate(cases):
            with self.subTest(case=n), self.assertRaises(ValueError):
                ospf.parse(value)

    def test_each_line_is_required_in_the_full_broadcast_layout(self):
        lines = BROADCAST.splitlines(keepends=True)
        for n, line in enumerate(lines):
            for replacement in ([], [line, line]):
                with (
                    self.subTest(line=n, occurrences=len(replacement)),
                    self.assertRaises(ValueError),
                ):
                    ospf.parse(b"".join(lines[:n] + replacement + lines[n + 1 :]))

    def test_incompatible_owners_roles_and_unnumbered_sources(self):
        source = b"192.0.2.2 (Designated Router)"
        for index, candidate in enumerate(
            (
                BROADCAST.replace(source, b"192.0.2.1 (Backup Designated Router)"),
                BROADCAST.replace(source, b"192.0.2.2"),
                BROADCAST.replace(b"address 192.0.2.1", b"address 192.0.2.3"),
                BROADCAST.replace(b"address 192.0.2.2", b"address 192.0.2.1"),
                BROADCAST.replace(b"address 192.0.2.2", b"address 203.0.113.1"),
                BROADCAST.replace(b"Priority 5", b"Priority 0"),
                BROADCAST + BROADCAST.replace(b"Ethernet1/", b"Ethernet01/"),
                DOWN.replace(b"of Loopback2", b"of Tunnel9"),
                BROADCAST.replace(b" Cost:", b"\xc2\x85Cost:"),
                BROADCAST.replace(b"192.0.2.1,", b"0.0.0.0,"),
                BROADCAST.replace(b"Hello 10,", b"Hello 9999999999,"),
                BROADCAST
                + LOOP.replace(b"Router ID 192.0.2.1", b"Router ID 192.0.2.254"),
                DOWN.replace(b"protocol is down", b"protocol is down (connected)"),
                DOWN.replace(b"(203.0.113.2)", b"(203.0.113.3)") + LOOP,
                BROADCAST.replace(b"hello for 0", b"hello for 2"),
                BROADCAST.replace(b"GigabitEthernet1/0", b"x"),
                DOWN.replace(b"POINT_TO_POINT", b"LOOPBACK"),
                BROADCAST.replace(b"protocol is up", b"protocol is UP"),
            )
        ):
            with self.subTest(index=index), self.assertRaises(ValueError):
                ospf.parse(candidate)

    def test_dotted_backbone_and_separate_processes(self):
        second = (
            LOOP.replace(b"Process ID 12", b"Process ID 13")
            .replace(b"Router ID 192.0.2.1", b"Router ID 192.0.2.20")
            .replace(b"Area 0.0.0.1", b"Area 0.0.0.0")
        )
        rows = ospf.parse(BROADCAST + second)
        self.assertEqual([r["area"] for r in rows], ["0", "0.0.0.0"])
        self.assertEqual([r["pid"] for r in rows], ["12", "13"])

    def test_counter_or_ownership_conflicts_do_not_return_earlier_sections(self):
        for candidate in (
            LOOP.replace(b"Interface ID 7", b"Interface ID 4294967296"),
            LOOP.replace(b"Area 0.0.0.1", b"Area 0.0.0.256"),
            LOOP.replace(b"Router ID 192.0.2.1", b"Router ID 0.0.0.0"),
            DOWN.replace(b"Wait 40", b"Wait 0"),
            DOWN.replace(b"POINT_TO_POINT", b"BROADCAST"),
        ):
            with self.assertRaises(ValueError):
                ospf.parse(BROADCAST + candidate)

    def test_borrowers_must_agree_even_without_a_visible_donor(self):
        other = DOWN.replace(b"Tunnel9 ", b"Tunnel10 ").replace(b"ID 9,", b"ID 10,")
        rows = ospf.parse(DOWN + other)
        self.assertEqual([r["address"] for r in rows], ["unnumbered"] * 2)
        with self.assertRaisesRegex(ValueError, "ospf_role_mismatch"):
            ospf.parse(DOWN + other.replace(b"(203.0.113.2)", b"(203.0.113.3)"))

    def test_address_and_identifier_roles_are_distinct(self):
        for prefix in (b"/31", b"/32"):
            (row,) = ospf.parse(LOOP.replace(b"/32", prefix))
            self.assertTrue(row["address"].endswith(prefix.decode()))
        (row,) = ospf.parse(LOOP.replace(b"Area 0.0.0.1", b"Area 224.0.0.5"))
        self.assertEqual(row["area"], "224.0.0.5")
        for other in (b"192.0.2.0", b"192.0.2.255"):
            local = BROADCAST.replace(b"192.0.2.1/24", other + b"/24").replace(
                b"address 192.0.2.1", b"address " + other
            )
            designated = BROADCAST.replace(b"address 192.0.2.2", b"address " + other)
            for case in (local, designated):
                with self.assertRaises(ValueError):
                    ospf.parse(case)
        for other in (b"224.0.0.5", b"255.255.255.255"):
            for case in (LOOP, DOWN):
                with self.assertRaises(ValueError):
                    ospf.parse(case.replace(b"203.0.113.2", other))

    def test_reject_duplicate_ids_abbreviations_and_excess_counters(self):
        other = LOOP.replace(b"Loopback2", b"Loopback3").replace(
            b"203.0.113.2", b"203.0.113.3"
        )
        for case in (
            LOOP + other,
            LOOP + other.replace(b"Loopback3", b"Lo2").replace(b"ID 7,", b"ID 8,"),
            DOWN.replace(b"of Loopback2", b"of Tu9"),
            BROADCAST.replace(b"Count is 2", b"Count is 9999999999"),
        ):
            with self.assertRaises(ValueError):
                ospf.parse(case)

    def test_vlan_interfaces_and_loan_references_have_the_same_bounds(self):
        for name in (
            b"Vlan0",
            b"Vlan01",
            b"Vlan4095",
            b"Vlan3/1",
            b"Vlan1.10",
            b"Ethernet9999999999",
        ):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    ospf.parse(BROADCAST.replace(b"GigabitEthernet1/0", name))
                with self.assertRaises(ValueError):
                    ospf.parse(DOWN.replace(b"of Loopback2", b"of " + name))
        for valid in (b"Vlan1", b"Vlan4094"):
            (row,) = ospf.parse(BROADCAST.replace(b"GigabitEthernet1/0", valid))
            self.assertEqual(row["interface"], valid.decode())
