"""Simulated detail layouts and count-only comparisons. No inventory creation."""

import json
import unittest
from unittest.mock import patch

from relaymap import recorded_tree as tree
from relaymap.catalog import profile_commands

LEAD = [
    " VLAN0007 is executing the rstp compatible Spanning Tree protocol",
    "  Bridge Identifier has priority 32768, sysid 7, address 0200.0000.0001",
    "  Configured hello time 2, max age 20, forward delay 15, transmit hold-count 6",
]
LOCAL = ["  We are the root of the spanning tree"]
REMOTE = [
    "  Current root has priority 24583, address 0200.0000.0002",
    "  Root port is 1 (Ethernet0/1), cost of root path is 4",
]
TIMERS = [
    "  Topology change flag not set, detected flag set",
    "  Number of topology changes 8 last change occurred 1d02h ago",
    "          from Ethernet0/2",
    "  Times:  hold 1, topology change 35, notification 2",
    "          hello 2, max age 20, forward delay 15",
    "  Timers: hello 0, topology change 0, notification 0, aging 300",
]
PORT_TIMERS = [
    "   Timers: message age 0, forward delay 0, hold 0",
    "   Number of transitions to forwarding state: 1",
    "   Link type is point-to-point by default",
    "   BPDU: sent 410, received 2",
]
DESIGNATED = [
    " Port 2 (Ethernet0/2) of VLAN0007 is designated forwarding",
    "   Port path cost 4, Port priority 128, Port Identifier 128.2.",
    "   Designated root has priority 32775, address 0200.0000.0001",
    "   Designated bridge has priority 32775, address 0200.0000.0001",
    "   Designated port id is 128.2, designated path cost 0",
    *PORT_TIMERS,
]
ROOT = [
    " Port 1 (Ethernet0/1) of VLAN0007 is root forwarding",
    "   Port path cost 4, Port priority 128, Port Identifier 128.1.",
    "   Designated root has priority 24583, address 0200.0000.0002",
    "   Designated bridge has priority 24583, address 0200.0000.0002",
    "   Designated port id is 128.2, designated path cost 0",
    *PORT_TIMERS,
]
ALT = [
    " Port 3 (Ethernet0/3) of VLAN0007 is alternate blocking",
    "   Port path cost 4, Port priority 128, Port Identifier 128.3.",
    *ROOT[2:],
]
BROKEN = [
    " Port 3 (Ethernet0/3) of VLAN0007 is broken  (Port VLAN ID Mismatch)",
    ALT[1],
    *DESIGNATED[2:],
]
OWN = LEAD + LOCAL + TIMERS + DESIGNATED
AWAY = LEAD + REMOTE + TIMERS + ROOT + ALT
SUMMARY = {
    "id": "VLAN0007",
    "blocking": "1",
    "listening": "0",
    "learning": "0",
    "forwarding": "1",
    "stp_active": "2",
}


def raw(lines, sep=b"\n"):
    return sep.join(s.encode("ascii") for s in lines) + sep


class Detail(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))

    def declined(self, lines):
        with self.assertRaisesRegex(ValueError, "^[a-z_]+$"):
            tree.parse(raw(lines))

    def test_only_reviewed_family_and_fingerprint_select_the_reader(self):
        self.assertNotIn(tree.DATASET, profile_commands("cisco_ios"))
        for family in ("cisco@ios", "cisco@ios-xe", "cisco@nx-os", None):
            for item in ("show spanning-tree detail", None, b"", "", " " * 1025):
                self.assertFalse(tree.identify(family, item))

    def test_keep_distinct_current_and_designated_information(self):
        rows = tree.parse(raw(AWAY))
        self.assertEqual(len(rows), 2)
        self.assertEqual(
            [r["status"] for r in rows], ["root forwarding", "alternate blocking"]
        )
        for row in rows:
            self.assertEqual(tuple(row), tree.COLUMNS)
            self.assertTrue(all(type(v) is str for v in row.values()))
            self.assertEqual(row["bridge_priority"], "32768")
            self.assertEqual(row["priority"], "24583")
            self.assertEqual(row["root_id"], "0200.0000.0002")
            self.assertEqual(row["root_cost"], "4")
            self.assertEqual(row["root_port"], "Ethernet0/1")
            self.assertFalse(row["root_of_spanning_tree"])
            self.assertEqual(row["topology_from_port"], "Ethernet0/2")
            self.assertEqual(row["designated_port_id"], "128.2")
        self.assertEqual(rows[1]["port_identifier"], "128.3.")
        self.assertEqual(rows[1]["bpdu_sent"], "410")
        self.assertEqual(rows[1]["bpdu_received"], "2")
        for end in (b"\r\n", b"\r\r\n"):
            self.assertEqual(tree.parse(raw(AWAY, end)), rows)
        with self.assertRaisesRegex(ValueError, "^tree_projection_mismatch$"):
            tree.annotations(raw(AWAY), rows[::-1])

    def test_explicit_local_root_does_not_invent_remote_values(self):
        (row,) = tree.parse(raw(OWN))
        self.assertEqual(row["root_of_spanning_tree"], LOCAL[0].strip())
        for key in ("priority", "root_port", "root_id", "root_cost"):
            self.assertEqual(row[key], "")
        self.assertEqual(row["status"], "designated forwarding")
        self.assertEqual(row["topology_change_flag"], "not set")
        self.assertEqual(row["topology_detected_flag"], "set")
        self.assertEqual(row["time_since_topology_change"], "1d02h")
        other = OWN[:]
        other[-2] = "   Link type is point-to-point by default, Peer is STP"
        self.assertEqual(tree.parse(raw(other))[0]["peer"], "STP")

    def test_inconsistent_root_and_designated_identities_are_held(self):
        current = raw(AWAY)
        for case in (
            current.replace(b"priority 24583", b"priority 40967"),
            current.replace(b"priority 24583", b"priority 32775"),
            current.replace(ROOT[3].encode(), DESIGNATED[3].encode(), 1),
            current.replace(
                ROOT[3].encode(),
                b"   Designated bridge has priority 28679, address 0200.0000.0003",
                1,
            ),
        ):
            with self.assertRaises(ValueError):
                tree.parse(case)
        elected = current.replace(b"priority 24583", b"priority 32775").replace(
            b"0200.0000.0001", b"0200.0000.0003"
        )
        self.assertEqual(len(tree.parse(elected)), 2)

    def test_a_root_port_needs_a_consistent_header_and_physical_section(self):
        for old, replacement in (
            ("Root port is 1", "Root port is 9"),
            ("cost of root path is 4", "cost of root path is 9"),
            ("port is 1 (Ethernet0/1)", "port is 1 (Ethernet0/2)"),
            ("Identifier 128.1.", "Identifier 128.2."),
            ("Identifier 128.1.", "Identifier 64.1."),
            ("priority 32768", "priority 32769"),
            ("sysid 7", "sysid 8"),
            ("VLAN0007 is root", "VLAN0008 is root"),
            ("root forwarding", "alternate blocking"),
            ("alternate blocking", "root forwarding"),
            ("0200.0000.0002", "0100.0000.0002"),
            ("0200.0000.0002", "0000.0000.0000"),
            ("0200.0000.0002", "0200.0000.0001"),
            ("1d02h", "1d25h"),
            ("sent 410", "sent " + ("9" * 21)),
        ):
            before = raw(AWAY)
            broken = before.replace(old.encode(), replacement.encode(), 1)
            self.assertNotEqual(before, broken)
            with self.assertRaises(ValueError):
                tree.parse(broken)
        self.declined(LEAD + REMOTE + TIMERS + ALT)
        self.declined(LEAD + LOCAL + TIMERS + ROOT)
        self.declined(OWN + DESIGNATED)
        self.declined(OWN + OWN)

    def test_missing_or_repeated_port_lines_never_become_partial_rows(self):
        for i in range(len(ALT)):
            self.declined(AWAY[: -len(ALT)] + ALT[:i] + ALT[i + 1 :])
            self.declined(AWAY[: -len(ALT)] + ALT[: i + 1] + ALT[i:])
        for i, line in enumerate(OWN):
            if "from " not in line:
                self.declined(OWN[:i] + OWN[i + 1 :])
        self.declined([*OWN, "--More--"])
        self.declined(LEAD + LOCAL + TIMERS)
        for body in (
            None,
            b"",
            raw(OWN, b"\r\r\r\n"),
            raw(OWN) + b"\x1b",
            b"x" * 4097,
            b"x" * ((4 << 20) + 1),
        ):
            with self.assertRaises(ValueError):
                tree.parse(body)
        with self.assertRaisesRegex(ValueError, "^no_spanning_tree_instance$"):
            tree.parse(b"No spanning tree instance exists.\n")
        with self.assertRaisesRegex(ValueError, "^command_rejected$"):
            tree.parse(b"^\n% Invalid input detected at '^' marker.\n")


class SummaryCheck(unittest.TestCase):
    def setUp(self):
        self.rows = tree.parse(raw(AWAY))

    def test_only_counts_leave_the_comparison(self):
        for detail in (self.rows, self.rows[::-1]):
            check = tree.compare_summary(detail, [SUMMARY])
            self.assertEqual(check["state"], "agreement")
            self.assertEqual(check["matched_instances"], 1)
            self.assertEqual(check["ports"], 2)
            for hidden in ("Ethernet", "VLAN0007", "0200.0000.0002"):
                self.assertNotIn(hidden, json.dumps(check))

    def test_uncounted_state_never_becomes_a_blocking_port(self):
        source = raw(LEAD + REMOTE + TIMERS + ROOT + BROKEN)
        rows = tree.parse(source)
        self.assertEqual(rows[1]["status"], "broken  (Port VLAN ID Mismatch)")
        self.assertEqual(
            tree.annotations(source, rows)[1]["state"], "broken_root_differs"
        )
        check = tree.compare_summary(rows, [SUMMARY])
        self.assertEqual(check["state"], "unknown")
        self.assertEqual(check["unclassified_instances"], 1)
        self.assertEqual(check["matched_instances"], 0)
        check = tree.compare_summary(
            rows, [{**SUMMARY, "blocking": "0", "stp_active": "1"}]
        )
        self.assertEqual(check["state"], "disagreement")

    def test_count_and_set_differences_survive(self):
        state = tree.compare_summary(
            self.rows, [{**SUMMARY, "blocking": "0", "listening": "1"}]
        )
        self.assertEqual(state["state"], "disagreement")
        self.assertEqual(state["different_instances"], 1)
        other = tree.compare_summary(self.rows, [{**SUMMARY, "id": "VLAN0008"}])
        self.assertEqual(other["detail_only"], 1)
        self.assertEqual(other["summary_only"], 1)
        self.assertEqual(other["state"], "disagreement")

    def test_consistent_counts_cannot_hide_identity_conflicts(self):
        for field, value in (
            ("port_identifier", "128.2."),
            ("bridge_priority", "0"),
            ("bridge_sysid", "8"),
            ("root_id", "not-a-mac"),
        ):
            changed = [dict(row) for row in self.rows]
            changed[0][field] = value
            self.assertEqual(
                tree.compare_summary(changed, [SUMMARY])["state"], "unknown"
            )
        other = [
            {
                **row,
                "inst": "VLAN0008",
                "bridge_sysid": "8",
                "priority": "24584",
                "port_num": str(int(row["port_num"]) + 1),
                "port_identifier": f"128.{int(row['port_num']) + 1}.",
            }
            for row in self.rows
        ]
        self.assertEqual(
            tree.compare_summary(
                self.rows + other, [SUMMARY, {**SUMMARY, "id": "VLAN0008"}]
            )["state"],
            "unknown",
        )

    def test_unavailable_ambiguous_and_malformed_comparisons_are_unknown(self):
        for rows in (
            None,
            [],
            [SUMMARY, SUMMARY],
            [{**SUMMARY, "blocking": "01"}],
            [{**SUMMARY, "stp_active": "3"}],
            [{**SUMMARY, "stp_active": True}],
            [{**SUMMARY, "id": "MST0"}],
            [{**SUMMARY, "id": "VLAN0000"}],
        ):
            self.assertEqual(tree.compare_summary(self.rows, rows)["state"], "unknown")
        for detail in (
            self.rows + self.rows,
            None,
            [],
            [{}],
            [{**self.rows[0], "status": "unknown"}],
        ):
            self.assertEqual(
                tree.compare_summary(detail, [SUMMARY])["state"], "unknown"
            )
