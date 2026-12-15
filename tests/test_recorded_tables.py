"""Synthetic saved IOS replies with no device I/O. See docs/recorded-tables.md."""

import unittest
from unittest.mock import patch

from relaymap import recorded_tables as saved

ROUTE = [
    "route-map EXAMPLE, permit, sequence 10",
    "  Match clauses:",
    "    length 150 200",
    "    ip address prefix-lists: PFX",
    "  Set clauses:",
    "    ip next-hop 192.0.2.9",
    "  Policy routing matches: 144 packets, 15190 bytes",
]
EMPTY = [
    "route-map EXAMPLE, deny, sequence 20",
    "  Match clauses:",
    "  Set clauses:",
    "  Policy routing matches: 0 packets, 0 bytes",
]
GROUP = [
    "Vlan50 - Group 50 (version 2)",
    "  State is Standby",
    "    14 state changes, last state change 10w3d",
    "  Virtual IP address is 192.0.2.1",
    "  Active virtual MAC address is 0000.0c9f.f032 (MAC Not In Use)",
    "    Local virtual MAC address is 0000.0c9f.f032 (v2 default)",
    "  Hello time 3 sec, hold time 10 sec",
    "    Next hello sent in 2.512 secs",
    "  Preemption enabled, delay min 120 secs",
    "  Active router is 192.0.2.2, priority 110 (expires in 10.464 sec)",
    "    MAC address is 0200.0000.0002",
    "  Standby router is local",
    "  Priority 90 (configured 90)",
    '  Group name is "hsrp-Vl50-50" (default)',
]
MARKER = "  Authentication MD5, key-string"


def body(lines):
    return "\n".join(lines).encode("ascii")


def next_group():
    return [
        line.replace("Vlan50", "Vlan51").replace("Vl50-", "Vl51-") for line in GROUP
    ]


class RecordedTables(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))

    def check_table(self, dataset, lines):
        data = body(lines)
        rows = saved.parse(dataset, data)
        notes = saved.annotations(dataset, data, rows)
        self.assertEqual(len(rows), len(notes))
        for row in rows:
            self.assertEqual(tuple(row), saved.COLUMNS[dataset])
            self.assertTrue(all(type(x) is str for x in row.values()))
        for sep in (b"\r\n", b"\r\r\n"):
            wire = data.replace(b"\n", sep)
            self.assertEqual(saved.parse(dataset, wire), rows)
            self.assertEqual(saved.annotations(dataset, wire, rows), notes)
        return rows, notes

    def declines(self, dataset, lines):
        with self.assertRaisesRegex(
            ValueError,
            r"^(empty_output|unsupported_dataset|unrecognized_output|unsupported_control|invalid_encoding|invalid_value|ambiguous_output|incomplete_output|unsupported_clause|unsupported_context|line_too_long)$",
        ):
            saved.parse(dataset, body(lines))

    def test_exact_recorded_names_only(self):
        for family in ("cisco@ios", "cisco@ios-xe"):
            self.assertEqual(saved.identify(family, "show route-map"), "route_map")
            self.assertEqual(saved.identify(family, "show standby"), "standby_detail")
            for name in (
                "show standby brief",
                "show standby ",
                "show route-map\n",
                "",
                None,
            ):
                self.assertIsNone(saved.identify(family, name))
        for family in ("cisco@ios-xr", "cisco@nx-os", None):
            self.assertIsNone(saved.identify(family, "show standby"))
        self.assertNotIn("authentication", saved.COLUMNS[saved.STANDBY])

    def test_overlong_carriage_return_sequence_is_held(self):
        for key, lines in ((saved.MAP, ROUTE), (saved.STANDBY, GROUP)):
            for repeats in (3, 4, 5):
                data = body(lines).replace(b"\n", b"\r" * repeats + b"\n", 1)
                with self.assertRaisesRegex(ValueError, "^unsupported_control$"):
                    saved.parse(key, data)

    def test_each_saved_role_is_isolated(self):
        for role, good, bad in (
            (saved.MAP, ROUTE, GROUP),
            (saved.STANDBY, GROUP, ROUTE),
        ):
            for broken in (
                [],
                bad,
                good + bad,
                good + good,
                good + ["--More--"],
                good + ["\0"],
                ["?" * 4097],
            ):
                self.declines(role, broken)
            with self.assertRaisesRegex(ValueError, "^incomplete_output$"):
                saved.annotations(role, body(good), [])

    def test_routes_keep_ordered_clauses_and_separate_activity(self):
        rows, notes = self.check_table(saved.MAP, ROUTE + EMPTY)
        self.assertEqual(
            rows[0],
            {
                "name": "EXAMPLE",
                "action": "permit",
                "seq": "10",
                "match_clauses": "length 150 200\nip address prefix-lists: PFX",
                "set_clauses": "ip next-hop 192.0.2.9",
            },
        )
        self.assertEqual((rows[1]["match_clauses"], rows[1]["set_clauses"]), ("", ""))
        self.assertEqual(
            notes[0], {"state": "clauses_present", "packets": "144", "bytes": "15190"}
        )
        self.assertEqual(
            notes[1], {"state": "no_displayed_clauses", "packets": "0", "bytes": "0"}
        )

    def test_route_and_set_sections_do_not_mix(self):
        for match, setting in (
            ("route-type internal", "community 123"),
            ("route-type external", "tag 123"),
            ("tag 30", "interface GigabitEthernet1"),
            ("ip address (access-lists): 101", "ip precedence priority"),
        ):
            lines = [*ROUTE[:2], "    " + match, ROUTE[4], "    " + setting, ROUTE[-1]]
            (row,), _ = self.check_table(saved.MAP, lines)
            self.assertEqual(
                (row["match_clauses"], row["set_clauses"]), (match, setting)
            )

    def test_missing_and_repeated_markers_hold_the_entire_response(self):
        for index in (0, 1, 4, 6):
            for replacement in ([], [ROUTE[index], ROUTE[index]]):
                with self.subTest(index=index, length=len(replacement)):
                    self.declines(
                        saved.MAP,
                        EMPTY + ROUTE[:index] + replacement + ROUTE[index + 1 :],
                    )

    def test_unsupported_policy_content_cannot_become_a_clause(self):
        for change in (
            "  Continue: sequence 40",
            "    Continue: to next entry 40",
            "    length 200 150",
            "    ip next-hop 192.0.2.9",
            "    Policy routing matches: 1 packets, 1 bytes",
        ):
            self.declines(saved.MAP, ROUTE[:2] + [change] + ROUTE[2:])
        for line in ("    ip next-hop 192.0.2.300", "    ip next-hop", "    tag -1"):
            self.declines(saved.MAP, ROUTE[:5] + [line] + ROUTE[-1:])
        self.declines(saved.MAP, ROUTE + [EMPTY[0].replace("20", "10"), *EMPTY[1:]])

    def test_hsrp_identity_roles_and_complete_change_count(self):
        rows, notes = self.check_table(saved.STANDBY, GROUP + next_group())
        self.assertEqual([r["interface"] for r in rows], ["Vlan50", "Vlan51"])
        self.assertEqual([r["group"] for r in rows], ["50", "50"])
        self.assertEqual(rows[0]["state_changes"], "14")
        self.assertEqual(rows[0]["active_router"], "192.0.2.2")
        self.assertEqual(rows[0]["standby_router"], "local")
        self.assertEqual(rows[0]["virtual_ip"], "192.0.2.1")
        self.assertEqual(rows[0]["active_router_priority"], "110")
        self.assertEqual(notes[0]["state"], "standby")

    def test_multiple_virtual_addresses_keep_their_order(self):
        additions = [
            "    Secondary virtual IP address 198.51.100.1",
            "    Secondary virtual IP address 198.51.100.2",
        ]
        (row,), _ = self.check_table(saved.STANDBY, GROUP[:4] + additions + GROUP[4:])
        self.assertEqual(row["secondary_ips"], "198.51.100.1\n198.51.100.2")
        self.declines(saved.STANDBY, GROUP[:4] + additions + additions + GROUP[4:])

    def test_no_implicit_continue_target_or_peer_address(self):
        marker = "  Continue: to next entry is undefined"
        setting = "    ip next-hop peer-address"
        lines = [*ROUTE[:2], marker, ROUTE[4], setting, ROUTE[-1]]
        (record,), (context,) = self.check_table(saved.MAP, lines)
        self.assertEqual(record["match_clauses"], "")
        self.assertEqual(record["set_clauses"], "ip next-hop peer-address")
        self.assertEqual(context["state"], "continue_undefined")
        self.assertNotIn("continue", record)
        for changed in (
            [*lines[:2], marker, *lines[2:]],
            [*lines[:2], "  " + marker, *lines[3:]],
            [*lines[:2], ROUTE[2], *lines[2:]],
            [*lines[:3], ROUTE[2], *lines[3:]],
            [*lines[:2], lines[3], marker, *lines[4:]],
            [*lines[:2], setting, *lines[3:]],
            [*lines[:4], setting + " extra", lines[-1]],
        ):
            self.declines(saved.MAP, changed)

    def test_link_local_group_stays_scoped_to_its_displayed_interface(self):
        # Link-local fields and v2 MAC wording are sourced in the reader guide.
        first = GROUP[:]
        first[3] = (
            "  Link-Local Virtual IPv6 address is FE80::5:73FF:FEA0:32 (conf auto EUI64)"
        )
        first[4] = "  Active virtual MAC address is 0005.73a0.0032"
        first[5] = "    Local virtual MAC address is 0005.73a0.0032 (v2 IPv6 default)"
        first[9] = first[9].replace("192.0.2.2", "FE80::2")
        second = next_group()
        rows, _ = self.check_table(saved.STANDBY, first + second)
        self.assertEqual(rows[0]["virtual_ip"], "FE80::5:73FF:FEA0:32")
        self.assertEqual(rows[0]["active_router"], "FE80::2")
        self.assertEqual(rows[0]["active_router_priority"], "110")
        self.assertEqual(rows[0]["interface"], "Vlan50")
        self.assertEqual(rows[1]["virtual_ip"], "192.0.2.1")
        alternative = first[:]
        alternative[1] = "  State is Active"
        alternative[9] = "  Active router is local"
        alternative[11] = first[9].replace("Active", "Standby")
        del alternative[10]
        (record,), _ = self.check_table(saved.STANDBY, alternative)
        self.assertEqual(record["standby_router"], "FE80::2")
        self.assertEqual(record["standby_router_priority"], "110")
        self.assertEqual(record["active_router"], "local")
        for i, invalid in (
            (0, first[0].replace("version 2", "version 1")),
            (3, first[3].replace("FE80", "2001")),
            (3, first[3].replace("FE80::5:", "FE80:::5:")),
            (3, first[3].replace("(conf auto EUI64)", "")),
            (5, GROUP[5]),
            (9, GROUP[9]),
            (9, first[9].replace("FE80::2", "FE80::5:73FF:FEA0:32")),
            (9, first[9].replace("FE80::2", "FE80::2%Vlan50")),
        ):
            broken = first[:]
            broken[i] = invalid
            self.declines(saved.STANDBY, second + broken)
        self.declines(
            saved.STANDBY,
            first[:4] + ["  Secondary virtual IP address 192.0.2.9"] + first[4:],
        )

    def test_numeric_and_interface_ambiguity(self):
        for i, broken in (
            (0, GROUP[0].replace("Vlan50", "Vlan050")),
            (0, GROUP[0].replace("Vlan50", "Vlan4095")),
            (0, GROUP[0].replace("Group 50", "Group 4096")),
            (2, GROUP[2].replace("14", "1" * 30)),
            (12, GROUP[12].replace("configured 90", "configured 999")),
        ):
            self.declines(saved.STANDBY, [*GROUP[:i], broken, *GROUP[i + 1 :]])
        self.declines(
            saved.STANDBY,
            GROUP + [GROUP[0].replace("Group 50", "Group 050"), *GROUP[1:]],
        )
        self.declines(saved.MAP, ROUTE[:-1] + [ROUTE[-1].replace("144", "9" * 21)])

    def test_peer_and_default_mac_contradictions(self):
        for i, old, new in (
            (0, "Group 50", "Group 51"),
            (0, "Group 50", "Group 050"),
            (0, "Vlan50", "Vl50"),
            (5, "0000.0c9f.f032", "0000.0000.0000"),
            (5, "0000.0c9f.f032", "0000.0c07.ac32"),
            (9, "192.0.2.2", "192.0.2.1"),
            (10, "0200.0000.0002", "ffff.ffff.ffff"),
            (10, "0200.0000.0002", "0100.0000.0002"),
        ):
            changed = GROUP[:]
            changed[i] = changed[i].replace(old, new)
            self.declines(saved.STANDBY, changed)
        self.declines(
            saved.STANDBY,
            GROUP[:4] + ["    Secondary virtual IP address 192.0.2.2"] + GROUP[4:],
        )
        other = GROUP[:]
        other[4] = other[4].replace("0000.0c9f.f032", "0200.0000.0032")
        (row,), _ = self.check_table(saved.STANDBY, other)
        self.assertNotEqual(row["active_virtual_mac"], row["local_virtual_mac"])

    def test_oversized_numeric_parts_never_match(self):
        large = "9" * 3000
        for i, original in ((2, "10w"), (7, "2.512"), (8, "120"), (9, "10.464")):
            changed = GROUP[:]
            changed[i] = changed[i].replace(original, large + original)
            self.declines(saved.STANDBY, changed)
        self.declines(saved.STANDBY, GROUP + ["  FLAGS: " + large + "/0"])

    def test_role_contradictions_cannot_link_a_group(self):
        for index, line in (
            (1, "  State is Active"),
            (3, GROUP[3].replace("192.0.2.1", "192.0.2.999")),
            (5, GROUP[5].replace("v2", "v1")),
            (6, GROUP[6].replace("hold time 10", "hold time 1")),
            (9, "  Active router is local"),
            (11, "  Standby router is unknown"),
            (12, "  Priority 256 (configured 256)"),
        ):
            changed = next_group()
            changed[index] = line
            self.declines(saved.STANDBY, GROUP + changed)
        self.declines(saved.STANDBY, GROUP + next_group()[:-1])

    def test_marker_is_removed_before_template_and_values_are_rejected(self):
        kept = []
        native = saved._native

        def inspect(key, lines):
            kept.extend(lines)
            return native(key, lines)

        cases = GROUP[:8] + [MARKER] + GROUP[8:]
        with patch.object(saved, "_native", side_effect=inspect):
            result = self.check_table(saved.STANDBY, cases)
            self.assertEqual(result, self.check_table(saved.STANDBY, GROUP))
            for suffix in (" extra", "-", "!"):
                self.declines(saved.STANDBY, GROUP[:8] + [MARKER + suffix] + GROUP[8:])
        self.assertFalse(any("Authentication" in line for line in kept))
        self.assertNotIn("authentication", str(result).lower())
        self.assertNotIn("key-string", str(result).lower())
        self.declines(saved.STANDBY, GROUP[:8] + [MARKER, MARKER] + GROUP[8:])

    def test_appended_body_or_missing_mandatory_line_prevents_partial_results(self):
        for i in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13):
            rows = next_group()
            self.declines(saved.STANDBY, GROUP + rows[:i] + rows[i + 1 :])
        for i in (2, 8, 11, 12, 13):
            changed = next_group()
            changed[i] += " extra"
            self.declines(saved.STANDBY, GROUP + changed)
