"""Synthetic global and per-VLAN displays, based on documented Cisco labels."""

import hashlib
import unittest
from copy import deepcopy
from unittest.mock import patch

from relaymap import recorded_snooping as reader
from relaymap.catalog import COMMANDS, profile_commands

TITLE = ["Global IGMP Snooping configuration:", "-" * 43]
QUERIES = [
    "Robustness variable : 2",
    "Last member query count : 2",
    "Last member query interval : 1000",
]
OFF = (
    TITLE
    + [
        "IGMP snooping : Disabled",
        "IGMPv3 snooping : Disabled",
        "Report suppression : Disabled",
        "TCN solicit query : Disabled",
        "TCN flood query count : 2",
    ]
    + QUERIES
)
ON = (
    TITLE
    + [
        "IGMP snooping : Enabled",
        "IGMPv3 snooping (minimal) : Enabled",
        "Report suppression : Enabled",
        "TCN solicit query : Disabled",
        "TCN flood query count : 2",
    ]
    + QUERIES
)
DUAL = (
    TITLE
    + [
        "IGMP snooping Oper State : Enabled",
        "IGMPv3 snooping : Enabled",
        "Report suppression : Enabled",
        "EHT DB limit/count : 100000/0",
        "TCN solicit query : Disabled",
    ]
    + QUERIES
    + ["Check TTL=1 : No", "Check Router-Alert-Option : No"]
)


def classic(vlan=10, *, on=False, marker=False):
    result = [
        f"Vlan {vlan}:",
        "-" * 8,
        "IGMP snooping : " + ("Enabled" if on else "Disabled"),
    ]
    if marker:
        result.append("CAPWAP enabled : Disabled")
    result.extend(
        [
            "IGMPv2 immediate leave : Disabled",
            "Multicast router learning mode : pim-dvmrp",
        ]
    )
    if on:
        result.append("CGMP interoperability mode : IGMP_ONLY")
    return result + QUERIES


def dual(vlan=10):
    return [
        f"Vlan {vlan}:",
        "-" * 8,
        "IGMP snooping Admin State : Enabled",
        "IGMP snooping Oper State : Enabled",
        "IGMPv2 immediate leave : Disabled",
        "Explicit host tracking : Enabled",
        "Report suppression : Enabled",
        *QUERIES,
        "EHT DB limit/count : 100000/0",
        "Check TTL=1 : Yes",
        "Check Router-Alert-Option : Yes",
    ]


def body(lines):
    return ("\n".join(lines) + "\n").encode("ascii")


class Observations(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def declined(self, data):
        with self.assertRaisesRegex(ValueError, "^[a-z_]+$"):
            reader.parse(data)

    def test_exact_archive_role_only(self):
        self.assertNotIn(reader.DATASET, profile_commands("cisco_ios"))
        self.assertIn("snooping", COMMANDS["cisco_ios"])
        self.assertNotEqual("snooping", reader.DATASET)
        public = "show ip igmp snooping"
        for label in ("cisco@ios", "cisco@ios-xe"):
            self.assertFalse(reader.identify(label, public))
            self.assertFalse(reader.identify(label, COMMANDS["cisco_ios"]["snooping"]))
        with patch.object(
            reader, "_REQUEST", hashlib.sha256(public.encode()).hexdigest()
        ):
            for label in ("cisco@ios", "cisco@ios-xe"):
                self.assertTrue(reader.identify(label, public))
            self.assertFalse(reader.identify("cisco@nx-os", public))
            for altered in (
                public + " ",
                public.upper(),
                public[:-1],
                public.encode(),
                None,
            ):
                self.assertFalse(reader.identify("cisco@ios", altered))

    def test_display_evidence_independent_of_order(self):
        records = [classic(1), classic(2), classic(4094)]
        original = body(OFF + [line for panel in records for line in panel])
        reversed_input = body(
            OFF + [line for panel in reversed(records) for line in panel]
        )
        rows = reader.parse(original)
        reordered = reader.parse(reversed_input)
        self.assertEqual([r["vlan"] for r in rows], ["1", "2", "4094"])
        self.assertEqual(reordered, rows[::-1])
        for row in rows:
            self.assertEqual(tuple(row), reader.COLUMNS)
            self.assertEqual(row["igmp_snooping"], "Disabled")
            self.assertEqual(row["igmp_snooping_oper_state"], "")
            self.assertEqual(row["report_supression"], "")
            self.assertEqual(row["last_member_query_interval"], "1000")
        first = reader.annotations(original, rows)
        second = reader.annotations(reversed_input, reordered)
        self.assertEqual(first[0]["global_settings"], second[0]["global_settings"])
        self.assertEqual(first[0]["global_settings"]["report_supression"], "Disabled")
        self.assertTrue(
            all(m["global_settings"] == first[0]["global_settings"] for m in first)
        )
        self.assertEqual(
            list(zip(rows, first, strict=True))[::-1],
            list(zip(reordered, second, strict=True)),
        )
        self.assertEqual([q["state"] for q in first], ["disabled"] * 3)
        with self.assertRaisesRegex(ValueError, "recorded_cell_mismatch"):
            reader.annotations(original, reordered)

    def test_minimal_and_unsupported_are_explicit(self):
        data = body(ON + classic(on=True, marker=True))
        rows = reader.parse(data)
        (details,) = reader.annotations(data, rows)
        self.assertTrue(details["auxiliary_line_present"])
        self.assertEqual(details["version3_label"], "IGMPv3 snooping (minimal)")
        self.assertEqual(details["global_settings"]["igmpv3_snooping"], "Enabled")
        old = body(ON + classic(on=True)).replace(
            b"IGMPv3 snooping (minimal) : Enabled", b"IGMPv3 snooping : Not supported"
        )
        self.assertEqual(reader.parse(old), rows)
        (other,) = reader.annotations(old, rows)
        self.assertEqual(other["version3_label"], "IGMPv3 snooping")
        self.assertEqual(other["global_settings"]["igmpv3_snooping"], "Not supported")

    def test_separate_admin_oper_and_global_controls(self):
        raw = body(DUAL + dual(10) + dual(20))
        rows = reader.parse(raw)
        self.assertTrue(all(row["check_ttl"] == "Yes" for row in rows))
        self.assertEqual(
            reader.annotations(raw, rows)[0]["global_settings"]["check_ttl"], "No"
        )
        self.assertFalse(rows[0]["igmp_snooping"])
        self.assertEqual(rows[0]["eht_db_count"], "0")
        self.assertEqual(rows[0]["igmp_snooping_admin_state"], "Enabled")
        self.assertEqual(rows[0]["igmp_snooping_oper_state"], "Enabled")
        changed = deepcopy(rows)
        changed[0]["eht_db_count"] = "1"
        with self.assertRaisesRegex(ValueError, "recorded_cell_mismatch"):
            reader.annotations(raw, changed)
        for ending in (b"\r\n", b"\r\r\n"):
            self.assertEqual(reader.parse(raw.replace(b"\n", ending)), rows)

    def test_operational_enablement_needs_consistent_global_and_admin_states(self):
        data = body(DUAL + dual(10) + dual(20))
        heading = b"IGMP snooping Oper State : Enabled"
        off = b"IGMP snooping Oper State : Disabled"
        self.declined(data.replace(heading, off, 1))
        self.declined(
            data.replace(b"Admin State : Enabled", b"Admin State : Disabled", 1)
        )
        self.declined(
            body(OFF + classic()).replace(
                b"--------\nIGMP snooping : Disabled\nIGMPv2",
                b"--------\nIGMP snooping : Enabled\nIGMPv2",
            )
        )
        # Independent per-VLAN disablement remains visible even if global
        # operation is enabled. Do not infer the other direction.
        first, middle, last = data.rpartition(heading)
        self.assertEqual(middle, heading)
        changed = first + off + last
        rows = reader.parse(changed)
        self.assertEqual(
            [t["state"] for t in reader.annotations(changed, rows)],
            ["enabled", "disabled"],
        )

    def test_full_panels_mandatory(self):
        for global_lines, row in (
            (OFF, classic()),
            (ON, classic(on=True)),
            (DUAL, dual()),
        ):
            self.declined(body(global_lines))
            self.declined(body(row))
            self.declined(body(global_lines + row + row))
            data = global_lines + row
            for i, line in enumerate(data):
                for substitution in ([], [line, line]):
                    with self.subTest(i=i, n=len(data), count=len(substitution)):
                        self.declined(body(data[:i] + substitution + data[i + 1 :]))

    def test_malformed_or_partial_controls_never_become_zero_counts(self):
        data = body(DUAL + dual())
        for value in ("0", "010", "4095", "5000", "*", "1.1"):
            self.declined(body(OFF + classic(value)))
        for corrupted in (
            b"",
            b" ",
            b"\xff",
            body(DUAL + classic()),
            body(OFF + dual()),
            body(ON + classic(on=True) + classic(20, on=True, marker=True)),
            data + b"trailing\n",
            data + b"% error",
            data + b"--More--",
            data.replace(b"\n", b"\r\r\r\n", 1),
            data.replace(b"\n", b"\x1b[K\n", 1),
            data.replace(b"100000/0", b"1/2"),
            data.replace(b"100000/0", b"0/0"),
            data.replace(b"100000/0", b"100000/"),
            data.replace(b"Robustness variable : 2", b"Robustness variable : 0"),
            data.replace(b"Robustness variable : 2", b"Robustness variable : 4"),
            data.replace(
                b"Last member query count : 2", b"Last member query count : 8"
            ),
            body(OFF + classic()).replace(
                b"TCN flood query count : 2", b"TCN flood query count : 11"
            ),
            data.replace(
                b"Last member query count : 2", b"Last member query count : 02"
            ),
            data.replace(
                b"Last member query interval : 1000",
                b"Last member query interval : 100",
            ),
            data.replace(b"Check TTL=1 : No", b"Check TTL=1 : Maybe"),
            data.replace(b"Enabled", b"unknown"),
        ):
            self.declined(corrupted)
