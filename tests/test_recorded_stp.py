"""Offline STP summary boundaries. The published examples have a separate verifier."""

import hashlib
import unittest
from unittest.mock import patch

from relaymap import recorded_stp as summary
from relaymap.catalog import COMMANDS
from relaymap.operation_sources import catalog

# Synthetic arrangements of the documented labels. No device contact.
HEADER = "Name                   Blocking Listening Learning Forwarding STP Active"
DIVIDER = "---------------------- -------- --------- -------- ---------- ----------"
START = [
    "Switch is in rapid-pvst mode",
    "Root bridge for: none",
    "Extended system ID is enabled",
    "Portfast Default is disabled",
    "PortFast BPDU Guard Default is disabled",
    "Portfast BPDU Filter Default is disabled",
    "Loopguard Default is disabled",
    "EtherChannel misconfig guard is enabled",
    "UplinkFast is disabled",
    "BackboneFast is disabled",
    "Configured Pathcost method used is short",
    HEADER,
    DIVIDER,
]
CLASSIC = [
    "Root bridge for: none.",
    "PortFast BPDU Guard is disabled",
    "UplinkFast is disabled",
    "BackboneFast is disabled",
    "Name                 Blocking Listening Learning Forwarding STP Active",
    "-------------------- -------- --------- -------- ---------- ----------",
    "               Total 0        0         0        0          0",
]


def row(key, blocking, listening, learning, forwarding, active):
    # Rightmost digit locations follow the separately pinned public examples.
    return f"{key:<22}{blocking:>8}{listening:>10}{learning:>9}{forwarding:>11}{active:>11}"


VLAN = row("VLAN0001", 0, 0, 0, 1, 1)
SECOND = row("VLAN0002", 1, 0, 0, 2, 3)
ONE = row("1 vlan", 0, 0, 0, 1, 1)
BOTH = row("2 vlans", 1, 0, 0, 3, 4)
ZERO = row("Total", 0, 0, 0, 0, 0)


def body(lines):
    return ("\n".join(lines) + "\n").encode("ascii")


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))

    def denied(self, lines):
        with self.assertRaisesRegex(ValueError, "^[a-z_]+$"):
            summary.parse(body(lines))

    def test_not_a_live_selection_or_an_unfiltered_alias(self):
        source = catalog()
        request = "show spanning-tree summary"
        for family, position in (("cisco@ios", 223), ("cisco@ios-xe", 233)):
            entries = source["family_positions"][family]["cli"]
            original = hashlib.sha256(request.encode()).hexdigest()
            [item] = [e for e in entries if e["sha256"] == original]
            self.assertIn(position, item["rows"])
            self.assertFalse(summary.identify(family, request))
        for name in (request, None, b"", "", " " * 1025):
            self.assertFalse(summary.identify("cisco@nx-os", name))
        self.assertNotIn(summary.DATASET, COMMANDS["cisco_ios"])

    def test_explicit_zeros_preserve_displayed_modes_and_no_unreported_mode(self):
        before = body([*START, ZERO])
        after = body(["Switch is in pvst mode", *START[1:], ZERO])
        self.assertEqual(summary.parse(before), summary.parse(after))
        self.assertEqual(
            summary.empty_summary(before),
            {"state": "explicit_zero", "mode": "rapid-pvst"},
        )
        self.assertEqual(
            summary.empty_summary(after), {"state": "explicit_zero", "mode": "pvst"}
        )
        self.assertEqual(
            summary.empty_summary(body(CLASSIC)),
            {"state": "explicit_zero", "mode": None},
        )
        self.assertEqual(
            summary.empty_summary(
                body(["Switch is in mst mode (IEEE Standard)", *START[1:], ZERO])
            )["mode"],
            "mst",
        )
        for raw in (
            b"",
            body(START),
            body([*START, VLAN, DIVIDER, ONE]),
            body([*START, ZERO, ZERO]),
        ):
            with self.assertRaises(ValueError):
                summary.empty_summary(raw)
        with self.assertRaisesRegex(ValueError, "stp_projection_mismatch"):
            summary.annotations(body([*START, ZERO]), [{"id": "VLAN0001"}])

    def test_excess_carriage_returns_cannot_be_normalized_into_a_display(self):
        for lines in (CLASSIC, [*START, VLAN, DIVIDER, ONE]):
            raw = body(lines)
            for ending in (b"\r\r\r\n", b"\r\r\r\r\n", b"\r"):
                with self.assertRaisesRegex(ValueError, "^unsupported_control$"):
                    summary.parse(raw.replace(b"\n", ending, 1))

    def test_verified_zero_is_empty_and_cannot_create_a_row(self):
        for lines in (CLASSIC, [*START, ZERO]):
            raw = body(lines)
            self.assertEqual(summary.parse(raw), [])
            self.assertEqual(summary.annotations(raw, []), [])
            for i in range(len(lines)):
                with self.subTest(drop=i, classic=lines is CLASSIC):
                    self.denied(lines[:i] + lines[i + 1 :])
            for changed in (
                lines + lines,
                lines + [ZERO],
                lines[:-1] + [ONE],
                lines[:-1] + [VLAN],
            ):
                self.denied(changed)

    def test_blank_clipped_wrong_or_unsupported_output_never_means_zero(self):
        for raw in (
            None,
            b"",
            b" \r\n",
            b"\xff",
            body(START),
            body([ZERO]),
            body(CLASSIC) + b"\x00",
        ):
            with self.assertRaises(ValueError):
                summary.parse(raw)
        self.denied([*START, row("Total", 0, 0, 0, 1, 1)])
        self.denied([*START, row("0 vlans", 0, 0, 0, 0, 0)])
        self.denied([START[0], "Root bridge for: VLAN0001", *START[2:], ZERO])
        self.denied(CLASSIC[:-1] + [CLASSIC[-1][:-1] + "1"])

    def test_each_count_remains_a_string_and_received_order_is_kept(self):
        current = body([*START, SECOND, VLAN, DIVIDER, BOTH])
        for nl in (b"\n", b"\r\n", b"\r\r\n"):
            raw = current.replace(b"\n", nl)
            rows = summary.parse(raw)
            self.assertEqual([tuple(r) for r in rows], [summary.COLUMNS] * 2)
            self.assertEqual(
                [list(r.values()) for r in rows],
                [
                    ["VLAN0002", "1", "0", "0", "2", "3"],
                    ["VLAN0001", "0", "0", "0", "1", "1"],
                ],
            )
            self.assertEqual(
                summary.annotations(raw, rows),
                [{"state": "vlan_instance", "mode": "rapid-pvst"}] * 2,
            )
            with self.assertRaisesRegex(ValueError, "stp_projection_mismatch"):
                summary.annotations(raw, rows[::-1])

    def test_merged_frames_duplicate_pages_and_misaligned_cells_are_rejected(self):
        good = [*START, VLAN, DIVIDER, ONE]
        self.assertEqual(len(summary.parse(body(good))), 1)
        for damaged in (
            good + good,
            good + ["--More--"],
            good[:-1],
            [*START, VLAN, HEADER, DIVIDER, DIVIDER, ONE],
            [*START, VLAN, HEADER, DIVIDER, HEADER, DIVIDER, SECOND, DIVIDER, BOTH],
            [*START, "VLAN0001 0 0 0 1 1", DIVIDER, ONE],
            [*START, VLAN, VLAN, DIVIDER, row("2 vlans", 0, 0, 0, 2, 2)],
        ):
            self.denied(damaged)
        reheaded = body([*START, VLAN, HEADER, DIVIDER, SECOND, DIVIDER, BOTH])
        self.assertEqual(len(summary.parse(reheaded)), 2)

    def test_instance_class_count_units_totals_and_scope(self):
        for key in ("VLAN0000", "VLAN4095", "VLAN1", "MST0", "Total", "VLAN0X01"):
            self.denied([*START, row(key, 0, 0, 0, 1, 1), DIVIDER, ONE])
        for footer in (
            row("2 vlans", 0, 0, 0, 1, 1),
            row("1 vlans", 0, 0, 0, 1, 1),
            row("1 mst", 0, 0, 0, 1, 1),
            row("1 vlan", 1, 0, 0, 0, 1),
            row("1 vlan", 0, 0, 0, 1, 2),
            ZERO,
        ):
            self.denied([*START, VLAN, DIVIDER, footer])
        for v in (
            row("VLAN0001", 0, 0, 0, 1, 2),
            row("VLAN0001", 0, 0, 0, "01", 1),
            row("VLAN0001", 0, 0, 0, -1, -1),
        ):
            self.denied([*START, v, DIVIDER, ONE])

    def test_root_references_must_exist_once_and_stay_in_the_same_family(self):
        for roots in ("VLAN0001-VLAN0002", "VLAN0001, VLAN0002", "VLAN0001\nVLAN0002"):
            text = [
                START[0],
                "Root bridge for: " + roots,
                *START[2:],
                VLAN,
                SECOND,
                DIVIDER,
                BOTH,
            ]
            self.assertEqual(len(summary.parse(body(text))), 2)
        for roots in (
            "MST0",
            "VLAN0000",
            "VLAN0003",
            "VLAN0002-VLAN0001",
            "VLAN0001, VLAN0001",
            "VLAN0001-VLAN4095",
        ):
            self.denied(
                [
                    START[0],
                    "Root bridge for: " + roots,
                    *START[2:],
                    VLAN,
                    SECOND,
                    DIVIDER,
                    BOTH,
                ]
            )

    def test_mst_keeps_its_own_numbering_and_displayed_totals(self):
        start = [
            "Switch is in mst mode (IEEE Standard)",
            "Root bridge for: MST0",
            *START[2:],
        ]
        raw = body(
            [*start, row("MST0", 3, 0, 0, 0, 3), DIVIDER, row("1 mst", 3, 0, 0, 0, 3)]
        )
        values = summary.parse(raw)
        self.assertEqual(values[0]["id"], "MST0")
        self.assertEqual(
            summary.annotations(raw, values), [{"state": "mst_instance", "mode": "mst"}]
        )
        self.denied([*start, VLAN, DIVIDER, ONE])

    def test_column_shift_and_missing_setting_groups_are_held(self):
        for i in (0, 1, 2):
            data = [*START, VLAN, DIVIDER, ONE]
            data[-1 - i] = " " + data[-1 - i]
            self.denied(data)
        for end in (CLASSIC[-1].lstrip(), " " + CLASSIC[-1]):
            self.denied([*CLASSIC[:-1], end])
        edge = (
            START[:4]
            + [
                "Portfast Edge BPDU Guard Default is disabled",
                "Portfast Edge BPDU Filter Default is disabled",
            ]
            + START[6:]
        )
        self.denied([*edge, ZERO])
        self.denied([*edge[:7], "Bridge Assurance is enabled", *edge[7:], ZERO])
        self.denied([*START[:7], "PVST Simulation is enabled", *START[7:], ZERO])
        for altered in ([*START, ZERO + " " * 4097], [*START, " " * 4097, ZERO]):
            self.denied(altered)

    def test_incomplete_duplicate_or_unknown_preamble_stops_attribution(self):
        for preface in (
            START[1:],
            START[:2] + START[3:],
            START[:4] + START[3:],
            START[:3] + ["invalid"] + START[3:],
            START[:-2] + CLASSIC[4:6],
        ):
            self.denied([*preface, VLAN, DIVIDER, ONE])
