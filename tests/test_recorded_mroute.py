"""Simulated sections and adverse whole displays. Pinned full cases have a separate verifier."""

import hashlib
import unittest
from unittest.mock import patch

from relaymap import recorded_mroute as mroute
from relaymap.catalog import profile_commands

# Corresponding physical forms are linked in docs/recorded-mroute.md. Only
# the public upstream verifier exercises complete, unmodified legend bodies.
FIRST = [
    "(*, 239.0.0.3), 00:00:58/00:02:57, RP 192.0.2.1, flags: SJC",
    "  Incoming interface: FastEthernet0/1, RPF nbr 192.0.2.1",
    "  Outgoing interface list:",
    "    Vlan1, Forward/Sparse, 00:00:58/00:02:57",
    "    Vlan2, Forward/Sparse, 00:00:58/00:02:57",
]
SECOND = [
    "(192.0.2.44, 239.0.0.3), 00:00:07/00:02:58, flags: FT",
    "  Incoming interface: Vlan1, RPF nbr 0.0.0.0, Registering",
    "  Outgoing interface list:",
    "    FastEthernet0/1, Forward/Dense, 00:00:07/00:00:00",
]
NULL = [
    "(*, 239.0.0.4), 3d:14h/stopped, RP 192.0.2.1, flags: SPF",
    "  Incoming interface: Null, RPF nbr 0.0.0.0",
    "  Outgoing interface list: Null",
]
MIXED = "    Tunnel2, Forward/Sparse-Dense, 3d14h/00:02:25"
FLAGS = set("DSBsCLPRFTJMXAUIZzYyVv")


class Tables(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))

    def reject(self, lines):
        with self.assertRaisesRegex(ValueError, "^[a-z_]+$"):
            mroute._table(lines, FLAGS)

    def test_family_and_identity_must_both_match(self):
        self.assertEqual(len(mroute.COLUMNS), 13)
        self.assertEqual(mroute.DATASET, "multicast_routes")
        self.assertNotIn(mroute.DATASET, profile_commands("cisco_ios"))
        for name in ("show ip mroute", None, b"", "", " " * 1025):
            self.assertFalse(mroute.identify("cisco@ios", name))
        # Family boundaries still apply when a digest is matched.
        name = "show ip mroute"
        with patch.object(
            mroute, "_REQUEST_SHA256", hashlib.sha256(name.encode()).hexdigest()
        ):
            self.assertTrue(mroute.identify("cisco@ios", name))
            self.assertTrue(mroute.identify("cisco@ios-xe", name))
            self.assertFalse(mroute.identify("cisco@nx-os", name))
            self.assertFalse(mroute.identify("arista@eos", name))
            self.assertFalse(mroute.identify("cisco@ios", name + " "))

    def test_null_incoming_and_null_outgoing_are_distinct(self):
        rows, notes = mroute._table(FIRST + SECOND + NULL, FLAGS)
        self.assertEqual([tuple(r) for r in rows], [mroute.COLUMNS] * 3)
        self.assertTrue(all(type(v) is str for row in rows for v in row.values()))
        self.assertEqual(rows[0]["multicast_source_ip"], "*")
        self.assertEqual(rows[0]["multicast_group_ip"], rows[1]["multicast_group_ip"])
        self.assertEqual(rows[1]["multicast_source_ip"], "192.0.2.44")
        self.assertEqual(rows[1]["reverse_path_forwarding_neighbour_ip"], "0.0.0.0")
        self.assertEqual(rows[1]["registering"], "Registering")
        self.assertEqual(rows[1]["rendezvous_point"], "")
        self.assertEqual(rows[2]["incoming_interface"], "Null")
        self.assertEqual(rows[2]["outgoing_interface"], "")
        self.assertEqual(rows[2]["up_time"], "3d:14h")
        self.assertEqual(rows[2]["expiration_time"], "stopped")
        self.assertEqual(
            [n["state"] for n in notes],
            ["outgoing_list", "outgoing_list", "null_outgoing_list"],
        )
        inbound_null = FIRST[:1] + [NULL[1]] + FIRST[2:]
        (only,), (annotation,) = mroute._table(inbound_null, FLAGS)
        self.assertEqual(only["incoming_interface"], "Null")
        self.assertEqual(annotation["state"], "outgoing_list")

    def test_extended_modes_do_not_shift_temporal_or_interface_pairs(self):
        trial = FIRST[:4] + [MIXED] + FIRST[4:]
        rows, notes = mroute._table(trial + SECOND, FLAGS)
        self.assertEqual(
            rows[0]["outgoing_interface"].splitlines(), ["Vlan1", "Tunnel2", "Vlan2"]
        )
        self.assertEqual(
            rows[0]["forward_mode"].splitlines(),
            ["Forward/Sparse", "Forward/Sparse-Dense", "Forward/Sparse"],
        )
        self.assertEqual(
            rows[0]["outgoing_multicast_up_time"].splitlines(),
            ["00:00:58", "3d14h", "00:00:58"],
        )
        self.assertEqual(
            rows[0]["outgoing_multicast_expiration_time"].splitlines(),
            ["00:02:57", "00:02:25", "00:02:57"],
        )
        self.assertEqual(notes[0]["state"], "sparse_dense_list")
        self.assertEqual(rows[1]["forward_mode"], "Forward/Dense")
        (one,), _ = mroute._table(FIRST[:3] + [MIXED], FLAGS)
        self.assertEqual(one["forward_mode"], "Forward/Sparse-Dense")

    def test_partial_second_section_cannot_yield_a_first_row(self):
        for i in range(len(SECOND)):
            self.reject(FIRST + SECOND[:i] + SECOND[i + 1 :])
        for bad in (
            FIRST + FIRST,
            FIRST + SECOND + [SECOND[0]],
            FIRST + [FIRST[-1]],
            NULL + [FIRST[-1]],
            FIRST[:3] + SECOND,
            FIRST + [MIXED, MIXED],
            FIRST + ["--More--"],
            FIRST + ["IP Multicast Routing Table"],
            FIRST + [mroute._DISABLED],
            FIRST + ["    " + SECOND[0]],
            FIRST[:3] + [FIRST[-1] + ", flags:"],
        ):
            self.reject(bad)

    def test_invalid_addresses_timers_and_unapproved_shapes(self):
        for i, old, damaged in (
            (0, "239.0.0.3", "192.0.2.3"),
            (0, "239.0.0.3", "224.0.0.0"),
            (0, "239.0.0.3", "239.0.0.300"),
            (0, "239.0.0.3", "239.0.0.0/24"),
            (0, "192.0.2.1", "239.0.0.1"),
            (0, "SJC", "SJJC"),
            (0, "SJC", "SJK"),
            (0, "00:00:58", "00:60:00"),
            (0, "00:02:57", "00:02"),
            (1, "192.0.2.1", "192.0.2.999"),
            (1, "FastEthernet0/1", "FastEthernet0/01"),
            (3, "Vlan1", "Vlan0"),
            (3, "Vlan1", "Vlan4095"),
            (3, "Vlan1", "Vlan01"),
            (3, "Forward/Sparse", "Forward/Spar"),
            (3, "00:00:58", "2d35h"),
            (3, "00:02:57", "00:02:5"),
            (3, "00:02:57", "00:02:58 extra"),
        ):
            trial = FIRST[:]
            trial[i] = trial[i].replace(old, damaged)
            self.assertNotEqual(trial, FIRST)
            self.reject(SECOND + trial)
        self.reject([SECOND[0].replace("192.0.2.44", "239.0.0.2"), *SECOND[1:]])
        self.reject([SECOND[0].replace("192.0.2.44", "0.0.0.0"), *SECOND[1:]])

    def test_unknown_or_clipped_legend_is_not_status_evidence(self):
        for data in (
            None,
            b"",
            b"  \n",
            mroute._DISABLED.encode(),
            b"IP Multicast Routing Table\n",
            b"0" * 4097,
            b"\x1b[K",
            b"\xff",
            b"X" * ((4 << 20) + 1),
            "\n".join(FIRST).encode(),
            "\n".join(["IP Multicast Routing Table"] * 12 + FIRST).encode(),
        ):
            with self.assertRaisesRegex(
                ValueError,
                "^(?:empty_output|unrecognized_output|line_too_long|unsupported_control|response_limit)$",
            ):
                mroute.parse(data)
        with self.assertRaisesRegex(ValueError, "^multicast_header_only$"):
            mroute._table([], FLAGS)

    def test_unsupported_carriage_return_sequence_precedes_header_validation(self):
        for count in (3, 4, 5):
            with self.assertRaisesRegex(ValueError, "^unsupported_control$"):
                mroute.parse(b"IP Multicast Routing Table" + b"\r" * count + b"\n")

    def test_missing_native_cells_never_succeed(self):
        for bad in ([], [{"FLAGS": "wrong"}], [None]):
            with (
                patch("textfsm.TextFSM.ParseTextToDicts", return_value=bad),
                self.assertRaisesRegex(ValueError, "^incomplete_output$"),
            ):
                mroute._table(FIRST, FLAGS)

    def test_address_roles_and_port_component_bounds(self):
        for value in ("0.0.0.1", "127.0.0.1", "255.1.1.1", "255.255.255.255"):
            for i in (0, 1):
                altered = FIRST[:]
                altered[i] = FIRST[i].replace("192.0.2.1", value)
                self.reject(altered)
            self.reject([SECOND[0].replace("192.0.2.44", value), *SECOND[1:]])
        self.reject(
            [*FIRST[:3], FIRST[3].replace("Vlan1", "GigabitEthernet9999999999")]
        )
        zero = [line.replace("192.0.2.1", "0.0.0.0") for line in FIRST]
        (row,), _ = mroute._table(zero, FLAGS)
        self.assertEqual(row["rendezvous_point"], "0.0.0.0")
        self.assertEqual(row["reverse_path_forwarding_neighbour_ip"], "0.0.0.0")
