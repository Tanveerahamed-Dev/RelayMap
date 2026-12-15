"""Synthetic multicast displays follow the layouts in docs/recorded-multicast.md."""

import unittest
from copy import deepcopy
from unittest.mock import patch

from relaymap import recorded_multicast as reader
from relaymap.archive_reader import encoded, sha
from relaymap.catalog import COMMANDS
from relaymap.operation_sources import catalog

I, N, G = reader.INTERFACES, reader.PEERS, reader.GROUPS
IF_HEAD = [
    "Address          Interface                Ver/   Nbr    Query  DR         DR",
    "                                          Mode   Count  Intvl  Prior",
]
PEER_HEAD = [
    "PIM Neighbor Table",
    "Mode: B - Bidir Capable, DR - Designated Router, N - Default DR Priority,",
    "      P - Proxy Capable, S - State Refresh Capable, G - GenID Capable,",
    "      L - DR Load-balancing Capable",
    "Neighbor          Interface                Uptime/Expires    Ver   DR",
    "Address                                                            Prio/Mode",
]
IGMP_HEAD = [
    "Flags: L - Local, U - User, SG - Static Group, VG - Virtual Group,",
    "       SS - Static Source, VS - Virtual Source,",
    "       Ac - Group accounted towards access control limit",
]
MEMBERSHIP = [
    "Interface:\tGigabitEthernet1",
    "Group:\t\t232.0.0.1",
    "Flags:\t\tSSM SS",
    "Uptime:\t\t00:12:37",
    "Group mode:\tINCLUDE",
    "Last reporter:\t0.0.0.0",
    "Group source list: (C - Cisco Src Report, U - URD, R - Remote, S - Static,",
    "                    V - Virtual, M - SSM Mapping, L - Local,",
    "                    Ac - Channel accounted towards access control limit)",
    "  Source Address   Uptime    v3 Exp   CSR Exp   Fwd  Flags",
    "  192.0.2.3        00:12:37  stopped   stopped   Yes  S",
    "  192.0.2.4        00:01:00  stopped   stopped   Yes  S",
]
EMPTY = [
    "Interface: GigabitEthernet1",
    "Group: 239.0.0.1",
    "Flags: L U",
    "Uptime: 1w0d",
    "Group mode: EXCLUDE (Expires: 00:00:57)",
    "Last reporter: 192.0.2.4",
    "Source list is empty",
]


def link(port="GigabitEthernet1", dr="192.0.2.20", count=1, mode="S"):
    role = "v2/" + mode
    return f"{'192.0.2.1':17}{port:25}{role:7}{count!s:7}{'30':7}{'1':11}{dr}"


def peer(address="192.0.2.20", port="GigabitEthernet1", mode="DR S P G", priority="1"):
    return f"{address:18}{port:25}{'4d23h/00:01:12':18}{'v2':6}{priority} / {mode}".rstrip()


def raw(lines):
    return ("\n".join(lines) + "\n").encode("ascii")


def prior(rows=None):
    if rows is None:
        rows = reader.parse(N, raw([*PEER_HEAD, peer()]))
    return {"event": 6, "rows": rows, "rows_sha256": sha(encoded(rows))}


class Multicast(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def denied(self, kind, lines):
        with self.assertRaisesRegex(ValueError, "^[a-z_]+$"):
            reader.parse(kind, raw(lines))

    def test_families_and_reference_prefix_never_bind_whole_request(self):
        source = catalog()["family_positions"]
        families = ("cisco@ios", "cisco@ios-xe")
        for key, name, positions in [
            (I, "show ip pim interface", (134, 147)),
            (N, "show ip pim neighbor", (135, 148)),
            (G, "show ip igmp groups detail", (64, 66)),
        ]:
            self.assertNotIn(key, COMMANDS["cisco_ios"])
            for family, pos in zip(families, positions, strict=True):
                entries = source[family]["cli"]
                (doc,) = [v for v in entries if v["sha256"] == sha(name.encode())]
                self.assertEqual(doc["rows"], [pos])
                self.assertIsNone(reader.identify(family, name))
            token = " " * len(name)
            with patch.object(reader, "_SAVED", {sha(token.encode()): key}):
                for family in families:
                    self.assertEqual(reader.identify(family, token), key)
                    self.assertIsNone(reader.identify(family, token + " "))
                for other in ("cisco@nx-os", "cisco@ios-xr", None):
                    self.assertIsNone(reader.identify(other, token))
        self.assertFalse(
            any(reader.identify("cisco@ios", k) for k in COMMANDS["cisco_ios"].values())
        )

    def test_unsupported_interface_shapes_cannot_cross_confirm(self):
        for name in (
            "Vlan0",
            "Vlan4095",
            "Vlan99999999",
            "Vlan1/0",
            "Vlan1.2",
            "Loopback1/2",
            "Tunnel1/2",
            "GigabitEthernet1.1/2",
        ):
            self.denied(I, [*IF_HEAD, link(name)])
            self.denied(N, [*PEER_HEAD, peer(port=name)])
            self.denied(G, [*IGMP_HEAD, "Interface: " + name, *EMPTY[1:]])
        for name in (
            "Vlan1",
            "Vlan4094",
            "Loopback1",
            "Tunnel1",
            "LISP0.4099",
            "GigabitEthernet1/2.10",
        ):
            rows = reader.parse(I, raw([*IF_HEAD, link(name)]))
            self.assertEqual(rows[0]["interface"], name)

    def test_single_pass_terminators_and_untrusted_counter_bounds(self):
        for key, lines in (
            (I, [*IF_HEAD, link()]),
            (N, [*PEER_HEAD, peer()]),
            (G, [*IGMP_HEAD, *EMPTY]),
        ):
            for ending in (b"\r\r\r\n", b"\r\r\r\r\n", b"\r"):
                with self.assertRaisesRegex(ValueError, "^unsupported_control$"):
                    reader.parse(key, raw(lines).replace(b"\n", ending, 1))
        for pattern, replacement in (
            ("239.0.0.1", "224.0.0.0"),
            ("1w0d", "9999999999d23h"),
            ("1w0d", "10000w1d"),
        ):
            self.denied(
                G, [*IGMP_HEAD, *(line.replace(pattern, replacement) for line in EMPTY)]
            )

    def test_empty_heading_or_corrupt_reply_is_never_zero(self):
        for key, heading in [
            (I, IF_HEAD),
            (I, [IF_HEAD[0][:70] + "DR", IF_HEAD[1]]),
            (N, PEER_HEAD),
            (N, [*PEER_HEAD[:2], PEER_HEAD[2].rstrip(","), *PEER_HEAD[4:]]),
            (G, IGMP_HEAD),
        ]:
            with self.assertRaisesRegex(ValueError, "^multicast_heading_only$"):
                reader.parse(key, raw(heading))
            for content in (
                None,
                b"",
                b"\r\n",
                b"\x9b",
                b"\x00",
                b"--More--",
                b" " * 4097 + b"X",
                b"Z" * ((4 << 20) + 1),
            ):
                with self.assertRaises(ValueError):
                    reader.parse(key, content)
        with self.assertRaisesRegex(ValueError, "^unsupported_dataset$"):
            reader.parse(None, b"")

    def test_strict_cells_and_unchanged_physical_order(self):
        for key, lines in [
            (I, [*IF_HEAD, link(mode="SD")]),
            (N, [*PEER_HEAD, peer()]),
            (G, [*IGMP_HEAD, *EMPTY]),
        ]:
            payload = raw(lines)
            rows = reader.parse(key, payload)
            self.assertEqual(len(rows), 1)
            self.assertEqual(tuple(rows[0]), reader.COLUMNS[key])
            self.assertTrue(all(type(cell) is str for cell in rows[0].values()))
            for newline in (b"\r\n", b"\r\r\n"):
                self.assertEqual(
                    reader.parse(key, payload.replace(b"\n", newline)), rows
                )
            for i in range(len(lines)):
                with self.subTest(key=key, index=i):
                    self.denied(key, lines[:i] + lines[i + 1 :])
                    self.denied(key, lines[:i] + [lines[i]] + lines[i:])
            for other in set(reader.COLUMNS) - {key}:
                self.denied(other, lines)
            for bad in (
                lines + lines,
                lines + ["--More--"],
                lines + ["%"],
                lines + ["Unknown"],
            ):
                self.denied(key, bad)
            with self.assertRaisesRegex(ValueError, "^multicast_projection_mismatch$"):
                reader.annotations(key, payload, rows + rows)

    def test_neighbor_display_stays_local_to_its_port(self):
        one = peer()
        other = peer("192.0.2.11", mode="G")
        lines = [*PEER_HEAD, one, other]
        rows = reader.parse(N, raw(lines))
        self.assertEqual(
            list(rows[0].values()),
            [
                "192.0.2.20",
                "GigabitEthernet1",
                "4d23h",
                "00:01:12",
                "v2",
                "1",
                "DR S P G",
            ],
        )
        self.assertEqual(
            [x["state"] for x in reader.annotations(N, raw(lines), rows)],
            ["dr_marker", "no_dr_marker"],
        )
        for corrupt in (
            one,
            " " + other,
            peer("192.0.2.11"),
            peer("224.0.0.5"),
            peer("127.0.0.1"),
            peer("192.0.2.11", "Gi1"),
            peer("192.0.2.11", "GigabitEthernet01"),
            other.replace("4d23h", "4d24h"),
            other.replace(":12", ":72"),
            other[:-2],
            other.replace(" / G", " / P G"),
        ):
            self.denied(N, [*PEER_HEAD, one, corrupt])
        zero = reader.parse(N, raw([*PEER_HEAD, peer(mode="", priority="0")]))
        self.assertEqual((zero[0]["dr_prio"], zero[0]["mode"]), ("0", ""))

    def test_interfaces_require_prior_peer_evidence_for_correspondence(self):
        payload = raw([*IF_HEAD, link()])
        rows = reader.parse(I, payload)
        self.assertEqual(
            list(rows[0].values()),
            ["192.0.2.1", "GigabitEthernet1", "2", "S", "1", "30", "1", "192.0.2.20"],
        )
        proof = reader.confirm_interfaces(payload, rows, 7, prior())
        self.assertEqual(proof["neighbor_event"], 6)
        self.assertEqual(proof["neighbor_rows_sha256"], prior()["rows_sha256"])
        self.assertEqual(proof["remote_dr_matches"], 1)
        self.assertNotIn("192.0.2.", str(proof))
        for ref in (
            None,
            {},
            prior([]),
            dict(prior(), event=5),
            dict(prior(), event=7),
            dict(prior(), event=True),
            dict(prior(), rows_sha256="0" * 64),
            dict(prior(), extra=[]),
            prior(prior()["rows"] * 2),
            prior([{}]),
            prior([dict(prior()["rows"][0], ver="")]),
        ):
            with self.assertRaises(ValueError):
                reader.confirm_interfaces(payload, rows, 7, ref)
        for edit in (
            link(
                dr="192.0.2.2"
            ),  # A truncated final octet remains syntactically valid.
            link(dr="192.0.2.1"),
            link(dr="0.0.0.0"),
            link(count=0),
            link(count=2),
            link("GigabitEthernet2"),
        ):
            altered = raw([*IF_HEAD, edit])
            changed = reader.parse(I, altered)
            with self.assertRaises(ValueError):
                reader.confirm_interfaces(altered, changed, 7, prior())
        with self.assertRaisesRegex(ValueError, "^multicast_projection_mismatch$"):
            reader.confirm_interfaces(payload, [], 7, prior())

    def test_omitted_ports_and_altered_duty_are_not_assumed(self):
        payload = raw([*IF_HEAD, link()])
        rows = reader.parse(I, payload)
        for peers in (
            [peer(mode="G")],
            [peer(), peer(port="GigabitEthernet2")],
            [peer("192.0.2.1")],
        ):
            with self.assertRaises(ValueError):
                reader.confirm_interfaces(
                    payload, rows, 7, prior(reader.parse(N, raw([*PEER_HEAD, *peers])))
                )
        for invalid in (
            link("GigabitEthernet01"),
            link(mode="SX"),
            link(dr="224.1.1.1"),
            link(mode=""),
            link(count="01"),
            link(count="-1"),
            " " + link(),
        ):
            self.denied(I, [*IF_HEAD, invalid])
        self.denied(I, [*IF_HEAD, link(), link()])

    def test_membership_and_source_uptimes_are_separate(self):
        payload = raw([*IGMP_HEAD, *EMPTY, *MEMBERSHIP])
        groups = reader.parse(G, payload)
        self.assertEqual(len(groups), 2)
        self.assertEqual(
            list(groups[1].values()),
            [
                "GigabitEthernet1",
                "232.0.0.1",
                "SSM SS",
                "00:12:37",
                "INCLUDE",
                "",
                "0.0.0.0",
            ],
        )
        self.assertEqual(
            (groups[0]["expire"], groups[0]["up_time"]), ("00:00:57", "1w0d")
        )
        first, other = reader.annotations(G, payload, groups)
        self.assertEqual(first, {"state": "explicit_no_sources", "source": []})
        self.assertEqual(other["state"], "source_table")
        self.assertEqual(
            [r["up_time"] for r in other["source"]], ["00:12:37", "00:01:00"]
        )
        self.assertEqual(tuple(other["source"][0]), reader.SOURCE_COLUMNS)
        modified = payload.replace(b"00:01:00", b"00:01:01")
        unchanged = reader.parse(G, modified)
        self.assertEqual(groups, unchanged)
        self.assertNotEqual(reader.annotations(G, modified, unchanged), [first, other])

    def test_incomplete_or_mixed_group_layout_is_held_in_full(self):
        part = MEMBERSHIP[:-1]
        for i in range(len(part)):
            self.denied(G, [*IGMP_HEAD, *EMPTY, *part[:i], *part[i + 1 :]])
        for other in (
            part + part,
            part + [part[-1]],
            part + [part[-1].replace("192.0.2.3", "192.0.2.4").replace("Yes", "YesX")],
            part[:6] + ["Source list is empty"],
            part + ["Source list is empty"],
            [*part[:4], "Group mode: EXCLUDE", *part[5:]],
        ):
            self.denied(G, [*IGMP_HEAD, *EMPTY, *other])
        original = raw([*IGMP_HEAD, *EMPTY, *part])
        for start, end in (
            (b"192.0.2.3", b"239.0.0.1"),
            (b"232.0.0.1", b"192.0.2.1"),
            (b"0.0.0.0", b"224.1.1.1"),
            (b"SSM SS", b"SSM S"),
            (b"Yes  S", b"Yes  L"),
            (b"1w0d", b"1w7d"),
            (b"00:00:57", b"00:60:57"),
            (b"stopped", b"never"),
        ):
            with self.assertRaises(ValueError):
                reader.parse(G, original.replace(start, end))
        altered = deepcopy(reader.parse(G, original))
        altered[0]["group"] = "239.0.0.2"
        with self.assertRaises(ValueError):
            reader.annotations(G, original, altered)
