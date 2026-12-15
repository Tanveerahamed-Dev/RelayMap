"""Simulated, documentation-address IOS LDP displays. No live operation."""

import unittest
from unittest.mock import patch

from relaymap import recorded_ldp as reader
from relaymap.archive_reader import MAX_LINE, encoded, sha
from relaymap.catalog import profile_commands


def addresses(values):
    return [
        "          " + "".join(f"{item:<16}" for item in values[i : i + 4])
        for i in range(0, len(values), 4)
    ]


def peer(index=0, extra=()):
    remote = f"192.0.2.{10 + index}"
    source = f"198.51.100.{10 + index}"
    local = "192.0.2.9"
    age = "3d02h" if index == 0 else "01:02:03"
    capabilities = [
        "\t  [Dynamic Announcement (0x0506)]",
        "\t  [mLDP Point-to-Multipoint (0x0508)]",
        "\t  [mLDP Multipoint-to-Multipoint (0x0509)]",
        "\t  [Typed Wildcard (0x050B)]",
    ]
    return [
        f"    Peer LDP Ident: {remote}:0; Local LDP Ident {local}:0",
        f"\tTCP connection: {remote}.{41000 + index} - {local}.646",
        "\tPassword: not required, none, in use",
        "\tState: Oper; Msgs sent/rcvd: 101/205; Downstream; Last TIB rev sent 19",
        f"\tUp time: {age}; UID: {index + 1}; Peer Id {index};",
        "\tLDP discovery sources:",
        f"\t  Ethernet1/{index}; Src IP addr: {source} ",
        "\t    holdtime: 15000 ms, hello interval: 5000 ms",
        "        Addresses bound to peer LDP Ident:",
        *addresses([source, remote, *extra]),
        "\tPeer holdtime: 180000 ms; KA interval: 60000 ms; Peer state: estab",
        "\tCapabilities Sent:",
        *capabilities,
        "\tCapabilities Received:",
        *capabilities,
    ]


def body(lines):
    return ("\n".join(lines) + "\n").encode("ascii")


class LdpEvidence(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def reject(self, raw):
        with self.assertRaisesRegex(ValueError, "^[a-z_]+$"):
            reader.parse(raw)

    def test_only_full_saved_ios_fingerprints(self):
        base = "show mpls ldp neighbor all detail"
        for candidate in (base, "show mpls ldp neighbor detail", None, b"", "", 1):
            self.assertFalse(reader.identify("cisco@ios", candidate))
        self.assertNotIn(reader.DATASET, profile_commands("cisco_ios"))
        self.assertNotEqual(reader._LEGACY, reader._MAPPED)
        for key in ("_MAPPED", "_LEGACY"):
            with patch.object(reader, key, sha(base.encode())):
                self.assertTrue(reader.identify("cisco@ios", base))
                for family in ("cisco@ios-xe", "cisco@nx-os", "ios", None):
                    self.assertFalse(reader.identify(family, base))
                for text in (base.upper(), base + " ", base[:-1], base + "\u200b"):
                    self.assertFalse(reader.identify("cisco@ios", text))

    def test_roles_are_preserved_across_wrapped_and_adjacent_sections(self):
        extra = [f"203.0.113.{i}" for i in range(1, 12)]
        raw = body(peer() + peer(1, extra[:2]) + peer(2, extra[2:]))
        rows = reader.parse(raw)
        self.assertEqual(len(rows), 3)
        self.assertEqual(
            rows[0],
            {
                "peer_ldp": "192.0.2.10",
                "label_space_id": "0",
                "local_ldp_ident": "192.0.2.9:0",
                "state": "Oper",
                "msg_sent": "101",
                "msg_rcvd": "205",
                "last_tib_rev_sent": "19",
                "uptime": "3d02h",
                "interface": "Ethernet1/0",
                "ip_address": "198.51.100.10",
                "holdtime_ms": "15000",
                "hello_interval_ms": "5000",
                "address_bound": ["198.51.100.10", "192.0.2.10"],
                "peer_holdtime_ms": "180000",
                "ka_interval_ms": "60000",
                "peer_state": "estab",
            },
        )
        for row in rows:
            self.assertEqual(tuple(row), reader.COLUMNS)
        self.assertEqual(rows[1]["uptime"], "01:02:03")
        self.assertEqual(rows[1]["address_bound"][2:], extra[:2])
        self.assertEqual(rows[2]["address_bound"][2:], extra[2:])
        self.assertEqual(rows[2]["interface"], "Ethernet1/2")
        for sep in (b"\n", b"\r\n", b"\r\r\n"):
            self.assertEqual(reader.parse(raw.replace(b"\n", sep) + sep), rows)
        notes = reader.annotations(raw, rows)
        self.assertEqual(notes, [{"state": "oper_estab_displayed"}] * 3)
        for marker in (b"Password", b"in use", b"41000", b"UID"):
            self.assertNotIn(marker, encoded([rows, notes]))

    def test_annotations_require_the_exact_order_and_nested_cells(self):
        raw = body(peer() + peer(1))
        rows = reader.parse(raw)
        for changed in (rows[::-1], rows[1:], rows * 2, None):
            with self.assertRaisesRegex(ValueError, "^ldp_projection_mismatch$"):
                reader.annotations(raw, changed)
        rows[0]["address_bound"].reverse()
        with self.assertRaisesRegex(ValueError, "^ldp_projection_mismatch$"):
            reader.annotations(raw, rows)

    def test_every_physical_line_is_required_including_the_tail(self):
        section = peer(1)
        for index in range(len(section)):
            with self.subTest(index=index):
                self.reject(body(peer() + section[:index] + section[index + 1 :]))
                self.reject(body(peer() + section[: index + 1] + section[index:]))
                self.reject(body(peer() + section[: index + 1])[:-3])
        self.reject(body(peer() + section[1:]))
        self.reject(body(peer() + ["VRF TEST:"] + section))
        self.reject(body(peer() + section + ["% incomplete"]))
        # With no printed total a shorter whole display can remain valid.
        self.assertEqual(len(reader.parse(body(peer()))), 1)

    def test_invalid_late_or_repeated_peers_withhold_the_display(self):
        second = body(peer(1))
        first = body(peer())
        for old, new in (
            (b"UID: 2", b"UID: 1"),
            (b"Peer Id 1", b"Peer Id 0"),
            (b"Peer Id 1", b"Peer Id 2"),
            (b"Ethernet1/1", b"Ethernet1/0"),
            (b"192.0.2.11", b"192.0.2.10"),
            (b"192.0.2.9", b"192.0.2.8"),
            (b"198.51.100.11", b"198.51.100.10"),
            (b"01:02:03", b"01:02:60"),
            (b"01:02:03", b"24:00:00"),
        ):
            self.assertIn(old, second)
            self.reject(first + second.replace(old, new))
        shared = ["203.0.113.8", "203.0.113.9"]
        self.reject(body(peer(0, shared) + peer(1, shared)))

    def test_both_transport_directions_and_endpoint_checks(self):
        raw = body(peer())
        left = raw.replace(b"192.0.2.9", b"192.0.2.99")
        left = left.replace(b".41000 ", b".646 ").replace(b".646\n", b".51000\n")
        self.assertEqual(reader.parse(left)[0]["local_ldp_ident"], "192.0.2.99:0")
        for old, new in (
            (b".41000 ", b".646 "),
            (b".41000 ", b".65536 "),
            (b".41000 ", b".0 "),
            (b".646\n", b".10000\n"),
            (b".10.41000", b".11.41000"),
            (b".9.646", b".8.646"),
            (b".10:0;", b".10:1;"),
            (b".9:0", b".9:2"),
            (b"192.0.2.9", b"192.0.2.99"),
            (b"192.0.2.9", b"192.0.2.10"),
        ):
            self.assertIn(old, raw)
            self.reject(raw.replace(old, new))

    def test_address_columns_and_ownership(self):
        source = "198.51.100.10"
        remote = "192.0.2.10"
        for values in (
            [source],
            [source, source],
            [source, "192.0.2.9"],
            [source, "192.0.2.19"],
            [remote, "198.51.100.19"],
            [source, remote, "203.0.113.1"],
            [source, remote, "203.0.113.1", "203.0.113.1"],
            [source, remote, "203.0.113.1", "203.0.113.02"],
            [source, remote, "203.0.113.1", "224.0.0.1"],
            [source, remote, "203.0.113.1", "0.0.0.0"],
            [source, remote, "203.0.113.1", "127.0.0.1"],
            [source, remote, "203.0.113.1", "203.0.113.256"],
        ):
            self.reject(body(peer()[:9] + addresses(values) + peer()[10:]))
        for line in (peer()[9][:-1], peer()[9] + " ", " " + peer()[9]):
            self.reject(body(peer()[:9] + [line] + peer()[10:]))
        extra = [f"203.0.113.{i}" for i in range(1, 10)]
        wrapped = peer(0, extra)
        self.reject(body(wrapped[:10] + wrapped[11:]))
        self.reject(body(wrapped[:11] + wrapped[12:]))

    def test_discovery_and_session_timers_have_separate_finite_ranges(self):
        raw = body(peer())
        for old, new in (
            (b"15000 ms", b"15001 ms"),
            (b"15000 ms", b"65535000 ms"),
            (b"15000 ms", b"5000 ms"),
            (b"15000 ms", b"infinite"),
            (b"interval: 5000", b"interval: 0"),
            (b"interval: 5000", b"interval: 05000"),
            (b"180000 ms", b"179999 ms"),
            (b"180000 ms", b"65536000 ms"),
            (b"180000 ms", b"60000 ms"),
            (b"60000 ms", b"180001 ms"),
            (b"60000 ms", b"0 ms"),
            (b"60000 ms", b"60 s"),
        ):
            self.assertIn(old, raw)
            self.reject(raw.replace(old, new))
        changed = raw.replace(b"15000 ms", b"65534000 ms").replace(
            b"180000 ms", b"65535000 ms"
        )
        changed = changed.replace(b"interval: 5000", b"interval: 4999")
        (row,) = reader.parse(changed)
        self.assertEqual(row["holdtime_ms"], "65534000")
        self.assertEqual(row["hello_interval_ms"], "4999")
        self.assertEqual(row["peer_holdtime_ms"], "65535000")

    def test_reject_unsupported_tokens_without_echoing_them(self):
        raw = body(peer())
        for old, new in (
            (b"not required, none, in use", b"PRIVATE"),
            (b"Oper", b"Down"),
            (b"estab", b"unknown"),
            (b"3d02h", b"2d24h"),
            (b"3d02h", b"3dxxh"),
            (b"Ethernet1/0", b"Ethernet01/00"),
            (b"Ethernet1/0", b"Ethernet4294967296/0"),
            (b"Ethernet1/0", b"Targeted Hello"),
            (b"101/205", b"101/4294967296"),
            (b"101/205", b"0/0"),
            (b"UID: 1", b"UID: 0"),
            (b"0x0506", b"0x050B"),
            (b"Capabilities Sent", b"Capabilities Received"),
            (b"\tState:", b"        State:"),
            (b"\tState:", b"\n\tState:"),
        ):
            self.assertIn(old, raw)
            self.reject(raw.replace(old, new))

    def test_untrusted_body_and_resource_bounds(self):
        raw = body(peer())
        for invalid in (
            None,
            raw.decode(),
            bytearray(raw),
            b"",
            b"\n",
            b" " * (MAX_LINE + 1),
            b"\n" * 65537,
            b" " * 257 + b"\n" + raw,
            raw[:-1],
            b"--More--\n" + raw,
            raw + b"\n\n",
            b"\n" + raw,
        ):
            self.reject(invalid)
        for value in (b"\x00", b"\xff", b"\r", b"\x1b", b"\x7f", b"\x0b"):
            self.reject(raw.replace(b"Ident:", value + b"Ident:"))


if __name__ == "__main__":
    unittest.main()
