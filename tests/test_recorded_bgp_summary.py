"""Simulated all-family BGP panels and immediate same-session receipts."""

import unittest
from copy import deepcopy
from unittest.mock import patch

from relaymap import recorded_bgp_summary as reader
from relaymap.archive_reader import encoded, sha
from relaymap.catalog import profile_commands

FIRST = "For address family: IPv4 Unicast"
HEADER = "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd"
PREFIX = [
    FIRST,
    "BGP router identifier 192.0.2.254, local AS number 64512",
    "BGP table version is 42, main routing table version 42",
]
PANEL = [
    "3 network entries using 300 bytes of memory",
    "4 path entries using 400 bytes of memory",
    "1/1 BGP path/bestpath attribute entries using 200 bytes of memory",
    "0 BGP route-map cache entries using 0 bytes of memory",
    "0 BGP filter-list cache entries using 0 bytes of memory",
    "BGP using 900 total bytes of memory",
    "BGP activity 3/0 prefixes, 4/0 paths, scan interval 60 secs",
]


def peer(address="192.0.2.1", value="2", remote="64496"):
    connected = value.isdecimal()
    age = "00:04:01" if connected else "never"
    right = value.rjust(8) if connected else value
    return f"{address:<16}4{remote:>13}{12 if connected else 0:>8}{13 if connected else 0:>8}{42:>9}{0:>5}{0:>5} {age:<8} {right}"


def body(*rows, top=PREFIX, panel=PANEL):
    return ("\n".join([*top, *panel, HEADER, *rows]) + "\n").encode()


def detail(address="192.0.2.1", state="Established", scope=""):
    connected = state == "Established"
    return {
        "af": "VPNv4 Unicast" if scope else "IPv4 Unicast",
        "neighbor": address,
        "vrf": scope,
        "remote_as": "64496",
        "local_as": "",
        "no_prepend": "",
        "replace_as": "",
        "link": "external",
        "bgp_version": "4",
        "router_id": "198.51.100.3" if connected else "0.0.0.0",
        "session_state": state,
        "state": "up" if connected else "",
        "time": "00:04:00" if connected else "",
        "last_read": "00:00:02" if connected else "",
        "last_write": "00:00:03" if connected else "",
        "hold_time": "180" if connected else "",
        "keepalive": "60" if connected else "",
        "sessions": "1" if connected else "0",
        "established": "1" if connected else "0",
        "dropped": "0",
        "reset": "never",
        "local_host": "192.0.2.254" if connected else "",
    }


def prior(*values, event=7):
    rows = list(values)
    return {"event": event, "rows": rows, "rows_sha256": sha(encoded(rows))}


class Evidence(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def held(self, raw):
        with self.assertRaisesRegex(ValueError, "^[a-z_]+$"):
            reader.parse(raw)

    def test_identification_never_expands_an_alias(self):
        base = "show bgp all summary"
        for family in ("cisco@ios", "cisco@ios-xe"):
            self.assertTrue(reader.identify(family, base))
            for candidate in (
                base + " ",
                base.upper(),
                base[:-1],
                base.encode(),
                "",
                None,
            ):
                self.assertFalse(reader.identify(family, candidate))
        self.assertFalse(reader.identify("cisco@nx-os", base))
        self.assertNotIn(reader.DATASET, profile_commands("cisco_ios"))
        placeholder = " " * 16
        with patch.object(reader, "_LEGACY", sha(placeholder.encode())):
            self.assertTrue(reader.identify("cisco@ios", placeholder))
            self.assertFalse(reader.identify("cisco@ios-xe", placeholder))

    def test_preserve_zero_and_text_in_the_same_column(self):
        raw = body(
            peer(value="0"),
            peer("192.0.2.2", "Active"),
            peer("192.0.2.3", "Idle (Admin)"),
        )
        rows = reader.parse(raw)
        self.assertEqual([r["state"] for r in rows], ["0", "Active", "Idle (Admin)"])
        self.assertEqual(
            [q["state"] for q in reader.annotations(raw, rows)],
            ["prefix_count", "active", "administrative_idle"],
        )
        proof = reader.confirm_detail(
            raw,
            rows,
            8,
            prior(detail(), detail("192.0.2.2", "Active"), detail("192.0.2.3", "Idle")),
        )
        self.assertEqual(proof["state_agreements"], 3)
        self.assertEqual(proof["numeric_cells"], 1)
        self.assertEqual(proof["administrative_qualifiers"], 1)
        self.assertFalse(proof["prefix_counts_verified"])
        self.assertEqual(len(reader.COLUMNS), 16)
        for row in rows:
            self.assertEqual(tuple(row), reader.COLUMNS)
            self.assertTrue(all(type(x) is str for x in row.values()))
            self.assertNotIn("vrf", row)
        for sep in (b"\r\n", b"\r\r\n"):
            self.assertEqual(reader.parse(raw.replace(b"\n", sep)), rows)

    def test_named_vrf_observations_stay_unpaired_by_scope(self):
        raw = body(peer(), top=["For address family: VPNv4 Unicast", *PREFIX[1:]])
        rows = reader.parse(raw)
        for scope in ("BLUE", "RED"):
            proof = reader.confirm_detail(raw, rows, 8, prior(detail(scope=scope)))
            self.assertEqual(proof["state_agreements"], 0)
            self.assertEqual(proof["named_detail_rows"], 1)
            self.assertEqual(proof["summary_rows"], 1)
            self.assertNotIn(
                scope.encode(), encoded([proof, rows, reader.annotations(raw, rows)])
            )
            self.assertNotIn(b"192.0.2.", encoded(proof))
        with self.assertRaisesRegex(ValueError, "ambiguous_bgp_detail"):
            reader.confirm_detail(
                raw, rows, 8, prior(detail(scope="BLUE"), detail(scope="RED"))
            )

    def test_prior_receipts_are_bound_to_position_and_to_cells(self):
        raw = body(peer())
        rows = reader.parse(raw)
        evidence = prior(detail())
        for other in (
            None,
            {},
            prior(),
            prior(detail(), detail()),
            prior(detail(), event=6),
            prior(detail(), event=8),
            prior(detail(), event=9),
            prior(detail(), event=True),
            {**evidence, "rows_sha256": "0" * 64},
            {**evidence, "scope": "BLUE"},
            prior(detail("192.0.2.2")),
            prior(detail(state="Active")),
            prior(detail(scope="BLUE")),
            prior({**detail(), "sessions": "0"}),
            prior({**detail(), "local_host": "2001:db8::1"}),
            prior({**detail(), "local_host": "::ffff:192.0.2.254"}),
            prior({**detail(), "local_host": "fe80::123%zone"}),
            prior({**detail(), "link": "internal"}),
            prior({**detail(), "remote_as": "64497"}),
            prior({**detail(), "vrf": "BLUE"}),
            prior({"neighbor": "192.0.2.1"}),
        ):
            with self.assertRaises(ValueError):
                reader.confirm_detail(raw, rows, 8, other)
        changed = deepcopy(rows)
        changed[0]["state"] = "1"
        with self.assertRaisesRegex(ValueError, "recorded_cell_mismatch"):
            reader.confirm_detail(raw, changed, 8, evidence)
        with self.assertRaisesRegex(ValueError, "recorded_cell_mismatch"):
            reader.annotations(raw, changed)

    def test_dropped_whole_peer_is_detected_at_the_detail_gate(self):
        raw = body(peer(), peer("192.0.2.2", "Active"))
        receipt = prior(detail(), detail("192.0.2.2", "Active"))
        self.assertEqual(
            reader.confirm_detail(raw, reader.parse(raw), 8, receipt)["summary_rows"], 2
        )
        shortened = body(peer())
        # The smaller table is syntactically valid. It lacks one witnessed peer.
        with self.assertRaisesRegex(ValueError, "bgp_summary_count_mismatch"):
            reader.confirm_detail(shortened, reader.parse(shortened), 8, receipt)

    def test_ambiguous_malformed_and_clipped_replies(self):
        raw = body(peer())
        self.assertEqual(
            reader.parse(body(peer(value="Idle"), panel=[]))[0]["state"], "Idle"
        )
        for line in (
            b"",
            b"\xff",
            b"% Invalid input",
            raw + b"--More--",
            raw + b"\x1b[K",
            raw.replace(b"\n", b"\r\r\r\n", 1),
            raw[:-2],
            body(peer(), peer()),
            body(),
            body(peer(), panel=[]),
            body(peer(value="4")),
            body(peer(value="03")),
            body(peer("224.0.0.1")),
            body(peer(remote="4294967295")),
            body(peer(value="Unknown")),
            raw + raw,
            raw + b"unexpected\n",
            raw.replace(b"900 total", b"899 total"),
            raw.replace(b"3 network entries", b"0 network entries"),
            raw.replace(b"0 BGP route-map", b"1 BGP route-map"),
            raw.replace(b"1/1 BGP", b"1/2 BGP"),
            raw.replace(b"prefixes,", b"prefixes"),
            raw.replace(b"00:04:01", b"00:04:60"),
            raw.replace(b"00:04:01", b"never   "),
            raw.replace(b"00:04:01", b"0:04:01"),
            raw.replace(b"  64496", b" 64496"),
            raw.replace(b"0 BGP filter-list", b"1 BGP other"),
            raw.replace(
                b"main routing table version 42", b"main routing table version 43"
            ),
            raw.replace(
                b"router identifier 192.0.2.254", b"router identifier 999.0.0.1"
            ),
        ):
            self.held(line)
