"""Saved Cisco IOS/XE IPv6 cache evidence, never live acquisition."""

import copy
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.engine import Files, digest, encode, run, verify
from relaymap.ios_xe_ipv6_neighbor_audit import audit_ios_xe_ipv6_neighbors, neighbor_selector
from relaymap.pages import PagedRows
from tests.test_forwarding import EDGE


KEY = "ipv6_neighbors"
HEADER = b"IPv6 Address               Age Link-layer Addr State Interface\n"
ONE = b"FE80::2                       4 0200.00ab.1201 STALE Vl6\n"
OTHER = b"FE80::2                       0 0200.00ab.1202 REACH Vl7\n"
STATIC = b"2001:DB8:10::1                - 0200.00ab.1203 REACH Ethernet2\n"
INCOMPLETE = b"2001:DB8:10::2                0 -              INCMP GigabitEthernet0/0/2\n"
UNKNOWN_MAC = b"FE80::1234                    - -              REACH Di0\n"
TABLE = HEADER + ONE + b"\n" + OTHER + STATIC + INCOMPLETE + UNKNOWN_MAC


def native(body):
    return parse("cisco_ios", KEY, body)


def audit(body, rows, address="fe80::2", interface="Vl6"):
    return audit_ios_xe_ipv6_neighbors(body, rows, address=address, interface=interface)


class NeighborCacheAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.rows = native(TABLE)

    def withheld(self, result, reason, status="unqualified"):
        self.assertEqual((result["status"], result["reason"]), (status, reason))
        self.assertEqual(result["witnesses"], [])
        self.assertIsNone(result["vrf"])
        self.assertNotIn("private-canary", json.dumps(result))

    def test_address_normalization_keeps_literal_interface_and_unreported_scope(self):
        expected = {
            "status": "qualified", "reason": None, "address": "fe80::2", "interface": "Vl6",
            "vrf": None, "raw_count": 5, "parsed_count": 5, "match_count": 1, "truncated": False,
            "witnesses": [{
                "row_number": 1, "line_number": 2, "address": "fe80::2", "interface": "Vl6",
                "mac_address": "02:00:00:ab:12:01", "state": "STALE", "age": "4", "static": False,
                "reason": None,
            }],
        }
        tabs = HEADER + TABLE[len(HEADER):].replace(b" ", b"\t")
        for body in (TABLE, TABLE.replace(b"\n", b"\r\n"), tabs):
            result = audit(body, iter(native(body)), "FE80:0:0:0:0:0:0:2")
            self.assertEqual(result, expected)
            self.assertEqual(result, json.loads(json.dumps(result)))
        selected = audit(TABLE, self.rows, interface="Vl7")
        self.assertEqual(selected["status"], "qualified")
        row, = selected["witnesses"]
        self.assertEqual((row["row_number"], row["line_number"], row["mac_address"]),
                         (2, 4, "02:00:00:ab:12:02"))
        for label in ("Vlan6", "vl6", "Vl8"):
            self.withheld(audit(TABLE, self.rows, interface=label), "no_captured_match")

    def test_dynamic_states_are_observations_not_current_reachability(self):
        for state in (b"STALE", b"REACH", b"DELAY", b"PROBE"):
            body = HEADER + ONE.replace(b"STALE", state)
            result = audit(body, native(body))
            self.assertEqual(result["status"], "qualified")
            row, = result["witnesses"]
            self.assertEqual(row["state"], state.decode())
            self.assertFalse(row["static"])
        for state, reason in ((b"????", "unknown_state"), (b"INCMP", "incomplete")):
            body = HEADER + ONE.replace(b"STALE", state)
            result = audit(body, native(body))
            row, = result["witnesses"]
            self.assertEqual((result["status"], result["reason"]), ("unqualified", reason))
            self.assertEqual((row["state"], row["reason"]), (state.decode(), reason))

    def test_static_reach_incomplete_and_missing_mac_are_distinct(self):
        valid = audit(TABLE, self.rows, "2001:db8:10::1", "Ethernet2")
        self.assertEqual(valid["status"], "qualified")
        row, = valid["witnesses"]
        self.assertEqual((row["static"], row["age"], row["state"]), (True, "-", "REACH"))
        for address, interface, reason, state, static in (
            ("fe80::1234", "Di0", "missing_mac", "REACH", True),
            ("2001:db8:10::2", "GigabitEthernet0/0/2", "incomplete", "INCMP", False),
        ):
            report = audit(TABLE, self.rows, address, interface)
            self.assertEqual((report["status"], report["reason"]), ("unqualified", reason))
            witness, = report["witnesses"]
            self.assertEqual((witness["mac_address"], witness["state"], witness["static"]),
                             (None, state, static))
        body = HEADER + STATIC.replace(b"REACH", b"INCMP")
        report = audit(body, native(body), "2001:db8:10::1", "Ethernet2")
        self.assertEqual((report["status"], report["reason"]), ("unqualified", "incomplete"))
        self.assertTrue(report["witnesses"][0]["static"])
        self.assertIsNotNone(report["witnesses"][0]["mac_address"])

    def test_selector_validates_address_and_interface_without_guessing_aliases(self):
        for label in ("Gi1/0/1", "GigabitEthernet1/0/1", "Po12", "Vl4094", "Di0", "Ethernet2"):
            self.assertEqual(neighbor_selector("FE80::2", label), ("fe80::2", label))
        for label in (None, 1, "", "Vl0", "Vl4095", "Vl6 ", "Ethernet", "Vl6%BLUE", "Vl6\n"):
            with self.assertRaises(ValueError):
                neighbor_selector("fe80::2", label)
        for address in (None, 1, "192.0.2.10", "::FFFF:C000:201", "::", "::1", "ff02::1",
                        "FE80::2%Vl6", "2001::db8::1", "fe80::2/64", " FE80::2"):
            with self.assertRaises(ValueError):
                neighbor_selector(address, "Vl6")

    def test_native_projection_can_omit_suffix_or_clip_a_valid_port(self):
        base = HEADER + ONE
        rows = native(base)
        for body in (
            base[:-1] + b" private-canary\n",
            base[:-1] + b" VRF BLUE\n",
            base + b"Load for private-canary\n",
            base + b"Time source is private-canary\n",
        ):
            self.assertEqual(native(body), rows)
            self.withheld(audit(body, rows), "unsupported_row")
        longer = base.replace(b"Vl6", b"Vl60")
        clipped = longer[:-2]
        self.assertEqual(native(clipped), rows)
        self.withheld(audit(clipped, rows), "unterminated_line")
        self.assertEqual(audit(longer, native(longer), interface="Vl60")["status"], "qualified")

    def test_unknown_late_row_is_not_a_negative_or_a_partial_witness(self):
        for bad, reason in (
            (OTHER.replace(b"REACH", b"WARN"), "unsupported_state"),
            (STATIC.replace(b"REACH", b"STALE"), "unsupported_state"),
            (OTHER.replace(b"Vl7", b"Vl4095"), "unsupported_row"),
            (OTHER.replace(b"Vl7", b"Ethernet0/"), "unsupported_row"),
            (OTHER.replace(b"FE80::2", b"FE80::2%Vl7"), "unsupported_row"),
            (OTHER.replace(b"FE80::2", b"FF02::2"), "unsupported_row"),
            (OTHER.replace(b"FE80::2", b"192.0.2.1"), "unsupported_row"),
            (OTHER.replace(b"0 0200.", b"-1 0200."), "unsupported_row"),
            (OTHER.replace(b"0200.00ab.1202", b"0000.0000.0000"), "unsupported_mac"),
            (OTHER.replace(b"0200.", b"0300."), "unsupported_mac"),
            (OTHER.replace(b"0200.", b"020."), "unsupported_mac"),
            (b"--More--\n", "unsupported_row"),
            (HEADER, "unsupported_row"),
        ):
            with self.subTest(bad=bad):
                result = audit(TABLE + bad, self.rows)
                self.withheld(result, reason)
                self.assertIsNone(result["match_count"])
                self.assertEqual(result["parsed_count"], 5)

    def test_every_native_row_and_every_literal_field_including_unselected_rows(self):
        for key, value in (("address", "fe80::1234"), ("type", "INCMP"), ("mac_address", ""),
                           ("interface", "Dialer0"), ("age", 0), ("extra", "private-canary")):
            altered = copy.deepcopy(self.rows)
            altered[-1][key] = value
            self.withheld(audit(TABLE, altered), "row_mismatch", "mismatch")
        self.withheld(audit(TABLE, reversed(self.rows)), "row_mismatch", "mismatch")
        for rows in (self.rows[:-1], self.rows + self.rows[-1:]):
            self.withheld(audit(TABLE, rows), "row_count_mismatch", "mismatch")
        self.withheld(audit(HEADER, []), "no_data_rows")

    def test_repeats_and_late_conflicts_do_not_disappear_at_the_witness_cap(self):
        for second in (ONE, OTHER.replace(b"Vl7", b"Vl6"), ONE.replace(b"STALE", b"INCMP"),
                       ONE.replace(b"FE80::2", b"fe80:0:0:0:0:0:0:2")):
            body = HEADER + ONE + second
            report = audit(body, native(body))
            self.assertEqual((report["status"], report["reason"]), ("unqualified", "multiple_matches"))
            self.assertEqual(report["match_count"], 2)
            self.assertEqual(len(report["witnesses"]), 2)
        body = HEADER + ONE * 256 + OTHER.replace(b"Vl7", b"Vl6")
        rows = native(body)
        result = audit(body, rows)
        self.assertEqual((result["status"], result["reason"]), ("unqualified", "witness_limit"))
        self.assertTrue(result["truncated"])
        self.assertEqual((len(result["witnesses"]), result["match_count"]), (256, 257))
        self.withheld(audit(body + b"private-canary\n", rows), "unsupported_row")
        rows[-1]["age"] = "1234"
        self.withheld(audit(body, rows), "row_mismatch", "mismatch")

    def test_byte_line_bounds_and_invalid_native_source(self):
        for body, reason in (
            (None, "missing_response"), (b"", "missing_response"), (TABLE[:-1], "unterminated_line"),
            (TABLE.replace(b"\n", b"\r\r\n"), "unsupported_bytes"),
            (TABLE.replace(b"IPv6 Address", b"IPv6\tAddress"), "unsupported_header"),
            (TABLE.replace(b" STALE", b"\xc2\xa0STALE"), "unsupported_bytes"),
            (TABLE.replace(b" STALE", b"\x0bSTALE"), "unsupported_bytes"),
            (TABLE + b"\x1b[0m\n", "unsupported_bytes"), (b"IPv6 address\n", "unsupported_header"),
            (TABLE + b" " * 4097 + b"\n", "line_limit"),
            (TABLE + b"#" * (16 << 20), "response_limit"),
        ):
            self.withheld(audit(body, self.rows), reason)
        for rows in (None, 1, b"", {}, ""):
            self.withheld(audit(TABLE, rows), "invalid_rows")

    def test_saved_page_boundary_and_nonvisible_integrity_errors(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        folder = root / "source" / EDGE.name
        folder.mkdir(parents=True)
        body = HEADER + ONE + OTHER * 1023 + STATIC
        (folder / (KEY + ".txt")).write_bytes(body)
        out = root / "run"
        snapshot = run([replace(EDGE, datasets=(KEY,))], Files(folder.parent), out)
        rows = verify(out, expected=digest(encode(snapshot)))["devices"][0]["results"][0]["rows"]
        self.assertIsInstance(rows, PagedRows)
        report = audit(body, rows, "2001:db8:10::1", "Ethernet2")
        self.assertEqual(report["status"], "qualified")
        hit, = report["witnesses"]
        self.assertEqual((hit["row_number"], hit["line_number"]), (1025, 1026))
        files = sorted((out / "tables").glob("*.gz"))
        self.assertEqual(len(files), 2)
        files[-1].write_bytes(files[-1].read_bytes()[:-4])
        for raw in (body, b"unsupported\n"):
            with self.assertRaises(ValueError):
                audit(raw, rows)
