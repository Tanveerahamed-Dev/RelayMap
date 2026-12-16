"""Strict saved Nexus ARP/FDB evidence on documentation-address examples."""

import copy
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.engine import Files, digest, encode, run, verify
from relaymap.nxos_endpoint_audit import audit_nxos_endpoint, nxos_endpoint_selector
from relaymap.pages import PagedRows
from tests.test_forwarding import NEXUS


IP = "192.0.2.14"
TARGET = "02:00:00:00:00:14"
ARP = (
    b"IP ARP Table for context default\n"
    b"Total number of entries: 1\n"
    b"Address         Age       MAC Address     Interface\n"
)
HOST = b"192.0.2.14      00:01:11  0200.0000.0014  Vlan100\n"
NEIGHBOR = b"192.0.2.10      00:02:22  0200.0000.0010  Vlan200\n"
MAC = (
    b"   VLAN  MAC Address       Type       age    Secure  NTFY  Ports\n"
    b"---------+-----------------+--------+---------+------+----+------------------\n"
)
LEARNED = b"*  100   0200.0000.0014   dynamic    0      F       F     Eth1/14\n"
BUNDLE = b"*  200   0200.0000.0014   dynamic    300    F       F     Po2\n"
GATEWAY = b"G  -     0200.0000.00ab   static     -      F       F     sup-eth1(R)\n"
STATIC = b"*  100   0200.0000.0014   static     -      F       F     Drop\n"
A = ARP + HOST
M = MAC + LEARNED


def parsed(key, body):
    return parse("cisco_nxos", key, body)


def check(arp=A, mac=M, *, arp_rows=None, mac_rows=None, address=IP, vlan=100, vrf="default"):
    return audit_nxos_endpoint(
        arp, mac, parsed("arp", arp) if arp_rows is None else arp_rows,
        parsed("mac", mac) if mac_rows is None else mac_rows,
        address=address, vlan=vlan, vrf=vrf,
    )


class NexusEndpointAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.arp, self.mac = parsed("arp", A), parsed("mac", M)

    def held(self, result, reason, status="unqualified"):
        self.assertEqual((result["status"], result["reason"]), (status, reason))
        self.assertIsNone(result["candidate"])
        self.assertIsNone(result["mac"]["vrf"])
        self.assertNotIn("private-canary", json.dumps(result))

    def test_context_is_from_arp_only_literal_svi_and_vlan_isolate_one_dynamic_label(self):
        arp = ARP.replace(b"entries: 1", b"entries: 2") + NEIGHBOR + b"\n" + HOST
        mac = MAC + GATEWAY + BUNDLE + b"\n" + LEARNED
        for ending in (b"\n", b"\r\n", b"\r\r\n"):
            result = check(arp.replace(b"\n", ending), mac.replace(b"\n", ending))
            self.assertEqual(result["status"], "qualified")
            self.assertEqual(result["candidate"], {"mac": TARGET, "port": "Eth1/14"})
            self.assertEqual(result, json.loads(json.dumps(result)))
            self.assertEqual(result["arp"]["vrf"], "default")
            self.assertIsNone(result["mac"]["vrf"])
            self.assertEqual(result["arp"]["declared_count"], 2)
            for key, count in (("arp", 2), ("mac", 3)):
                table = result[key]
                self.assertEqual(table["raw_count"], count)
                self.assertEqual(table["parsed_count"], count)
                self.assertEqual(table["match_count"], 1)
                self.assertEqual(table["status"], "qualified")
            self.assertEqual(result["arp"]["witnesses"], [{
                "address": IP, "age": "00:01:11", "mac": TARGET, "interface": "Vlan100",
                "row_number": 2, "line_number": 6, "reason": None,
            }])
            self.assertEqual(result["mac"]["witnesses"], [{
                "mac": TARGET, "port": "Eth1/14", "vlan": 100, "type": "dynamic",
                "age": "0", "marker": "*", "row_number": 3, "line_number": 6, "reason": None,
            }])

    def test_named_arp_variant_flags_header_and_nonselected_routed_interface(self):
        arp = (
            b"Flags: D - Static Adjacencies attached to down interface\n"
            + ARP.replace(b"default", b"LAB:Blue").replace(b"entries: 1", b"entries: 2")
                 .replace(b"Interface\n", b"Interface Flags\n")
            + NEIGHBOR.replace(b"Vlan200", b"Ethernet1/2.20") + HOST
        )
        for port in (b"Eth100/1/20", b"Po2"):
            result = check(arp, M.replace(b"Eth1/14", port), vrf="LAB:Blue")
            self.assertEqual(result["candidate"], {"mac": TARGET, "port": port.decode()})
            self.assertEqual(result["arp"]["vrf"], "LAB:Blue")
            self.assertEqual(result["arp"]["witnesses"][0]["line_number"], 6)
        for requested in ("default", "LAB:blue", "other"):
            self.held(check(arp, vrf=requested), "arp_scope_mismatch")
        self.held(check(arp.replace(b"attached", b"unrelated")), "arp_unsupported_legend")

    def test_no_default_or_affinity_is_inferred_from_unlabelled_all_contexts(self):
        for body, reason in (
            (A.replace(b"context default", b"all contexts"), "unlabelled_scope"),
            (A.replace(b"IP ARP Table for context default\n", b""), "unsupported_header"),
            (A.replace(b"context default", b"context all"), "unsupported_header"),
            (A.replace(b"context default", b'context "default"'), "unsupported_header"),
        ):
            self.assertEqual(parsed("arp", body), self.arp)
            result = check(body)
            self.held(result, "arp_" + reason)
            self.assertIsNone(result["arp"]["vrf"])
            self.assertIsNone(result["mac"]["match_count"])
            self.assertEqual(result["mac"]["reason"], "arp_match_required")

    def test_incomplete_count_convention_is_never_guessed_even_for_another_address(self):
        for old in (NEIGHBOR, HOST):
            other = old.replace(old.split()[2], b"INCOMPLETE")
            for count in (1, 2):
                body = ARP.replace(b"entries: 1", f"entries: {count}".encode()) + HOST + other
                # Standalone native rows allow exercising both hypothetical
                # conventions; catalog refuses a count mismatch before audit.
                rows = parsed("arp", ARP.replace(b"entries: 1", b"entries: 2") + HOST + other)
                result = check(body, arp_rows=rows)
                self.held(result, "arp_incomplete_count_semantics")
                self.assertEqual(result["arp"]["declared_count"], count)
                self.assertEqual(result["arp"]["raw_count"], 2)
                self.assertEqual(result["arp"]["incomplete_count"], 1)
        for declared in (0, 2):
            self.held(check(A.replace(b"entries: 1", f"entries: {declared}".encode()),
                            arp_rows=self.arp), "arp_declared_count_mismatch")
        self.held(check(A.replace(b"entries: 1", b"entries: 01"), arp_rows=self.arp),
                  "arp_unsupported_count")

    def test_hidden_flags_remote_peer_and_extra_unparsed_words_cannot_gain_trust(self):
        for body in (A[:-1] + b" *\n", A[:-1] + b" CP\n", A[:-1] + b" private-canary\n"):
            self.assertEqual(parsed("arp", body), self.arp)
            self.held(check(body), "arp_unsupported_row")
        for body in (
            M.replace(b"* ", b"+ "), M.replace(b"* ", b"C "), M.replace(b"* ", b"  "),
            M[:-1] + b" Eth1/15\n", M[:-1] + b" private-canary\n", M + b"-- unsupported\n",
        ):
            self.assertEqual(parsed("mac", body), self.mac)
            self.held(check(A, body), "mac_unsupported_row")
        for port in (b"Eth1/14,Eth1/15", b"nve1(192.0.2.1)", b"sup-eth1(R)", b"CPU", b"Drop",
                     b"Eth1/", b"Po0", b"Vlan100"):
            self.held(check(A, M.replace(b"Eth1/14", port)), "mac_unsupported_row")
        for flag in (b"T       F", b"F       T"):
            self.held(check(A, M.replace(b"F       F", flag)), "mac_unsupported_row")

    def test_duplicate_context_local_bindings_and_multiple_mac_paths_are_not_collapsed(self):
        for extra in (HOST, HOST.replace(b"0014", b"0015"), HOST.replace(b"Vlan100", b"Vlan200")):
            table = A.replace(b"entries: 1", b"entries: 2") + extra
            result = check(table)
            self.held(result, "arp_multiple_matches")
            self.assertEqual(result["arp"]["match_count"], 2)
        for extra in (LEARNED, LEARNED.replace(b"Eth1/14", b"Po2"), STATIC,
                      GATEWAY.replace(b"00ab", b"0014")):
            result = check(A, M + extra)
            self.held(result, "mac_multiple_matches")
            self.assertEqual(result["mac"]["match_count"], 2)
        self.held(check(A.replace(b"00:01:11", b"-")), "arp_not_dynamic")
        self.held(check(A.replace(b"Vlan100", b"Ethernet1/2")), "arp_interface_or_vlan_mismatch")
        self.held(check(A, MAC + STATIC), "mac_not_dynamic")
        self.held(check(A, MAC + GATEWAY.replace(b"00ab", b"0014")), "mac_gateway_mac")

    def test_only_supported_displays_can_report_no_captured_match(self):
        self.held(check(ARP + NEIGHBOR), "arp_no_captured_match")
        self.held(check(A, MAC + BUNDLE), "mac_no_captured_match")
        self.held(check(ARP.replace(b"entries: 1", b"entries: 0"), arp_rows=[]), "arp_no_data_rows")
        self.held(check(A, MAC, mac_rows=[]), "mac_no_data_rows")
        self.held(check(A, M + b"private-canary\n"), "mac_unsupported_row")
        self.held(check(A, M + b"private-canary\n", address="192.0.2.88"), "mac_unsupported_row")
        self.held(check(A + A, arp_rows=self.arp), "arp_unsupported_row")
        self.held(check(A, M + M, mac_rows=self.mac), "mac_unsupported_row")

    def test_all_native_fields_and_counts_must_reconcile_even_outside_the_selection(self):
        first = A.replace(b"entries: 1", b"entries: 2") + NEIGHBOR
        second = M + BUNDLE
        for key, body in (("arp", first), ("mac", second)):
            expected = parsed(key, body)
            for field in (*expected[-1], "extra"):
                rows = copy.deepcopy(expected)
                rows[-1][field] = "private-canary"
                result = check(first, second, **{key + "_rows": iter(rows)})
                self.held(result, key + "_row_mismatch", "mismatch")
                self.assertEqual(result[key]["witnesses"], [])
            self.held(check(first, second, **{key + "_rows": reversed(expected)}),
                      key + "_row_mismatch", "mismatch")
            for rows in (expected[:-1], expected * 2):
                self.held(check(first, second, **{key + "_rows": rows}),
                          key + "_row_count_mismatch", "mismatch")

    def test_unsupported_ages_addresses_or_missing_terminator_hold(self):
        for before, after in (
            (b"00:01:11", b"00:60:00"), (b"00:01:11", b"malformed"),
            (b"Vlan100", b"Vlan4095"), (b"Vlan100", b"Vlan0100"), (b"0200.", b"0300."),
            (b"192.0.2.14", b"224.0.0.1"), (b"192.0.2.14", b"192.0.2.333"),
        ):
            self.held(check(A.replace(before, after), arp_rows=self.arp), "arp_unsupported_row")
        for before, after in (
            (b"dynamic", b"unknown"), (b"dynamic    0", b"dynamic    -"),
            (b"0200.", b"0300."), (b"0200.0000.0014", b"0000.0000.0000"),
            (b"100 ", b"4095 "),
        ):
            self.held(check(A, M.replace(before, after), mac_rows=self.mac), "mac_unsupported_row")
        for faulty, expected in (
            (M[:-2], "unterminated_line"), (M + b"\v\n", "unsupported_bytes"),
            (M + b" " * 4097 + b"\n", "line_limit"),
            (M + b" " * (16 << 20), "response_limit"),
            (M.replace(b"-----+", b"---+", 1), "unsupported_header"),
            (b"Legend:\nprivate-canary\n" + M, "unsupported_legend"),
        ):
            self.held(check(A, faulty, mac_rows=self.mac), "mac_" + expected)
        self.held(check(A[:-2], arp_rows=self.arp), "arp_unterminated_line")

    def test_witness_cap_and_late_conflict_or_raw_error(self):
        mac = MAC + LEARNED * 256 + STATIC
        result = check(A, mac)
        self.held(result, "mac_witness_limit")
        self.assertEqual(result["mac"]["match_count"], 257)
        self.assertEqual(len(result["mac"]["witnesses"]), 256)
        self.assertTrue(result["mac"]["truncated"])
        self.held(check(A, mac + b"private-canary\n"), "mac_unsupported_row")
        rows = parsed("mac", mac)
        rows[-1]["ports"] = "Eth1/14"
        self.held(check(A, mac, mac_rows=rows), "mac_row_mismatch", "mismatch")
        arp = ARP.replace(b"entries: 1", b"entries: 257") + HOST * 257
        self.held(check(arp), "arp_witness_limit")

    def test_selectors_and_native_source_types_are_strict(self):
        self.assertEqual(nxos_endpoint_selector(IP, 100, "LAB:blue"), (IP, 100, "LAB:blue"))
        for value in ("0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "::1", 10):
            with self.assertRaises(ValueError):
                check(address=value)
        for value in (1.0, True, 0, -1, "100", 4095):
            with self.assertRaises(ValueError):
                check(vlan=value)
        for value in (None, "", "all", "ALL", "default ", "@unnamed", "*", "a" * 65):
            with self.assertRaises(ValueError):
                check(vrf=value)
        for invalid in (None, {}, b"", "x", 1):
            result = audit_nxos_endpoint(A, M, invalid, self.mac, address=IP, vlan=100, vrf="default")
            self.held(result, "arp_invalid_rows")

    def test_real_compressed_pages_are_drained_even_after_a_bad_arp_header(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = root / "source" / NEXUS.name
        source.mkdir(parents=True)
        large = MAC + BUNDLE * 1024 + LEARNED
        (source / "arp.txt").write_bytes(A)
        (source / "mac.txt").write_bytes(large)
        out = root / "saved"
        saved = run([replace(NEXUS, datasets=("arp", "mac"))], Files(source.parent), out)
        source = verify(out, expected=digest(encode(saved)))
        rows = {r["dataset"]: r["rows"] for r in source["devices"][0]["results"]}
        self.assertIsInstance(rows["mac"], PagedRows)
        result = check(A, large, arp_rows=rows["arp"], mac_rows=rows["mac"])
        self.assertEqual(result["status"], "qualified")
        witness, = result["mac"]["witnesses"]
        self.assertEqual((witness["row_number"], witness["line_number"]), (1025, 1027))
        pages = sorted((out / "tables").glob("*.gz"))
        self.assertEqual(len(pages), 2)
        pages[-1].write_bytes(pages[-1].read_bytes()[:-4])
        for arp, mac in ((A, large), (b"opaque\n", large), (A, b"invalid\n")):
            with self.assertRaises(ValueError):
                check(arp, mac, arp_rows=rows["arp"], mac_rows=rows["mac"])
