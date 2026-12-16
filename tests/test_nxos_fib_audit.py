"""Offline reconciler for saved FIB paths and literal forwarding markers."""

import copy
import json
import tempfile
import unittest
from dataclasses import replace
from itertools import repeat
from pathlib import Path
from unittest.mock import patch

from relaymap import forwarding_tables as tables
from relaymap.catalog import parse
from relaymap.engine import Files, digest, encode, run, verify
from relaymap.nxos_fib_audit import audit_nxos_fib
from relaymap.pages import PagedRows
from tests.test_forwarding import NEXUS, page_data, raw
from tests.test_forwarding_path_evidence import ATTACHED, FIB, PATH


ONE = (FIB + PATH).encode()
MANY = raw(NEXUS, tables.FIB)


def parsed(body):
    return parse(tables.NX, tables.FIB, body)


def receipt(body):
    return tables.proof(tables.NX, tables.FIB, body, True)


class NexusFibAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.one, self.many = parsed(ONE), parsed(MANY)
        self.proof = receipt(ONE)

    def held(self, report, reason, status="unqualified"):
        self.assertEqual((report["status"], report["reason"]), (status, reason))
        self.assertEqual(report["witnesses"], [])
        self.assertNotIn("192.0.2.", json.dumps(report))
        self.assertNotIn("Vlan", json.dumps(report))

    def test_individual_paths_blank_lines_literal_marker_and_line_endings(self):
        for endings in (b"\n", b"\r\n", b"\r\r\n"):
            body = MANY.replace(b"\n", endings)
            proof = receipt(body)
            result = audit_nxos_fib(body, iter(parsed(body)), proof, indices=iter((4, 1, 1, 3, 2)))
            self.assertEqual(result, {
                "status": "qualified", "reason": None, "raw_count": 4,
                "parsed_count": 4, "path_count": 5, "witnesses": [
                    {"row_number": row, "prefix_line": prefix, "nexthop_line": line,
                     "path_position": position, "marked": marked}
                    for row, prefix, line, position, marked in (
                        (1, 6, 6, 1, False), (2, 7, 7, 1, False), (2, 7, 8, 2, False),
                        (3, 9, 9, 1, False), (4, 10, 10, 1, True),
                    )
                ],
            })
            self.assertEqual(result, json.loads(json.dumps(result)))

    def test_single_labelled_scope_and_literal_actions(self):
        for line in (
            ATTACHED, PATH.replace("          Vlan10", "\tEth1/2"),
            "198.51.100.23/32 Receive Ethernet1/20\n", "0.0.0.0/0 Drop Null0\n",
            "*198.51.100.0/24 192.0.2.2 Vlan10\n\n\t 192.0.2.3 Vlan20\n",
        ):
            with self.subTest(line=line):
                body = (FIB + line).encode()
                result = audit_nxos_fib(body, parsed(body), receipt(body), indices=[1])
                self.assertEqual(result["status"], "qualified")
                if line.startswith("*"):
                    self.assertEqual([w["marked"] for w in result["witnesses"]], [True, True])
                    self.assertEqual(result["witnesses"][-1]["nexthop_line"], 8)

    def test_clipped_name_has_same_native_rows_and_proof_as_a_different_port(self):
        clipped, shorter = ONE[:-2], ONE.replace(b"Vlan10", b"Vlan1")
        self.assertEqual(clipped + b"\n", shorter)
        self.assertEqual(parsed(clipped), parsed(shorter))
        self.assertEqual(receipt(clipped), receipt(shorter))
        for body in (clipped, clipped + b"\r", ONE[:-1]):
            self.held(audit_nxos_fib(body, parsed(shorter), self.proof), "unterminated_line")
        result = audit_nxos_fib(shorter, parsed(shorter), self.proof)
        self.assertEqual(result["status"], "qualified")
        self.held(audit_nxos_fib(shorter, self.one, self.proof), "row_mismatch", "mismatch")

    def test_earlier_parsed_layout_is_not_a_raw_scope_guarantee(self):
        for body, reason in (
            (ONE.replace(b" Vlan", "\u00a0Vlan".encode()), "unsupported_bytes"),
            (ONE.replace(b"\n\n", "\n\u2028".encode()), "unsupported_bytes"),
            (ONE.replace(b"Labels", b"Labels | Partial Install"), "unsupported_columns"),
            (ONE.replace(b"---+", b"-+", 1), "unsupported_rule"),
        ):
            with self.subTest(reason=reason):
                self.assertEqual(parsed(body), self.one)
                self.assertEqual(receipt(body), self.proof)
                self.held(audit_nxos_fib(body, self.one, self.proof), reason)

    def test_unsupported_scope_or_extra_printed_path_is_not_ignored(self):
        for body, reason in (
            (FIB.encode(), "no_data_rows"),
            (ONE.replace(b"default/base", b"BLUE/base"), "unsupported_header"),
            (ONE.replace(b"Prefix", b"X"), "unsupported_columns"),
            (ONE + ONE, "unsupported_line"),
            (ONE + b"192.0.2.0/24\n", "unsupported_line"),
            (ONE + b"Opaque trailing text\n", "unsupported_line"),
            (ONE + PATH.encode(), "duplicate_prefix"),
            (FIB.encode() + b"\t192.0.2.2 Vlan10\n", "orphan_continuation"),
            (ONE + b"  Receive Vlan10\n", "mixed_paths"),
            ((FIB + ATTACHED + "  192.0.2.3 Vlan10\n").encode(), "mixed_paths"),
            (ONE.replace(b"100.0/", b"100.1/"), "invalid_prefix"),
            (ONE.replace(b"/24", b"/33"), "invalid_prefix"),
            (ONE.replace(b"/24", b"/08"), "invalid_prefix"),
            (ONE.replace(b"/24", b"/00").replace(b"198.51.100.0", b"0.0.0.0"), "invalid_prefix"),
            (ONE.replace(b"Vlan10", b"Vlan10 dummy"), "unsupported_path"),
            (ONE.replace(b"192.0.2.2", b"192.0.2.300"), "unsupported_path"),
            (ONE.replace(b"192.0.2.2", b"Receive"), "unsupported_receive"),
            (ONE.replace(b"192.0.2.2", b"Drop"), "unsupported_discard"),
        ):
            with self.subTest(reason=reason, suffix=body[-45:]):
                rows = [] if reason == "no_data_rows" else self.one
                self.held(audit_nxos_fib(body, rows, self.proof), reason)

    def test_unsupported_interface_or_next_hop_literal(self):
        for port in (b"Vlan", b"Vlan0", b"Vlan4095", b"vlan10", b"Null0", b"Eth1", b""):
            self.held(audit_nxos_fib(ONE.replace(b"Vlan10", port), self.one, self.proof),
                      "unsupported_interface")
        for hop in (b"0.0.0.0", b"224.0.0.1", b"255.255.255.255"):
            self.held(audit_nxos_fib(ONE.replace(b"192.0.2.2", hop), self.one, self.proof),
                      "invalid_next_hop")

    def test_every_native_field_and_every_continuation_must_match_in_order(self):
        for field, value in (
            ("ip_address", "0.0.0.0"), ("prefix_length", 24), ("extra", None),
            ("nexthop", ["192.0.2.3", "192.0.2.2"]), ("interface", ["Vlan30", "Vlan20"]),
            ("interface", ["Vlan20"]), ("interface", ("Vlan20", "Vlan30")),
        ):
            with self.subTest(field=field):
                rows = copy.deepcopy(self.many)
                rows[1][field] = value
                self.held(audit_nxos_fib(MANY, rows, receipt(MANY), indices=[1]),
                          "row_mismatch", "mismatch")
        for index in (1, -1):
            rows = copy.deepcopy(self.many)
            rows[index]["nexthop"].append("192.0.2.55")
            rows[index]["interface"].append("Vlan55")
            self.held(audit_nxos_fib(MANY, rows, receipt(MANY)), "row_mismatch", "mismatch")
        self.held(audit_nxos_fib(MANY, reversed(self.many), receipt(MANY)),
                  "row_mismatch", "mismatch")
        for rows in (self.many[1:], self.many + self.one):
            self.held(audit_nxos_fib(MANY, rows, receipt(MANY)), "row_count_mismatch", "mismatch")

    def test_exact_proof_and_last_marker_are_checked_even_for_the_first_row(self):
        for proof in (
            None, {}, dict(self.proof, scope="unlabelled"), dict(self.proof, prefix_lines=True),
            dict(self.proof, prefix_lines=1.0), dict(self.proof, declared=1),
            dict(self.proof, starred=""), dict(self.proof, starred="gA=="),
            dict(self.proof, starred="AAA="), dict(self.proof, extra=None),
        ):
            self.held(audit_nxos_fib(ONE, self.one, proof), "proof_mismatch", "mismatch")
        unmarked = MANY.replace(b"*", b"")
        self.assertEqual(parsed(unmarked), self.many)
        self.held(audit_nxos_fib(unmarked, self.many, receipt(MANY), indices=[1]),
                  "proof_mismatch", "mismatch")

    def test_witness_budget_limits_paths_not_integrity(self):
        secondary = b"  192.0.2.3 Vlan30\n"
        body = ONE + secondary * 255
        result = audit_nxos_fib(body, parsed(body), receipt(body), indices=(1,))
        self.assertEqual((result["status"], len(result["witnesses"])), ("qualified", 256))
        body += secondary
        rows = parsed(body)
        self.held(audit_nxos_fib(body, rows, receipt(body), indices=(1,)), "witness_limit")
        self.held(audit_nxos_fib(body + b"bad\n", rows, receipt(body), indices=repeat(1)),
                  "unsupported_line")
        rows[0]["interface"][-1] = "Vlan20"
        self.held(audit_nxos_fib(body, rows, receipt(body), indices=(1,)),
                  "row_mismatch", "mismatch")
        self.held(audit_nxos_fib(ONE, self.one, self.proof, indices=repeat(1)), "index_limit")
        for indices in (None, {}, "1", b"\x01", (0,), (-1,), (True,), (1.0,), [2]):
            self.held(audit_nxos_fib(ONE, self.one, self.proof, indices=indices), "invalid_indices")

    def test_framing_bounds_and_missing_data_do_not_produce_success(self):
        for body, reason in (
            (b"", "missing_response"), (ONE.decode(), "missing_response"),
            (ONE + b" " * 4097 + b"\n", "line_limit"),
            (ONE + b"\n" * (16 << 20), "response_limit"),
            (ONE + b"\r\r\r\n", "unsupported_bytes"),
            (ONE + b"\x1b[2K\n", "unsupported_bytes"),
            (ONE + b"\v\n", "unsupported_bytes"),
        ):
            self.held(audit_nxos_fib(body, self.one, self.proof), reason)
        for rows in (None, 1, "text", b"bytes", {}):
            self.held(audit_nxos_fib(ONE, rows, self.proof), "invalid_rows")

    def test_whole_verified_paged_result_and_late_storage_failure(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = root / "input" / NEXUS.name
        source.mkdir(parents=True)
        body = page_data()
        (source / "fib.txt").write_bytes(body)
        out = root / "saved"
        snap = run([replace(NEXUS, datasets=(tables.FIB,))], Files(source.parent), out)
        saved = verify(out, expected=digest(encode(snap)))
        table = saved["devices"][0]["results"][0]
        rows, proof = table["rows"], table["forwarding_proof"]
        self.assertIsInstance(rows, PagedRows)
        selected = (1, 4, 512, 1023, 1024, 1200)
        result = audit_nxos_fib(body, rows, proof, indices=selected)
        self.assertEqual((result["status"], result["path_count"]), ("qualified", 1200))
        self.assertEqual(
            [(w["row_number"], w["prefix_line"], w["marked"]) for w in result["witnesses"]],
            [(i, i + 5, i in (4, 512, 1024, 1200)) for i in selected],
        )
        self.held(audit_nxos_fib(body.replace(b"*198.19.0.200", b"198.19.0.200"), rows, proof,
                                 indices=[1]), "proof_mismatch", "mismatch")
        pages = sorted((out / "tables").glob("*.gz"))
        self.assertEqual(len(pages), 2)
        pages[-1].write_bytes(pages[-1].read_bytes()[:-4])
        for supplied in (body, b"unknown\n"):
            with self.assertRaises(ValueError):
                audit_nxos_fib(supplied, rows, proof, indices=[1])
