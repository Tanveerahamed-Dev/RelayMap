"""Adversarial reconciliation of saved NX-OS unicast route displays only."""

import json
import tempfile
import unittest
from copy import deepcopy
from itertools import repeat
from pathlib import Path
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.engine import Files, digest, encode, run, verify
from relaymap.inventory import Device
from relaymap.nxos_route_audit import audit_nxos_rib
from relaymap.pages import PAGE_ROWS, PagedRows


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
HEAD = b'IP Route Table for VRF "default"\n\n'
HEADER = b"198.51.100.0/24, ubest/mbest: 1/0\n"
PATH = b"    *via 192.0.2.8, Vlan28, [1/0], 1d21h, static\n"
OTHER = b"    *via 192.0.2.9, Vlan29, [1/0], 1d21h, static\n"
LOCAL = (
    b"203.0.113.129/32, ubest/mbest: 1/0, attached\n"
    b"    *via 203.0.113.129, Vlan40, [0/0], 3d04h, local\n"
)
ONE = HEAD + HEADER + PATH
MANY = HEAD + HEADER.replace(b"1/0", b"2/0") + PATH + OTHER + b"\n" + LOCAL


def parsed(body):
    return parse("cisco_nxos", "routes", body)


class NexusRouteAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.one = parsed(ONE)
        self.many = parsed(MANY)

    def held(self, report, reason=None, status="unqualified"):
        self.assertEqual(report["status"], status)
        if reason:
            self.assertEqual(report["reason"], reason)
        self.assertEqual(report["witnesses"], [])
        self.assertNotIn("192.0.2.", json.dumps(report))

    def test_verified_local_examples_including_ospf_and_static_without_port(self):
        for rel, count, prefixes in (
            ("forwarding/responses/distribution/routes.txt", 4, 3),
            ("lab/before/core-01/routes.txt", 2, 2),
            ("lab/after/core-01/routes.txt", 2, 2),
        ):
            with self.subTest(example=rel):
                body = (EXAMPLES / rel).read_bytes()
                rows = parsed(body)
                report = audit_nxos_rib(body, rows, indices=(1, count))
                self.assertEqual(report["status"], "qualified")
                self.assertEqual(report["raw_count"], count)
                self.assertEqual(report["parsed_count"], count)
                self.assertEqual(report["prefix_count"], prefixes)
                self.assertEqual(len(report["witnesses"]), 2)
                self.assertEqual(report, json.loads(json.dumps(report)))

    def test_active_header_and_individual_next_hop_physical_lines(self):
        for endings in (b"\n", b"\r\n", b"\r\r\n"):
            body = MANY.replace(b"\n", endings)
            report = audit_nxos_rib(body, iter(parsed(body)), indices=iter((3, 1, 1, 2)))
            self.assertEqual(report, {
                "status": "qualified", "reason": None, "raw_count": 3, "parsed_count": 3,
                "prefix_count": 2, "witnesses": [
                    {"row_number": 1, "prefix_line": 3, "nexthop_line": 4},
                    {"row_number": 2, "prefix_line": 3, "nexthop_line": 5},
                    {"row_number": 3, "prefix_line": 7, "nexthop_line": 8},
                ],
            })

    def test_complete_legend_allowed_but_never_rename_an_actual_scope(self):
        baseline = (EXAMPLES / "routing/responses/blue-gw/routes.BLUE.txt").read_bytes()
        self.held(audit_nxos_rib(baseline, parsed(baseline)), "unsupported_header")
        # Synthetic variant: only the ordinary default label is in this audit.
        body = baseline.replace(b'"BLUE"', b'"default"')
        result = audit_nxos_rib(body, parsed(body), indices=(1,))
        self.assertEqual(result["witnesses"], [{"row_number": 1, "prefix_line": 7, "nexthop_line": 8}])
        damaged = body.replace(b"denotes best mcast", b"unexpected")
        self.held(audit_nxos_rib(damaged, parsed(body)), "unsupported_legend")

    def test_same_legacy_rows_hide_missing_branch_or_ignored_trailing_token(self):
        for changed, reason, status in (
            (ONE.replace(b"mbest: 1/0", b"mbest: 2/0"), "declared_count_mismatch", "mismatch"),
            (ONE.replace(b"mbest: 1/0", b"mbest: 0/0"), "unsupported_best_counts", "unqualified"),
            (ONE + b"198.51.100.64/26, ubest/mbest: 1/0\n", "orphan_prefix", "mismatch"),
            (ONE.replace(b"static\n", b"static unsupported_tail\n"), "unsupported_line", "unqualified"),
        ):
            rows = parsed(changed)
            self.assertEqual(rows, self.one)
            self.held(audit_nxos_rib(changed, rows, indices=(1,)), reason, status)

    def test_total_native_count_does_not_mask_moved_path_across_sections(self):
        # One excess path in the first and one missing from the second.
        changed = MANY.replace(b"mbest: 1/0, attached", b"mbest: 2/0, attached").replace(
            b"mbest: 2/0\n", b"mbest: 1/0\n"
        )
        report = audit_nxos_rib(changed, self.many, indices=(1,))
        self.held(report, "declared_count_mismatch", "mismatch")
        self.assertEqual((report["raw_count"], report["parsed_count"], report["prefix_count"]), (3, 3, 2))
        early = ONE + b"203.0.113.0/24, ubest/mbest: 1/0\n" + LOCAL
        self.held(audit_nxos_rib(early, parsed(ONE + LOCAL)), "orphan_prefix", "mismatch")

    def test_table_order_and_every_native_column_are_exact(self):
        for key in self.one[0]:
            with self.subTest(column=key):
                rows = deepcopy(self.one)
                rows[0][key] += "x"
                self.held(audit_nxos_rib(ONE, rows, indices=(1,)), "row_mismatch", "mismatch")
        for altered in (list(reversed(self.many)), [*self.many[:2], self.many[1]],
                        [*self.many[:2], {**self.many[2], "extra": ""}]):
            self.held(audit_nxos_rib(MANY, altered, indices=(1,)), "row_mismatch", "mismatch")
        for altered in ([], self.many[:1], self.many + self.many[:1]):
            self.held(audit_nxos_rib(MANY, altered, indices=(1,)), "row_count_mismatch", "mismatch")

    def test_unknown_best_markers_vrf_transitions_and_extra_cells_withhold(self):
        self.held(audit_nxos_rib(HEAD, []), "no_data_rows")
        self.held(audit_nxos_rib(HEAD, self.one), "row_count_mismatch", "mismatch")
        for body in (
            HEAD + PATH, ONE + HEADER + OTHER, ONE + HEAD, ONE + b"unrelated_token\n",
            ONE.replace(b"mbest: 1/0", b"mbest: 1/1"),
            ONE.replace(b"*via", b"**via"), ONE.replace(b"*via", b"via"),
            ONE.replace(b"*via", b"* via"), ONE.replace(b"192.0.2.8", b"192.0.2.8%management"),
            ONE.replace(b"static", b"static, tag 20"), ONE.replace(b"static", b"static, intra"),
            ONE.replace(b"static", b"ospf-10"), ONE.replace(b"static", b"unknown"),
            ONE.replace(b"static", b"direct"), ONE.replace(b"Vlan28", b"Vlan28, Vlan29"),
            ONE.replace(b"Vlan28", b"Vlan28.extra"), ONE.replace(b"Vlan28", b"Null0"),
            ONE.replace(b"default", b"Default"), ONE.replace(b"default", b"BLUE"),
            ONE.replace(b"1d21h", b"1d24h"), ONE.replace(b"[1/0]", b"[256/0]"),
            ONE.replace(b"192.0.2.8", b"192.0.2.256"), ONE.replace(b"Vlan28", b"Vlan4095"),
            ONE.replace(b"198.51.100.0/24", b"198.51.100.1/24"), ONE.replace(b"/24", b"/33"),
        ):
            with self.subTest(body=body):
                self.held(audit_nxos_rib(body, self.one, indices=(1,)))

    def test_contradictory_attached_and_local_token_shapes(self):
        for body in (
            LOCAL.replace(b", attached", b""),
            LOCAL.replace(b"129/32", b"128/25"),
            LOCAL.replace(b"via 203.0.113.129", b"via 203.0.113.130"),
            LOCAL.replace(b"Vlan40, ", b""),
            LOCAL.replace(b"[0/0]", b"[1/0]"),
            LOCAL.replace(b"local", b"static"),
        ):
            changed = HEAD + body
            self.held(audit_nxos_rib(changed, parsed(changed), indices=(1,)))

    def test_framing_is_ascii_and_bounded(self):
        for body, reason in (
            (None, "missing_response"), (b"", "missing_response"), (bytearray(ONE), "missing_response"),
            (ONE[:-1], "unterminated_line"), (ONE + b" " * 4097 + b"\n", "line_limit"),
            (ONE + b"\r\r\r\n", "unsupported_bytes"), (ONE + b"\x00\n", "unsupported_bytes"),
            (ONE + b"\x1b[0m\n", "unsupported_bytes"), (ONE + b"\xc2\xa0\n", "unsupported_bytes"),
            (b"\n" * ((16 << 20) + 1), "response_limit"),
        ):
            self.held(audit_nxos_rib(body, self.one, indices=(1,)), reason)
        at_limit = ONE + b" " * 4096 + b"\r\r\n"
        self.assertEqual(audit_nxos_rib(at_limit, self.one)["status"], "qualified")

    def test_indices_bounded_and_later_integrity_problems_take_precedence(self):
        for invalid in (None, True, {}, "", b"", [0], [True], [-1], [1.0], [2], [1 << 30]):
            self.held(audit_nxos_rib(ONE, self.one, indices=invalid), "invalid_indices")
        for invalid in (None, "text", {}, b""):
            self.held(audit_nxos_rib(ONE, invalid), "invalid_rows")
        self.held(audit_nxos_rib(ONE, self.one, indices=repeat(1)), "index_limit")
        self.held(audit_nxos_rib(ONE + b"bad\n", self.one, indices=repeat(1)), "unsupported_line")
        self.held(audit_nxos_rib(MANY, self.one, indices=repeat(1)), "row_count_mismatch", "mismatch")
        self.held(audit_nxos_rib(ONE, repeat({})), "row_limit")
        self.assertEqual(audit_nxos_rib(ONE, self.one, indices=[1] * 256)["status"], "qualified")

    def test_paged_rows_and_hidden_drift_past_first_window(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        src, saved = folder / "input", folder / "saved"
        (src / "core").mkdir(parents=True)
        raw = bytearray(HEAD)
        for i in range(PAGE_ROWS + 1):
            ip = f"198.18.{i // 256}.{i % 256}"
            raw.extend((f"{ip}/32, ubest/mbest: 1/0, attached\n"
                        f"    *via {ip}, Vlan20, [0/0], 1d21h, local\n").encode("ascii"))
        body = bytes(raw)
        (src / "core/routes.txt").write_bytes(body)
        snap = run([Device("core", "192.0.2.100", "cisco_nxos", ("routes",))], Files(src), saved)
        verified = verify(saved, expected=digest(encode(snap)))
        table = verified["devices"][0]["results"][0]
        self.assertEqual(table["sha256"], digest(body))
        rows = table["rows"]
        self.assertIsInstance(rows, PagedRows)
        report = audit_nxos_rib(body, rows, indices=(1, PAGE_ROWS + 1))
        self.assertEqual(report["witnesses"][-1], {
            "row_number": PAGE_ROWS + 1, "prefix_line": PAGE_ROWS * 2 + 3, "nexthop_line": PAGE_ROWS * 2 + 4,
        })
        damaged = body[:-len(b"local\n")] + b"local extra\n"
        self.held(audit_nxos_rib(damaged, rows, indices=(1,)), "unsupported_line")
        self.held(audit_nxos_rib(body, (r if i < PAGE_ROWS else {**r, "tag": "late"}
                                           for i, r in enumerate(rows)), indices=(1,)), "row_mismatch", "mismatch")

    def test_paged_integrity_failure_is_not_a_layout_refusal(self):
        def failed():
            yield self.one[0]
            raise ValueError("table page digest mismatch")

        for body in (ONE, ONE + b"malformed\n", b"wrong first line\n"):
            with self.assertRaisesRegex(ValueError, "table page digest mismatch"):
                audit_nxos_rib(body, failed(), indices=(1,))


if __name__ == "__main__":
    unittest.main()
