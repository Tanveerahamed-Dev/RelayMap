"""Fabricated, offline Nexus summary rows plus both native-array edge cases."""

import json
import unittest
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.nxos_bundle_audit import (
    audit_nxos_bundle, nxos_bundle_selector, nxos_port_channel_pair,
)


def header(*, extended=False):
    # Use documented field tokens with independently selected spacing.
    labels = {
        "D": "Down", "P": "Up in port-channel (members)", "I": "Individual",
        "H": "Hot-standby (LACP only)", "s": "Suspended", "r": "Module-removed",
        "S": "Switched", "R": "Routed", "U": "Up (port-channel)", "M": "Not in use. Min-links not met",
        "b": "BFD Session Wait", "p": "Up in delay-lacp mode (member)",
    }
    markers = ("DP", "IH", "sr", "b", "SR", "U", "p", "M") if extended else ("DP", "IH", "sr", "SR", "U", "M")
    flags = ["   ".join(f"{code} - {labels[code]}" for code in keys) for keys in markers]
    title = ("-" * 80, "Group Port-       Type     Protocol  Member Ports", "      Channel", "-" * 80)
    return ("Flags: " + "\n  ".join(flags) + "\n" + "\n".join(title) + "\n").encode()


def group(number=12, *, state="SU", protocol="LACP", count=2, start=1, columns=3):
    label = f"Po{number}({state})"
    title = f"{number:<6}{label:<12}{'Eth':<9}{protocol:<10}"
    if protocol == "NONE":
        return (title + "--\n").encode()
    flag = "D" if state == "SD" else "P"
    ports = [f"Eth1/{n}({flag})" for n in range(start, start + count)]
    rows = ["   ".join(ports[i:i + columns]) for i in range(0, len(ports), columns)]
    return (title + ("\n" + " " * 37).join(rows) + "\n").encode()


def native(body):
    return parse("cisco_nxos", "bundles", body)


def check(body, *, bundle="Po12", rows=None):
    return audit_nxos_bundle(body, native(body) if rows is None else rows, bundle=bundle)


_SINGLE = header() + group()
_MIXED = (header() + group(7, state="RU", start=9) + group(9, state="SD", count=1, start=44) +
          group(10, state="SD", protocol="NONE") + b"\n" + group(count=4) +
          group(13, state="SD", protocol="NONE"))


class NxosBundleAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))

    def held(self, out, reason=None, status="unqualified"):
        self.assertEqual(out["status"], status, out)
        self.assertIsNone(out["witness"])
        self.assertTrue(out["reason"])
        if reason:
            self.assertEqual(out["reason"], reason)
        self.assertNotIn("private-canary", json.dumps(out))

    def test_exact_member_lines_and_null_unprinted_totals_in_mixed_table(self):
        for ending in (b"\n", b"\r\n", b"\r\r\n"):
            body = _MIXED.replace(b"\n", ending)
            rows = native(body)
            self.assertEqual(rows[2]["member_interface"], ["--"])
            self.assertEqual(rows[2]["member_interface_status"], [])
            out = check(body, rows=iter(rows))
            self.assertEqual(out, {
                "status": "qualified", "reason": None, "reason_line": None,
                "declared_groups": None, "declared_aggregators": None, "groups_line": None, "aggregators_line": None,
                "raw_count": 5, "parsed_count": 5, "match_count": 1,
                "witness": {
                    "row_number": 4, "line_number": 15, "group": 12, "bundle_type": "Eth", "bundle_name": "Po12",
                    "bundle_status": "SU", "bundle_protocol": "LACP",
                    "members": [
                        {"position": i, "interface": f"Eth1/{i}", "status": "P", "line_number": 15 if i <= 3 else 16}
                        for i in range(1, 5)
                    ],
                },
            })
            self.assertEqual(out, json.loads(json.dumps(out)))
        for other in ("Po7", "Po9", "Po10", "Po13"):
            self.held(check(_MIXED, bundle=other), "selected_bundle_not_eligible")
        self.held(check(_MIXED, bundle="Po1"), "no_captured_match")

    def test_extended_flag_legend_and_every_member_ordinal_in_supported_alignment(self):
        for columns in (2, 3, 4):
            for count in range(1, 17):
                body = header(extended=True) + group(count=count, columns=columns)
                rows = native(body)
                out = check(body, rows=iter(rows))
                self.assertEqual(out["status"], "qualified")
                members = out["witness"]["members"]
                self.assertEqual([p["interface"] for p in members], rows[0]["member_interface"])
                self.assertEqual([p["status"] for p in members], rows[0]["member_interface_status"])
                self.assertEqual([p["line_number"] for p in members], [13 + n // columns for n in range(count)])

    def test_raw_group_type_and_trailer_erased_by_native_projection_never_qualify(self):
        for changed, reason in (
            (_MIXED.replace(b"7     Po7", b"8     Po7"), "group_label_mismatch"),
            (_MIXED.replace(b"Eth      LACP", b"Fiber    LACP", 1), "unsupported_bundle_type"),
            (_MIXED.replace(b"Eth1/44(D)", b"Eth1/44(D) private-canary"), "unsupported_member"),
            (_MIXED + b"  private-canary\n", "unsupported_continuation"),
            (_MIXED[:-1], "unterminated_line"),
        ):
            self.assertNotEqual(changed, _MIXED)
            self.assertEqual(native(changed), native(_MIXED))
            self.held(check(changed), reason)
        four = header() + group(count=4, columns=4)
        for extra in (b" Eth1/5(s)\n", b" Eth1/5(P)\n"):
            five = four[:-1] + extra
            self.assertEqual(native(five), native(four))
            self.held(check(five), "member_columns")

    def test_down_placeholder_has_distinct_arrays_and_is_not_a_claim_about_absent_members(self):
        rows = native(_MIXED)
        for key, value in (("member_interface", []), ("member_interface_status", ["D"]),
                           ("member_interface_status", [""]), ("member_interface", ["Eth1/70"])):
            changed = rows[:-1] + [{**rows[-1], key: value}]
            out = check(_MIXED, rows=changed)
            self.held(out, "row_mismatch", "mismatch")
            self.assertEqual(out["reason_line"], 17)
        for changed in (_MIXED.replace(b"NONE      --", b"NONE      Eth1/32(D)"),
                        _MIXED.replace(b"NONE      --", b"LACP      --"),
                        _MIXED.replace(b"NONE      --", b"NONE      -- hidden")):
            self.held(check(changed, rows=rows))

    def test_unsafe_states_unknown_protocols_and_ambiguous_group_tokens(self):
        for before, after in (
            (b"Po12(SU)", b"Po12(SD)"), (b"Po12(SU)", b"Po12(SA)"), (b"Po12(SU)", b"Po12(sU)"),
            (b"LACP", b"NONE"), (b"LACP", b"PAgP"), (b"Eth1/1(P)", b"Eth1/1(s)"),
            (b"Eth1/1(P)", b"Eth1/1(H)"), (b"Eth1/1(P)", b"Eth1/1(p)"), (b"Eth1/1(P)", b"Eth1/1(D)"),
            (b"Eth1/1(P)", b"Eth01/1(P)"), (b"Eth1/1(P)", b"Eth1/1/1(P)"),
            (b"Eth1/1(P)", b"Ethernet1/1(P)"), (b"Eth1/1(P)", b"Eth1/1(P)VLAN"),
            (b"12    Po12", b"012   Po12"), (b"12    Po12", b"12   Po12"), (b"LACP      ", b"LACP       "),
        ):
            altered = _SINGLE.replace(before, after, 1)
            self.assertNotEqual(altered, _SINGLE)
            self.held(check(altered, rows=native(_SINGLE)))
        self.held(check(_MIXED.replace(b"Eth1/44(D)", b"Eth1/44(P)")), "unsupported_member_status")

    def test_complete_legend_rulers_and_column_headers_mandatory(self):
        for altered in (
            _SINGLE.replace(b"Individual", b"private-canary"), _SINGLE.replace(b"Suspended", b"Up"),
            b"private-canary\n" + _SINGLE, _SINGLE.split(b"\n", 1)[1],
            _SINGLE.replace(b"Group Port-", b"Group Name-"), _SINGLE.replace(b"Channel\n", b"Channel Other\n"),
            _SINGLE.replace(b"-" * 80, b"-" * 79, 1), _SINGLE + header(),
            _SINGLE + b"Number of channels in use: 1\n", _SINGLE + b"private-canary\n",
        ):
            self.held(check(altered, rows=native(_SINGLE)))
        self.held(check(header(), rows=[]), "no_data_rows")

    def test_aligned_physical_continuation_and_bounded_extent(self):
        body = header() + group(count=4)
        last = body.splitlines(keepends=True)[-1]
        for change in (last[1:], b" " + last, b"\t" + last.lstrip(), b"\n" + last):
            self.held(check(body[:-len(last)] + change, rows=native(body)), "unsupported_continuation")
        self.held(check(body + last, rows=native(body)), "unsupported_continuation")
        self.held(check(header() + group(count=17)), "member_limit")
        self.held(check(header() + last + group(), rows=native(_SINGLE)), "unsupported_continuation")

    def test_repeated_member_in_any_group_or_duplicate_group_blocks_an_early_match(self):
        duplicate = _SINGLE + group(start=5)
        out = check(duplicate)
        self.held(out, "duplicate_group")
        self.assertEqual(out["match_count"], 2)
        self.held(check(_SINGLE + group(5, state="RU", start=2)), "duplicate_member")
        self.held(check(_SINGLE.replace(b"Eth1/2", b"Eth1/1")), "duplicate_member")

    def test_native_order_fields_and_cardinality_checked_for_nonselected_rows_too(self):
        rows = native(_MIXED)
        for wrong in (rows[:2], [], rows + rows[:1]):
            self.held(check(_MIXED, rows=wrong), "row_count_mismatch", "mismatch")
        self.held(check(_MIXED, rows=reversed(rows)), "row_mismatch", "mismatch")
        for key in rows[0].keys() | {"extra"}:
            self.held(check(_MIXED, rows=[{**rows[0], key: "private-canary"}] + rows[1:]), "row_mismatch", "mismatch")
        reordered = {**rows[3], "member_interface": list(reversed(rows[3]["member_interface"]))}
        self.held(check(_MIXED, rows=rows[:3] + [reordered] + rows[4:]), "row_mismatch", "mismatch")
        self.held(check(_MIXED, rows=rows[:-1] + [None]), "row_mismatch", "mismatch")

    def test_spelling_only_correspondence_is_not_general_alias_expansion(self):
        for n in ("1", "2", "131", "9999"):
            self.assertEqual(nxos_bundle_selector("Po" + n), "Po" + n)
            self.assertTrue(nxos_port_channel_pair("Po" + n, "port-channel" + n))
            self.assertFalse(nxos_port_channel_pair("Po" + n, "port-channel" + n + "1"))
            self.assertFalse(nxos_port_channel_pair("Po" + n, "Port-Channel" + n))
            self.assertFalse(nxos_port_channel_pair("port-channel" + n, "Po" + n))
        for bad in ("po12", "Po0012", "Po0", "Po12345", " Po12", "Po12\n", "Po１２", "Port-channel12",
                    "Po12.1", "Po12(SU)", "Eth1/2", 12, b"Po12", None, True):
            with self.assertRaises(ValueError):
                nxos_bundle_selector(bad)
            self.assertFalse(nxos_port_channel_pair(bad, "port-channel12"))
            self.assertFalse(nxos_port_channel_pair("Po12", bad))

    def test_bounds_late_native_error_and_framing(self):
        for bad in ("rows", {}, None, b"", True):
            self.held(audit_nxos_bundle(_SINGLE, bad, bundle="Po12"), "invalid_rows")
        for body, reason in (
            (b"", "missing_response"), (_SINGLE + b"\r\r\r\n", "unsupported_bytes"),
            (_SINGLE + b"\x1b[0m\n", "unsupported_bytes"), (_SINGLE + b"\xc2\xa0\n", "unsupported_bytes"),
            (_SINGLE + b" " * 4097 + b"\n", "line_limit"), (b"\n" * ((16 << 20) + 1), "response_limit"),
        ):
            self.held(check(body, rows=native(_SINGLE)), reason)

        def late():
            yield native(_SINGLE)[0]
            raise ValueError("stored row invalid")

        for body in (_SINGLE, b"unknown\n"):
            with self.assertRaisesRegex(ValueError, "stored row invalid"):
                check(body, rows=late())
