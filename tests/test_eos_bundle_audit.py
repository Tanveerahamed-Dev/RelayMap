"""Independent saved EOS summary checks. These are not real devices."""

import json
import unittest
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.eos_bundle_audit import audit_eos_bundle, eos_bundle_selector


def header(count=1, *, extended=False):
    # Render the field vocabulary with deliberate lab whitespace, not a
    # copied terminal transcript. The two forms declare different flags.
    labels = {
        "a": "LACP Active", "p": "LACP Passive", "U": "In Use", "D": "Down",
        "+": "In-Sync", "-": "Out-of-Sync", "i": "incompatible with agg",
        "P": "bundled in Po", "s": "suspended", "G": "Aggregable",
        "I": "Individual", "S": "ShortTimeout", "w": "wait for agg",
        "*": "static fallback", "F": "Fallback enabled", "f": "Fallback configured", "^": "individual fallback",
    }
    flags = (["ap*", "Ff^"] if extended else ["ap"]) + ["UD", "+-i", "PsG", "ISw"]
    ruler = " ".join("-" * width for width in (26, 29, 25)) if extended else "-" * 74
    lines = ["Flags", ruler]
    for columns in flags:
        lines.append("   " + "     ".join(f"{token} - {labels[token]}" for token in columns))
    lines.extend(["", f"Number of channels in use: {count}", f"Number of aggregators: {count}", ""])
    lines.append("   Port-Channel       Protocol" + ("     " if extended else "    ") + "Ports")
    lines.append(" ".join("-" * width for width in (18, 15, 32)) if extended else "-" * 55)
    return ("\n".join(lines) + "\n").encode()


def group(number=12, *, count=2, start=1, down=False, path=False):
    name = f"Po{number}(" + ("D" if down else "U") + ")"
    protocol = "LACP(aF*)" if down else "LACP(a)"
    status = "D" if down else "PG+"
    title = f"   {name:<19}{protocol:<13}"
    ports = [f"Et{i}" + ("/1" if path else "") + f"({status})" for i in range(start, start + count)]
    lines = [" ".join(ports[p:p + 4]) for p in range(0, len(ports), 4)]
    return (title + ("\n" + " " * 35).join(lines) + "\n").encode()


def native(body):
    return parse("arista_eos", "bundles", body)


def check(body, *, bundle="Po12", rows=None):
    return audit_eos_bundle(body, native(body) if rows is None else rows, bundle=bundle)


_SINGLE = header() + group()
_MIXED = (header(1, extended=True) + group(6, count=8, start=23, down=True) +
          group(9, count=1, start=19, down=True) + b"\n" + group(path=True))


class EosBundleAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))

    def held(self, out, reason=None, status="unqualified"):
        self.assertEqual(out["status"], status, out)
        self.assertTrue(out["reason"])
        if reason:
            self.assertEqual(out["reason"], reason)
        self.assertIsNone(out["witness"])
        self.assertNotIn("private-canary", json.dumps(out))

    def test_exact_extended_projection_uses_visible_U_count_not_total_rows(self):
        for ending in (b"\n", b"\r\n", b"\r\r\n"):
            body = _MIXED.replace(b"\n", ending)
            rows = native(body)
            self.assertEqual(len(rows[0]["member_interface"]), 8)
            self.assertEqual(rows[0]["bundle_protocol_state"], "aF*")
            out = check(body, rows=iter(rows))
            self.assertEqual(out, {
                "status": "qualified", "reason": None, "reason_line": None,
                "raw_count": 3, "parsed_count": 3, "match_count": 1,
                "declared_groups": None, "groups_line": None, "observed_channels_in_use": 1,
                "declared_channels_in_use": 1, "channels_in_use_line": 10,
                "declared_aggregators": 1, "aggregators_line": 11,
                "witness": {
                    "row_number": 3, "line_number": 19, "group": None, "bundle_name": "Po12",
                    "bundle_status": "U", "bundle_protocol": "LACP", "bundle_protocol_state": "a",
                    "members": [
                        {"position": 1, "line_number": 19, "interface": "Et1/1", "status": "PG+"},
                        {"position": 2, "line_number": 19, "interface": "Et2/1", "status": "PG+"},
                    ],
                },
            })
            self.assertEqual(out, json.loads(json.dumps(out)))
        for name in ("Po6", "Po9"):
            self.held(check(_MIXED, bundle=name), "selected_bundle_not_eligible")
        self.held(check(_MIXED, bundle="Po1"), "no_captured_match")

    def test_indented_classic_flags_and_full_six_digit_label(self):
        for n in range(1, 5):
            body = header(2) + group(999999, count=n, start=50) + group()
            body = body.replace(b"aggregators: 2", b"aggregators:2")
            out = check(body, bundle="Po999999")
            self.assertEqual(out["status"], "qualified")
            self.assertEqual((out["declared_aggregators"], out["observed_channels_in_use"]), (2, 2))
            self.assertEqual(out["witness"]["line_number"], 14)
            self.assertEqual([m["position"] for m in out["witness"]["members"]], list(range(1, n + 1)))
        flat = _SINGLE.replace(b"\n   a -", b"\na -")
        with self.assertRaises(ValueError):
            native(flat)
        self.held(check(flat, rows=native(_SINGLE)), "unsupported_legend")

    def test_unchanged_native_rows_do_not_excuse_ambiguous_counts_or_tails(self):
        for altered, expected in (
            (_MIXED.replace(b"aggregators: 1", b"aggregators: 3"), "unsupported_count_relation"),
            (_MIXED[:-1] + b" private-canary\n", "unsupported_member"),
            (_MIXED + b"    private-canary\n", "unsupported_group"),
            (_MIXED.replace(b"Number of channels", b"Number of unknown: 3\nNumber of channels"),
             "unsupported_channels_in_use_count"),
            (_MIXED[:-1], "unterminated_line"),
        ):
            self.assertNotEqual(altered, _MIXED)
            self.assertEqual(native(altered), native(_MIXED))
            self.held(check(altered), expected)

    def test_equal_totals_and_explicit_zero_do_not_invent_active_channels(self):
        rows = native(_MIXED)
        for token, line in ((b"channels in use", 10), (b"aggregators", 11)):
            wrong = _MIXED.replace(token + b": 1", token + b": 2")
            out = check(wrong, rows=rows)
            self.held(out, "unsupported_count_relation")
            self.assertEqual(out["reason_line"], line)
            for token_count in (b"01", b"-1", b"1 private-canary", b"4097"):
                self.held(check(_MIXED.replace(token + b": 1", token + b": " + token_count), rows=rows))
        self.held(check(header(0), rows=[]), "no_data_rows")
        self.held(check(header(0, extended=True) + group(down=True)), "selected_bundle_not_eligible")

    def test_unverified_marker_variants_mixed_layouts_and_nonliteral_members(self):
        rows = native(_SINGLE)
        for before, after in (
            (b"Po12", b"Po012"), (b"Po12(U)", b"Po12(D)"), (b"Po12(U)", b"Po12(E)"),
            (b"LACP(a)", b"LACP(p)"), (b"LACP(a)", b"LACP(A)"), (b"LACP(a)", b"LACP(aF*)"),
            (b"Et1(PG+)", b"Et1(PG-)"), (b"Et1(PG+)", b"Et1(P)"), (b"Et1(PG+)", b"Et1(PG+i)"),
            (b"Et1(PG+)", b"Et01(PG+)"), (b"Et1(PG+)", b"Ethernet1(PG+)"),
            (b"Et1(PG+)", b"Et1/1/1(PG+)"), (b"Et1(PG+)", b"Et1(PG+)private-canary"),
            (b"Po12(U) ", b"Po12(U)"), (b"   Po12", b"  Po12"),
            (b"Port-Channel", b"Port-channel"), (b"Flags", b"Flags private-canary"),
            (b"In-Sync", b"Not-In-Sync"), (b"-" * 74, b"-" * 73), (b" " * 4 + b"Ports", b"  Ports"),
        ):
            changed = _SINGLE.replace(before, after, 1)
            self.assertNotEqual(changed, _SINGLE)
            self.held(check(changed, rows=rows))
        self.held(check(header(0) + group(down=True)), "unsupported_bundle_state")
        self.held(check(_MIXED.replace(b"Et23(D)", b"Et23(PG+)")), "unsupported_member_status")

    def test_only_observed_down_context_may_continue_on_the_next_physical_line(self):
        for count in (1, 4, 5, 6, 7, 8):
            body = header(1, extended=True) + group(3, count=count, start=32, down=True) + group()
            self.assertEqual(check(body)["status"], "qualified")
        for body in (_MIXED.replace(b" " * 35 + b"Et27", b" " * 34 + b"Et27"),
                     _MIXED.replace(b" " * 35 + b"Et27", b"\n" + b" " * 35 + b"Et27"),
                     header(1, extended=True) + group(3, count=9, start=32, down=True) + group(),
                     header(1, extended=True) + group(count=5)):
            self.held(check(body, rows=native(_MIXED)))
        five = _SINGLE[:-1] + b" Et3(PG+) Et4(PG+) Et5(PG+)\n"
        self.held(check(five, rows=native(_SINGLE)), "member_columns")

    def test_reused_group_or_member_in_a_different_context_stays_ambiguous(self):
        repeated = header(2) + group() + group(start=7)
        out = check(repeated)
        self.held(out, "duplicate_group")
        self.assertEqual(out["match_count"], 2)
        self.held(check(_SINGLE.replace(b"Et2", b"Et1")), "duplicate_member")
        self.held(check(header(1, extended=True) + group(7, down=True) + group()), "duplicate_member")

    def test_mismatched_protocol_state_or_earlier_member_order_blocks_selected_row(self):
        rows = native(_MIXED)
        for bad in (rows[:-1], rows + rows[:1], []):
            self.held(check(_MIXED, rows=bad), "row_count_mismatch", "mismatch")
        self.held(check(_MIXED, rows=reversed(rows)), "row_mismatch", "mismatch")
        for key in rows[0].keys() | {"extra"}:
            drift = [{**rows[0], key: "private-canary"}] + rows[1:]
            out = check(_MIXED, rows=drift)
            self.held(out, "row_mismatch", "mismatch")
            self.assertEqual(out["reason_line"], 15)
        drift = [{**rows[0], "member_interface": rows[0]["member_interface"][::-1]}] + rows[1:]
        self.held(check(_MIXED, rows=drift), "row_mismatch", "mismatch")
        self.held(check(_MIXED, rows=rows[:2] + [None]), "row_mismatch", "mismatch")

    def test_strict_selectors_framing_and_drain_a_late_storage_failure(self):
        self.assertEqual(eos_bundle_selector("Po999999"), "Po999999")
        for invalid in ("Po0", "Po01", "Po1000000", "po12", "Port-Channel12", "Po12(U)", "Po12\n",
                        "Po１２", "Po 12", 12, b"Po12", None, True):
            with self.assertRaises(ValueError):
                eos_bundle_selector(invalid)
        for rows in (None, b"", True, {}, "rows"):
            self.held(audit_eos_bundle(_SINGLE, rows, bundle="Po12"), "invalid_rows")
        for body, reason in (
            (b"", "missing_response"), (_SINGLE + b"\r\r\r\n", "unsupported_bytes"),
            (_SINGLE + b"\x1b[0m\n", "unsupported_bytes"), (_SINGLE + b"\xc2\xa0\n", "unsupported_bytes"),
            (_SINGLE + b" " * 4097 + b"\n", "line_limit"), (b"\n" * ((16 << 20) + 1), "response_limit"),
        ):
            self.held(check(body, rows=native(_SINGLE)), reason)

        def late():
            yield native(_SINGLE)[0]
            raise ValueError("unreadable native row")

        for data in (_SINGLE, b"malformed\n"):
            with self.assertRaisesRegex(ValueError, "unreadable native row"):
                check(data, rows=late())
