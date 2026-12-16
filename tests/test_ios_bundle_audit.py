"""Independent, offline IOS bundle-display controls."""

import json
import unittest
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.ios_bundle_audit import audit_ios_bundle, ios_bundle_selector


def header(count, width=47):
    return (
        f"Number of channel-groups in use: {count}\nNumber of aggregators: {count}\n\n"
        "Group  Port-channel  Protocol    Ports\n" + "------+-------------+-----------+" + "-" * width + "\n"
    ).encode()


def group(number=12, *, count=2, columns=4, prefix="Gi", start=1):
    title = f"{number}    Po{number}(SU)    LACP    "
    members = [f"{prefix}1/0/{n}(P)" for n in range(start, start + count)]
    rows = [" ".join(members[i:i + columns]) for i in range(0, count, columns)]
    return (title + ("\n" + " " * len(title)).join(rows) + "\n").encode()


def native(body):
    return parse("cisco_ios", "bundles", body)


def check(body, *, bundle="Po12", rows=None):
    return audit_ios_bundle(body, native(body) if rows is None else rows, bundle=bundle)


_SINGLE = header(1) + group()
_PAIR = header(2) + group(63, prefix="Te", start=31) + b"\n" + group(count=4, columns=2)


class IosBundleAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))

    def held(self, out, reason=None, status="unqualified"):
        self.assertEqual(out["status"], status, out)
        self.assertIsNone(out["witness"])
        self.assertTrue(out["reason"])
        if reason:
            self.assertEqual(out["reason"], reason)
        self.assertNotIn("private-canary", json.dumps(out))

    def test_both_counts_exact_group_and_member_lines_on_wrapped_second_record(self):
        for ending in (b"\n", b"\r\n", b"\r\r\n"):
            body = b"\n" + _PAIR
            out = check(body.replace(b"\n", ending))
            self.assertEqual(out, {
                "status": "qualified", "reason": None, "reason_line": None,
                "declared_groups": 2, "declared_aggregators": 2, "groups_line": 2, "aggregators_line": 3,
                "raw_count": 2, "parsed_count": 2, "match_count": 1,
                "witness": {
                    "row_number": 2, "line_number": 9, "group": 12, "bundle_name": "Po12",
                    "bundle_status": "SU", "bundle_protocol": "LACP",
                    "members": [
                        {"position": i, "interface": f"Gi1/0/{i}", "status": "P", "line_number": 9 if i <= 2 else 10}
                        for i in range(1, 5)
                    ],
                },
            })
            self.assertEqual(out, json.loads(json.dumps(out)))
        self.assertEqual(check(_PAIR, bundle="Po63")["witness"]["members"][0]["interface"], "Te1/0/31")
        self.held(check(_PAIR, bundle="Po1"), "no_captured_match")

    def test_complete_ordered_continuations_and_ordinary_unwrapped_rows(self):
        for columns in (2, 3, 4):
            for count in range(1, 9):
                body = header(1, 40) + group(count=count, columns=columns)
                rows = native(body)
                out = check(body, rows=iter(rows))
                self.assertEqual(out["status"], "qualified")
                members = out["witness"]["members"]
                self.assertEqual([m["interface"] for m in members], rows[0]["member_interface"])
                self.assertEqual([m["status"] for m in members], rows[0]["member_interface_status"])
                self.assertEqual([m["line_number"] for m in members], [6 + n // columns for n in range(count)])
        data = _SINGLE.replace(b"Gi1/0/", b"Te3/")
        self.assertEqual(check(data)["witness"]["members"][1]["interface"], "Te3/2")

    def test_native_omissions_are_real_but_not_accepted(self):
        complete = header(1) + group(count=4)
        for changed, reason in (
            (complete[:-1] + b" Gi1/0/5(s)\n", "member_columns"),
            (complete[:-1] + b" Gi1/0/5(P)\n", "member_columns"),
            (complete[:-1] + b" private-canary\n", "member_columns"),
            (complete + b"    private-canary\n", "unsupported_continuation"),
            (complete.replace(b"aggregators: 1", b"aggregators: 2"), "unsupported_count_relation"),
            (complete[:-1], "unterminated_line"),
        ):
            self.assertEqual(native(changed), native(complete))
            self.held(check(changed), reason)

    def test_neither_status_flags_nor_unbound_extra_targets_can_be_assumed(self):
        for key, value in (
            (b"Po12", b"Po13"), (b"12    Po12", b"12    Po012"), (b"(SU)", b"(SUA)"),
            (b"(SU)", b"(RU)"), (b"(SU)", b"(SD)"), (b"(SU)", b"(Su)"), (b"LACP", b"PAgP"),
            (b"LACP", b"-"), (b"Gi1/0/1", b"Gi1/0/01"), (b"Gi1/0/1", b"GigabitEthernet1/0/1"),
            (b"Gi1/0/1", b"Gi1/0/1.20"), (b"Gi1/0/2", b"Te1/0/2"), (b"(P)", b"(bndl)"),
            (b"(P)", b"(s)"), (b"(P)", b"(D)"), (b"(P)", b"(H)"), (b"(P)", b"(p)"),
            (b"(P)", b"(P)private-canary"),
        ):
            self.held(check(_SINGLE.replace(key, value, 1), rows=native(_SINGLE)))
        for marker in (b"s", b"D", b"H", b"I", b"bndl"):
            other = _PAIR.replace(b"Te1/0/31(P)", b"Te1/0/31(" + marker + b")")
            self.held(check(other), "unsupported_member_status")

    def test_only_exact_aligned_adjacent_continuations_and_bounded_width(self):
        valid = header(1) + group(count=3, columns=2)
        first, last = valid.splitlines(keepends=True)[-2:]
        for continuation in (b" " + last, last[1:], b"\n" + last, b"\t" + last.lstrip(),
                             last.replace(b"Gi1/0/3(P)", b"Gi1/0/3(P) private-canary")):
            self.held(check(header(1) + first + continuation, rows=native(valid)))
        with_tab = first.replace(b"    ", b"\t", 1)
        self.held(check(header(1) + with_tab + last, rows=native(valid)), "unsupported_continuation")
        for count, cols, reason in ((2, 1, "unsupported_continuation"), (9, 4, "member_limit")):
            self.held(check(header(1) + group(count=count, columns=cols)), reason)
        self.held(check(header(1) + group(count=5, columns=3) + last), "unsupported_continuation")

    def test_both_declared_counts_must_cover_all_rows_not_just_the_match(self):
        for token, line in ((b"channel-groups in use", 1), (b"aggregators", 2)):
            wrong = _PAIR.replace(token + b": 2", token + b": 1")
            out = check(wrong, rows=native(_PAIR))
            self.held(out, "unsupported_count_relation")
            self.assertEqual(out["reason_line"], line)
        for token in (b"channel-groups in use", b"aggregators"):
            for replacement in (b"02", b"-1", b"2 extra", b""):
                changed = _PAIR.replace(token + b": 2", token + b": " + replacement)
                self.held(check(changed, rows=native(_PAIR)))
        self.held(check(header(4097), rows=[]), "group_limit")
        self.held(check(header(0), rows=[]), "no_data_rows")

    def test_duplicate_names_and_shared_ports_block_any_group(self):
        same = header(2) + group() + group(start=5)
        out = check(same)
        self.held(out, "duplicate_group")
        self.assertEqual(out["match_count"], 2)
        same_member = _SINGLE.replace(b"Gi1/0/2", b"Gi1/0/1")
        self.held(check(same_member), "duplicate_member")
        shared = header(2) + group() + group(19, start=2)
        self.held(check(shared), "duplicate_member")
        self.held(check(shared, bundle="Po19"), "duplicate_member")

    def test_unrecognized_legend_header_divider_context_or_tail_is_not_skipped(self):
        for body in (
            b"private-canary\n" + _SINGLE, b"Flags: P - private-canary\n" + _SINGLE,
            _SINGLE.replace(b"Group  Port-channel", b"Group  Port-channel extra"),
            _SINGLE.replace(b"Protocol    Ports", b"Protocol"),
            _SINGLE.replace(b"------+", b"-----+", 1), header(1, 46) + group(),
            _SINGLE.split(b"\n", 1)[1], _SINGLE + b"private-canary\n", _SINGLE + header(1),
            _SINGLE.replace(b"Gi1/0/1(P) Gi1/0/2(P)", b""),
        ):
            self.held(check(body, rows=native(_SINGLE)))

    def test_late_disagreement_in_native_shape_count_or_member_order(self):
        rows = native(_PAIR)
        for wrong in (rows[:1], [], rows + rows[:1]):
            self.held(check(_PAIR, rows=wrong), "row_count_mismatch", "mismatch")
        self.held(check(_PAIR, rows=reversed(rows)), "row_mismatch", "mismatch")
        for key in rows[1].keys() | {"extra"}:
            bad = [rows[0], {**rows[1], key: "private-canary"}]
            out = check(_PAIR, rows=bad, bundle="Po63")
            self.held(out, "row_mismatch", "mismatch")
            self.assertEqual(out["reason_line"], 8)
        for field, value in (("member_interface", rows[1]["member_interface"][::-1]),
                             ("member_interface_status", ["P", "P", "P", "s"]),
                             ("member_interface_status", ["P"])):
            bad = [rows[0], {**rows[1], field: value}]
            self.held(check(_PAIR, rows=bad), "row_mismatch", "mismatch")
        self.held(check(_PAIR, rows=[rows[0], None]), "row_mismatch", "mismatch")

    def test_invalid_bounds_iterable_integrity_and_literal_selector(self):
        self.assertEqual(ios_bundle_selector("Po12"), "Po12")
        for token in ("po12", "Po012", "12", "Po0", "Po12.9", "Po-1", "Po 12", "Po１２", "Po12\n",
                      "Port-channel12", "Po999999", " Po12", None, 12, True, b"Po12"):
            with self.assertRaises(ValueError):
                ios_bundle_selector(token)
        for bad in ("x", b"x", None, {}, True):
            self.held(audit_ios_bundle(_PAIR, bad, bundle="Po12"), "invalid_rows")
        for body, reason in (
            (b"", "missing_response"), (_SINGLE + b"\r\r\r\n", "unsupported_bytes"),
            (_SINGLE + b"\x1b[0m\n", "unsupported_bytes"), (_SINGLE + b"\xc2\xa0\n", "unsupported_bytes"),
            (_SINGLE + b" " * 4097 + b"\n", "line_limit"), (b"\n" * ((16 << 20) + 1), "response_limit"),
        ):
            self.held(check(body, rows=native(_SINGLE)), reason)

        def late():
            yield native(_SINGLE)[0]
            raise ValueError("saved member table invalid")

        for data in (_SINGLE, b"invalid\n"):
            with self.assertRaisesRegex(ValueError, "saved member table invalid"):
                check(data, rows=late())
