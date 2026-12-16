"""Independently fabricated records for the four-section IOS/XE display.

Layouts are grounded in the cited Catalyst 9300 and 3650 documentation.
Device identities, port numbers and sets are fictional in every test.
"""

from itertools import permutations, product
import json
from unittest import TestCase
from unittest.mock import patch

from relaymap.ios_trunk_display import ios_trunk_selector, read_ios_trunk_display


_A, _B, _C = "Gi2/0/17", "Po42", "Te1/1/5"
_NAMES = ("allowed", "allowed_active", "stp_forwarding_not_pruned")
_HEADINGS = (
    "Port        Mode           Encapsulation  Status        Native vlan",
    "Port        Vlans allowed on trunk",
    "Port        Vlans allowed and active in management domain",
    "Port        Vlans in spanning tree forwarding state and not pruned",
)
_ROWS = {
    _A: ("on 802.1q trunking 77", "1-340,400,4094", "2,75-81,400", "76-77"),
    _B: ("desirable 802.1q trunking 1", "101-120,305", "102-109,305", "102,105,305"),
    _C: ("on 802.1q other 12", "none", "none", "none"),
}


def table(records=_ROWS, *, orders=None, newline="\n"):
    if orders is None:
        orders = [list(records)] * 4
    sections = [
        newline.join([title, *(f"{key:<12}{records[key][i]}" for key in order)])
        for i, (title, order) in enumerate(zip(_HEADINGS, orders, strict=True))
    ]
    return (f"{newline}{newline}".join(sections) + newline).encode()


def check(body, vlan=77, *, port=_A):
    return read_ios_trunk_display(body, port=port, vlan=vlan)


def memberships(report):
    return tuple(report["witness"][name]["membership"] for name in _NAMES)


class IosTrunkDisplayTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("offline only")))

    def held(self, report, reason=None, *, line=None, parsed=False):
        self.assertEqual(report["status"], "unqualified", report)
        self.assertIsNone(report["witness"])
        self.assertEqual(report["sections"] is not None, parsed)
        self.assertTrue(report["reason"])
        if reason:
            self.assertEqual(report["reason"], reason)
        if line:
            self.assertEqual(report["reason_line"], line)

    def test_four_separate_fields_in_full_capture_with_coordinates(self):
        for newline in ("\n", "\r\n", "\r\r\n"):
            body = table(newline=newline)
            out = check(body)
            self.assertEqual(out, {
                "status": "qualified", "reason": None, "reason_line": None,
                "sections": {
                    "summary": {"header_line": 1, "row_count": 3},
                    "allowed": {"header_line": 6, "row_count": 3},
                    "allowed_active": {"header_line": 11, "row_count": 3},
                    "stp_forwarding_not_pruned": {"header_line": 16, "row_count": 3},
                },
                "witness": {
                    "port": _A, "port_kind": "physical_port_label", "vlan": 77, "mode": "on",
                    "encapsulation": "802.1q", "printed_status": "trunking", "native_vlan": 77,
                    "summary_line": 2, "allowed": {"membership": "listed", "line_number": 7, "explicit_empty": False},
                    "allowed_active": {"membership": "listed", "line_number": 12, "explicit_empty": False},
                    "stp_forwarding_not_pruned": {"membership": "listed", "line_number": 17, "explicit_empty": False},
                },
            })
            self.assertEqual(json.loads(json.dumps(out)), out)
            text = json.dumps(out)
            for unrelated in (_B, _C, "1-340,400,4094", "76-77", "forwarding_state", "blocked", "drop"):
                self.assertNotIn(unrelated, text)

    def test_all_four_membership_outcomes_keep_printed_fields_not_causal(self):
        body = table()
        for vid, states in (
            (77, ("listed", "listed", "listed")),
            (75, ("listed", "listed", "unlisted")),
            (320, ("listed", "unlisted", "unlisted")),
            (923, ("unlisted", "unlisted", "unlisted")),
            (4094, ("listed", "unlisted", "unlisted")),
            (1, ("listed", "unlisted", "unlisted")),
        ):
            answer = check(body, vid)
            self.assertEqual(answer["status"], "qualified")
            self.assertEqual(memberships(answer), states)
            self.assertFalse(any(answer["witness"][kind]["explicit_empty"] for kind in _NAMES))
        bundle = check(body, 305, port=_B)
        self.assertEqual((bundle["witness"]["port_kind"], bundle["witness"]["mode"], bundle["witness"]["native_vlan"]),
                         ("bundle_label", "desirable", 1))
        self.assertEqual(memberships(bundle), ("listed", "listed", "listed"))
        # Native VLAN is a label in the summary, not automatically in any list.
        self.assertEqual(memberships(check(body, 1, port=_B)), ("unlisted", "unlisted", "unlisted"))
        other = check(body, 12, port=_C)
        self.assertEqual(other["witness"]["printed_status"], "other")
        self.assertTrue(all(other["witness"][kind]["explicit_empty"] for kind in _NAMES))
        self.assertEqual(memberships(other), ("unlisted", "unlisted", "unlisted"))

    def test_physical_and_bundle_labels_are_exact_no_alias_or_numeric_coercion(self):
        for port in (None, _A.encode(), f" {_A}", _A.lower(), "GigabitEthernet2/0/17", "Gi02/0/17",
                     "Gi2/0/17.1", "Gi2/0", "Gi2", "Eth1/5", "Port-channel42", "PO42", "Po042", "Po0", "Po４２"):
            if port == "Gi2/0":
                # It is a valid spelling but not equal to this 3-segment label.
                self.held(check(table(), port=port), "port_not_printed", parsed=True)
            else:
                with self.assertRaises(ValueError):
                    ios_trunk_selector(port, 77)
                self.held(check(table(), port=port), "unsupported_selection")
        for vlan in (False, None, 77.0, "77", 0, -1, 4095):
            with self.assertRaises(ValueError):
                ios_trunk_selector(_A, vlan)
            self.held(check(table(), vlan), "unsupported_selection")
        self.held(check(table(), 77, port="Po43"), "port_not_printed", parsed=True)
        self.assertEqual(ios_trunk_selector("Fa0/12", 4094), ("Fa0/12", 4094))
        mixed = table({"Fa0/12": ("auto n-802.1q trunking 515", "521,522-524", "523", "none")})
        member = check(mixed, 523, port="Fa0/12")["witness"]
        self.assertEqual((member["encapsulation"], member["mode"], member["native_vlan"]), ("n-802.1q", "auto", 515))
        self.assertEqual(member["stp_forwarding_not_pruned"]["explicit_empty"], True)

    def test_independent_row_orders_keep_exact_position_and_capture_counts(self):
        options = list(permutations(_ROWS))
        for orders in product(options, repeat=4):
            data = table(orders=orders)
            receipt = check(data, 108, port=_B)
            self.assertEqual(receipt["status"], "qualified")
            self.assertEqual(memberships(receipt), ("listed", "listed", "unlisted"))
            witness = receipt["witness"]
            self.assertEqual(witness["summary_line"], orders[0].index(_B) + 2)
            for index, name in enumerate(_NAMES, 1):
                self.assertEqual(witness[name]["line_number"], positions := index * 5 + orders[index].index(_B) + 2)
                self.assertTrue(data.splitlines()[positions - 1].startswith(b"Po42 "))

    def test_missing_duplicate_reordered_or_extra_section_is_not_empty_or_negative(self):
        data = table()
        blocks = data.split(b"\n\n")
        for i in range(1, 4):
            reduced = b"\n\n".join(blocks[:i] + blocks[i+1:]).rstrip(b"\n") + b"\n"
            self.held(check(reduced), "missing_section" if i == 3 else "section_order_mismatch")
        for i in range(4):
            duplicated = b"\n\n".join(blocks[:i] + [blocks[i]] + blocks[i:])
            self.held(check(duplicated), "section_order_mismatch")
        self.held(check(b"\n\n".join((blocks[0], blocks[2], blocks[1], blocks[3]))), "section_order_mismatch")
        self.held(check(data + b"Port Vlans pruned for lack of request by neighbor\n"), "unsupported_section_header", line=20)
        self.held(check(data + b"switch#\n"), "unsupported_membership_row", line=20)
        self.held(check(table({})), "no_printed_port_rows", parsed=True)
        self.held(check(data.replace(b"Native vlan", b"Native VLAN")), "unsupported_summary_header", line=1)
        self.held(check(data.replace(b"Vlans allowed on trunk", b"VLANs allowed on trunk")), "unsupported_section_header", line=6)
        self.held(check(data.replace(b"Status        Native vlan", b"Status        Native vlan     Role")),
                  "unsupported_summary_header", line=1)

    def test_all_ports_reconciled_once_no_cross_section_donor_or_duplicate_label(self):
        data = table()
        for i in range(4):
            start = i * 5 + 1
            split = data.splitlines(keepends=True)
            before = tuple(split)
            split.pop(start + 1)  # Unselected Po42. Cannot approve Gi2/0/17 from a partial table.
            partial = b"".join(split)
            self.held(check(partial), "section_port_set_mismatch" if i else "unexpected_section_port")
            duplicate = b"".join(before[:start+1] + (before[start],) + before[start+1:])
            self.held(check(duplicate), "duplicate_section_port" if i else "duplicate_summary_port")
            if i:
                foreign = data.splitlines(keepends=True)
                foreign[start+1] = foreign[start+1].replace(b"Po42", b"Po43")
                self.held(check(b"".join(foreign)), "unexpected_section_port", line=start+2)
        self.held(check(data.replace(b"Po42        desirable", b"Po42        root desirable")), "unsupported_summary_row", line=3)
        self.held(check(data.replace(b"desirable 802.1q", b"dot1q 802.1q")), "unsupported_summary_fields", line=3)
        self.held(check(data.replace(b"on 802.1q trunking 77", b"on 802.1q trunking 4095")), "unsupported_summary_fields", line=2)
        self.held(check(data.replace(b"desirable 802.1q", b"desirable n-isl")), "unsupported_summary_fields", line=3)

    def test_set_grammar_and_consistency_veto_other_ports(self):
        for invalid in ("", "all", "None", "1..10", "78-75", "75-75", "1,023", "0-4094", "4095", "1--9",
                        "1,1", "1-200,101", ",7", "2,", "1, 2", "2 -3", "99,2", "none,2", "2<"):
            changed = {**_ROWS, _B: (*_ROWS[_B][:-1], invalid)}
            self.held(check(table(changed)), "unsupported_membership_row" if invalid in ("", "1, 2", "2 -3") else
                      "unsupported_vlan_set", line=18)
        self.held(check(table({**_ROWS, _A: ("on 802.1q trunking 77", "1-77", "1-78", "75-76")})),
                  "inconsistent_vlan_sets", line=12)
        self.held(check(table({**_ROWS, _B: (*_ROWS[_B][:-1], "111")})), "inconsistent_vlan_sets", line=18)
        self.held(check(table({**_ROWS, _C: (*_ROWS[_C][:1], "12", "none", "none")})),
                  "unsupported_other_status_lists", line=9)
        valid = {**_ROWS, _B: (*_ROWS[_B][:-1], "102,103-105")}
        self.assertEqual(memberships(check(table(valid), 103, port=_B)), ("listed", "listed", "listed"))

    def test_crlf_tabs_and_wrap_physical_coordinates_without_silent_framing_changes(self):
        control = table().replace(b"        ", b"\t")
        self.assertEqual(check(control)["status"], "qualified")
        # Expanding the final digit would change a genuine membership. A
        # cropped capture without a final physical terminator must hold.
        one = table({_A: ("on 802.1q trunking 1", "1-77", "1-77", "70")})
        self.assertEqual(memberships(check(one, 70)), ("listed", "listed", "listed"))
        self.assertEqual(memberships(check(one, 7)), ("listed", "listed", "unlisted"))
        self.held(check(one[:-2], 7), "unterminated_line", line=11)
        self.held(check(one[:-1], 70), "unterminated_line", line=11)
        for value in (b"\r", b"\x00", b"\x1b[0m", b"\xc2\xa0", b"\xff"):
            self.held(check(one.replace(b"70\n", b"7" + value + b"0\n")), "unsupported_bytes", line=11)
        self.held(check(one[:-1] + b"\r\r\r\n"), "unsupported_bytes", line=11)
        self.held(check(one.replace(b"1-77\n", b"1-7\n     7\n", 1)), "unsupported_indented_line", line=6)
        self.held(check(one.replace(b"1-77\n", b"1-7\n7\n", 1)), "unsupported_membership_row", line=6)
        self.held(check(b"sw# show interfaces trunk\n" + one), "unsupported_summary_header", line=1)

    def test_limits_and_late_mismatch_never_publish_a_selected_earlier_row(self):
        self.held(check(b""), "missing_response")
        self.held(check(bytearray(table())), "missing_response")
        self.held(check(b"\n" * ((16 << 20) + 1)), "response_limit")
        self.held(check(table() + b" " * 4097 + b"\n"), "line_limit", line=20)
        self.held(check(table() + b"\n" * (4 * 8192 + 4100)), "line_count_limit", line=4*8192+4101)
        too_many = ",".join(map(str, range(1, 1026)))
        wide = {_A: ("on 802.1q trunking 1", too_many, "none", "none")}
        self.held(check(table(wide)), "vlan_interval_limit", line=5)
        records = {f"Po{i}": ("on 802.1q trunking 1", "1-4094", "5", "5") for i in range(1, 8193)}
        large = table(records)
        valid = check(large, 5, port="Po8192")
        self.assertEqual(valid["status"], "qualified")
        self.assertEqual(valid["witness"]["stp_forwarding_not_pruned"]["line_number"], 32775)
        self.assertEqual(valid["sections"]["summary"]["row_count"], 8192)
        self.held(check(large[:-2] + b"6\n", 5, port="Po1"), "inconsistent_vlan_sets", line=32775)
        records["Po8193"] = records["Po8192"]
        self.held(check(table(records), 5, port="Po1"), "port_limit", line=8194)
