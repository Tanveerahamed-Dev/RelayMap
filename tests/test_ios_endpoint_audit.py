"""Strict projection of saved IOS table rows, never a live collection."""

import json
import tempfile
import unittest
from copy import deepcopy
from itertools import repeat
from pathlib import Path
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.ios_endpoint_audit import audit_arp_mac
from relaymap.pages import PAGE_ROWS, PagedRows, compact

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
ARP_HEADER = b"Protocol  Address  Age(min)  Hardware Addr  Type  Interface\n"
ARP_LINE = b"Internet  198.51.100.37   2   02ab.0000.0025   ARPA   Vlan101\n"
MAC_HEADER = (
    b"Vlan    Mac Address       Type        Ports\n"
    b"----    -----------       --------    -----\n"
)
MAC_LINE = b"  101   02ab.0000.0025    DYNAMIC     Gi1/0/14\n"
ARP = ARP_HEADER + ARP_LINE
MAC = MAC_HEADER + MAC_LINE
TOTAL = b"Total Mac Addresses for this criterion: 1\n"


def parsed(arp=ARP, mac=MAC, **indices):
    return audit_arp_mac(
        arp, mac, parse("cisco_ios", "arp", arp), parse("cisco_ios", "mac", mac),
        **indices,
    )


class RawEndpointAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.arp_rows = parse("cisco_ios", "arp", ARP)
        self.mac_rows = parse("cisco_ios", "mac", MAC)

    def assertIssue(self, result, table, reason, status="unqualified"):
        self.assertEqual(result["status"], status)
        self.assertEqual(result[table]["status"], status)
        self.assertEqual(result[table]["reason"], reason)
        self.assertEqual(result[table]["witnesses"], [])

    def test_repository_lab_pairs_map_one_based_positions(self):
        for moment, device in (("before", 1), ("before", 2), ("before", 3),
                               ("after", 1), ("after", 2)):
            floor = LAB / moment / f"floor-{device:02}"
            arp, mac = [(floor / f"{name}.txt").read_bytes() for name in ("arp", "mac")]
            with self.subTest(floor=floor):
                result = parsed(arp, mac, arp_indices=[2], mac_indices=[1])
                self.assertEqual(result["status"], "qualified")
                self.assertEqual(result["arp"]["witnesses"], [{"row_number": 2, "line_number": 3}])
                self.assertEqual(result["mac"]["witnesses"], [{"row_number": 1, "line_number": 3}])
                self.assertEqual(result["arp"]["raw_count"], 2)
                self.assertEqual(result["mac"]["parsed_count"], len(mac.splitlines()) - 2)

    def test_crlf_tabs_blank_lines_and_duplicates_preserve_physical_line_numbers(self):
        arp = b"\n" + ARP_HEADER.replace(b"Age(", b"Age (") + ARP_LINE + b"\n" + ARP_LINE
        mac = MAC_HEADER + b"\n" + MAC_LINE + b"\n"
        result = parsed(
            arp.replace(b"  ", b"\t").replace(b"\n", b"\r\n"),
            mac.replace(b"\n", b"\r\n"),
            arp_indices=iter([2, 1, 2]), mac_indices=[1],
        )
        self.assertEqual(result["status"], "qualified")
        self.assertEqual(result["arp"]["witnesses"], [
            {"row_number": 1, "line_number": 3}, {"row_number": 2, "line_number": 5},
        ])
        self.assertEqual(result["mac"]["witnesses"], [{"row_number": 1, "line_number": 4}])
        self.assertEqual(parsed()["arp"]["witnesses"], [])
        # No copied response values or label disclosure.
        printed = json.dumps(result)
        for value in ("198.51.100.37", "Gi1/0/14", "Vlan101", "02ab.0000.0025"):
            self.assertNotIn(value, printed)

    def test_optional_device_title_group_and_static_rows_are_literal_records(self):
        title = b"         Mac Address Table\n" + b"-" * 43 + b"\n\n"
        reserved = b" All    0100.5e00.0065    STATIC    CPU\n"
        local = b" 101    0200.abcd.0001    STATIC    Vl101\n"
        mac = title + MAC_HEADER + reserved + local + MAC_LINE + TOTAL.replace(b"1", b"3")
        unresolved = b"Internet  198.51.100.200  0  Incomplete  ARPA\n"
        arp = ARP_HEADER + unresolved + ARP_LINE
        for ending in (b"\n", b"\r\n", b"\r\r\n"):
            with self.subTest(ending=ending):
                result = parsed(arp.replace(b"\n", ending), mac.replace(b"\n", ending),
                                arp_indices=[2], mac_indices=[3])
                self.assertEqual(result["status"], "qualified")
                self.assertEqual(result["arp"]["witnesses"], [{"row_number": 2, "line_number": 3}])
                self.assertEqual(result["mac"]["witnesses"], [{"row_number": 3, "line_number": 8}])
        wrong = parse("cisco_ios", "arp", arp)
        wrong[0]["interface"] = "Vlan101"
        self.assertIssue(audit_arp_mac(arp, MAC, wrong, self.mac_rows), "arp", "row_mismatch", "mismatch")
        for extra in (
            reserved.replace(b"0100.", b"0200."), reserved.replace(b"CPU", b"Gi1/0/14"),
            reserved.replace(b"STATIC", b"DYNAMIC"), local.replace(b"STATIC", b"DYNAMIC"),
            local.replace(b"Vl101", b"Vl201"),
        ):
            result = audit_arp_mac(ARP, MAC + extra, self.arp_rows, self.mac_rows)
            self.assertIssue(result, "mac", "unsupported_row")
        for preamble in (title + title, title.replace(b"-" * 43, b"-" * 42),
                         title.replace(b"Table", b"Table BLUE")):
            result = audit_arp_mac(ARP, preamble + MAC, self.arp_rows, self.mac_rows)
            self.assertIssue(result, "mac", "unsupported_header")

    def test_ignored_trailing_material_including_late_unreviewed_rows(self):
        # First assert the installed parser still accepts the altered displays.
        for key, body, expected in (
            ("arp", ARP[:-1] + b"  VRF BLUE\n", "unsupported_row"),
            ("arp", ARP[:-1] + b"\tcannot-select\n", "unsupported_row"),
            ("mac", MAC[:-1] + b" Gi1/0/15\n", "unsupported_row"),
            ("mac", MAC + b"MultiCast Entries\n" + MAC_LINE, "unsupported_row"),
            ("mac", MAC + TOTAL[:-1] + b" ignored\n", "unsupported_row"),
            ("mac", MAC[:-1] + b"\xc2\xa0second\n", "unsupported_bytes"),
            ("arp", ARP[:-1] + b"\xc2\xa0second\n", "unsupported_bytes"),
        ):
            with self.subTest(key=key, body=body):
                rows = parse("cisco_ios", key, body)
                self.assertEqual(rows, self.arp_rows if key == "arp" else self.mac_rows)
                output = parsed(**{key: body}, arp_indices=[1], mac_indices=[1])
                self.assertIssue(output, key, expected)
                self.assertIsNone(output[key]["raw_count"])
                self.assertEqual(output[key]["parsed_count"], 1)
                self.assertNotIn("BLUE", json.dumps(output))

    def test_totals_are_terminal_and_match_actual_rows_when_present(self):
        self.assertEqual(parsed(mac=MAC + TOTAL)["status"], "qualified")
        for body, reason, status in (
            (MAC + TOTAL + TOTAL, "after_total", "unqualified"),
            (MAC + TOTAL + MAC_LINE, "after_total", "unqualified"),
            (MAC + TOTAL.replace(b"1", b"0"), "declared_count_mismatch", "mismatch"),
            (MAC + TOTAL.replace(b"1", b"01"), "unsupported_row", "unqualified"),
            (MAC + TOTAL.replace(b"1", b"2"), "declared_count_mismatch", "mismatch"),
        ):
            with self.subTest(body=body):
                result = audit_arp_mac(ARP, body, self.arp_rows, self.mac_rows, mac_indices=[1])
                self.assertIssue(result, "mac", reason, status)

    def test_layout_and_controls_never_count_as_clean_empty_or_a_partial_match(self):
        for body, reason in (
            (b"", "missing_response"), (None, "missing_response"),
            (ARP_HEADER, "no_data_rows"), (b"\n", "unsupported_header"),
            (ARP_LINE, "unsupported_header"), (b"banner\n" + ARP, "unsupported_header"),
            (ARP + ARP, "unsupported_row"), (ARP + b"--More--\n", "unsupported_row"),
            (ARP[:-1], "unterminated_line"), (ARP[:-3], "unterminated_line"),
            (ARP + b"\r\n\n\tbad\n", "unsupported_row"),
            (ARP + b"\x0b\n", "unsupported_bytes"), (ARP + b"\x7f\n", "unsupported_bytes"),
            (ARP + b"\x1b[2K\n", "unsupported_bytes"), (ARP + b"\r\r\r\n", "unsupported_bytes"),
            (ARP + b"\xff\n", "unsupported_bytes"), (ARP + b" " * 4097 + b"\n", "line_limit"),
            (ARP.replace(b"198.51.100.37", b"999.0.0.1"), "unsupported_row"),
            (ARP.replace(b"Vlan101", b"Vlan4095"), "unsupported_row"),
            (ARP.replace(b"Vlan101", b"Vlan101#"), "unsupported_row"),
            (ARP.replace(b"02ab.0000.0025", b"Incomplete"), "unsupported_row"),
        ):
            with self.subTest(body=body):
                result = audit_arp_mac(body, MAC, self.arp_rows, self.mac_rows, arp_indices=[1])
                self.assertIssue(result, "arp", reason)
                self.assertEqual(result["mac"]["status"], "qualified")
        for body, reason in (
            (MAC_HEADER, "no_data_rows"), (MAC[:-1], "unterminated_line"),
            (MAC.replace(b"---- ", b"--- ", 1), "unsupported_header"),
            (MAC.replace(b"Ports", b"Port"), "unsupported_header"),
            (MAC.replace(b"Gi1/0/14", b"Gi1/0/14,Gi1/0/15"), "unsupported_row"),
            (MAC.replace(b"Gi1/0/14", b"Gi1/0/"), "unsupported_row"),
            (MAC.replace(b"101", b"0"), "unsupported_row"),
            (MAC.replace(b"DYNAMIC", b"DYNAMICX"), "unsupported_row"),
            (MAC + b"10 02ab.0000.0025 DYNAMIC\n", "unsupported_row"),
        ):
            with self.subTest(body=body):
                result = audit_arp_mac(ARP, body, self.arp_rows, self.mac_rows)
                self.assertIssue(result, "mac", reason)

    def test_nonselected_tamper_reordering_duplicate_and_missing_rows(self):
        pair = ARP + ARP_LINE.replace(b"100.37", b"100.38")
        two = parse("cisco_ios", "arp", pair)
        for rows, reason in (
            (two[:1], "row_count_mismatch"), (two + two[:1], "row_count_mismatch"),
            (two[::-1], "row_mismatch"), (two[:1] * 2, "row_mismatch"),
            ([two[0], {**two[1], "age": 2}], "row_mismatch"),
            ([two[0], {**two[1], "vrf": "private"}], "row_mismatch"),
            ([two[0], None], "row_mismatch"),
        ):
            with self.subTest(rows=rows):
                result = audit_arp_mac(pair, MAC, iter(rows), self.mac_rows, arp_indices=[1])
                self.assertIssue(result, "arp", reason, "mismatch")
                self.assertEqual((result["arp"]["raw_count"], result["arp"]["parsed_count"]),
                                 (2, len(rows)))
        for port in (["Gi1/0/14", "Gi1/0/15"], "Gi1/0/14", ["gi1/0/14"], []):
            row = {**self.mac_rows[0], "destination_port": port}
            result = audit_arp_mac(ARP, MAC, self.arp_rows, [row], mac_indices=[1])
            self.assertIssue(result, "mac", "row_mismatch", "mismatch")

    def test_request_and_stream_budgets_are_explicit(self):
        for indices, reason in (
            (None, "invalid_indices"), (b"\x01", "invalid_indices"),
            ([0], "invalid_indices"), ([True], "invalid_indices"),
            ([1.0], "invalid_indices"), ([2], "invalid_indices"),
            ([-1], "invalid_indices"), ("1", "invalid_indices"),
            ({"1": 1}, "invalid_indices"), (repeat(1), "index_limit"),
        ):
            with self.subTest(indices=indices):
                result = audit_arp_mac(ARP, MAC, self.arp_rows, self.mac_rows, arp_indices=indices)
                self.assertIssue(result, "arp", reason)
        self.assertEqual(parsed(arp_indices=[1] * 256)["status"], "qualified")
        with patch("relaymap.ios_endpoint_audit._MAX_ROWS", 3):
            result = audit_arp_mac(ARP, MAC, repeat(self.arp_rows[0]), self.mac_rows)
            self.assertIssue(result, "arp", "row_limit")
        with patch("relaymap.ios_endpoint_audit._MAX_BODY", len(MAC)):
            result = audit_arp_mac(ARP, MAC + b"\n", self.arp_rows, self.mac_rows)
            self.assertIssue(result, "mac", "response_limit")
        for bad in (None, {}, "row", b"row", 42):
            result = audit_arp_mac(ARP, MAC, self.arp_rows, bad)
            self.assertIssue(result, "mac", "invalid_rows")

    def test_too_many_witnesses_cannot_mask_a_late_disagreement(self):
        count = 257
        complete = MAC_HEADER + MAC_LINE * count
        changed = complete[:-3] + b"16\n"
        for body, reason, status in (
            (complete, "index_limit", "unqualified"),
            (changed, "row_mismatch", "mismatch"),
            (complete + b"hidden\n", "unsupported_row", "unqualified"),
        ):
            result = audit_arp_mac(
                ARP, body, self.arp_rows, repeat(self.mac_rows[0], count),
                mac_indices=range(1, count + 1),
            )
            self.assertIssue(result, "mac", reason, status)
            self.assertEqual(result["mac"]["parsed_count"], count)
        with patch("relaymap.ios_endpoint_audit._MAX_ROWS", 4):
            result = audit_arp_mac(ARP, MAC + b"\n\n", self.arp_rows, self.mac_rows)
            self.assertIssue(result, "mac", "line_count_limit")

    def test_late_error_in_a_verified_page_is_not_ignored_or_reclassified(self):
        def corrupted():
            yield self.mac_rows[0]
            raise ValueError("table page digest mismatch")

        for body in (MAC, MAC + b"unfinished\n"):
            with self.subTest(body=body), self.assertRaisesRegex(ValueError, "digest mismatch"):
                audit_arp_mac(ARP, body, self.arp_rows, corrupted(), mac_indices=[1])

    def test_paged_iterable_reconciles_every_row_without_modifying_it(self):
        body = MAC_HEADER + MAC_LINE * (PAGE_ROWS + 1)
        rows = self.mac_rows * (PAGE_ROWS + 1)
        data = {"results": [{"dataset": "mac", "status": "ok", "rows": rows}]}
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        compact(root, 0, data, create=True)
        paged = data["results"][0]["rows"]
        self.assertIsInstance(paged, PagedRows)
        before = deepcopy(paged.manifest())
        result = audit_arp_mac(
            ARP, body, self.arp_rows, paged, mac_indices=(1, PAGE_ROWS + 1),
        )
        self.assertEqual(result["status"], "qualified")
        self.assertEqual(result["mac"]["witnesses"], [
            {"row_number": 1, "line_number": 3},
            {"row_number": PAGE_ROWS + 1, "line_number": PAGE_ROWS + 3},
        ])
        self.assertEqual(paged.manifest(), before)
        drifted = body[:-3] + b"15\n"
        result = audit_arp_mac(ARP, drifted, self.arp_rows, paged, mac_indices=(1,))
        self.assertIssue(result, "mac", "row_mismatch", "mismatch")
        self.assertEqual(paged.manifest(), before)
