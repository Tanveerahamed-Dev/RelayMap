"""Synthetic owner displays: printed lines, every native field, and hard holds."""

import json
import unittest
from copy import deepcopy
from itertools import repeat
from pathlib import Path
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.nxos_owner_audit import audit_nxos_owner_table


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
BRIEF = "interfaces"
DETAIL = "ip_interfaces"
IP, EXTRA = "192.0.2.8", "192.0.2.9"
HEAD = b'IP Interface Status for VRF "default"'
COLUMNS = b"Interface            IP Address      Interface Status\n"
BRIEF_HEAD = HEAD + b"(1)\n" + COLUMNS
LINE = b"Vlan18               192.0.2.8       protocol-up/link-up/admin-up\n"
BLOCK = b"Vlan18, Interface status: protocol-up/link-up/admin-up, iod: 5,\n"
PRIMARY = b"  IP address: 192.0.2.8, IP subnet: 192.0.2.0/24 route-preference: 0, tag: 0\n"
SECONDARY = b"  IP address: 192.0.2.9, IP subnet: 192.0.2.0/24 secondary route-preference: 1, tag: 20\n"
END = b"  IP MTU: 1500 bytes (using link MTU)\n"
SIMPLE = BRIEF_HEAD + LINE
RICH = HEAD + b"\n" + BLOCK + PRIMARY + SECONDARY + END


def native(dataset, body):
    return parse("cisco_nxos", dataset, body)


def assess(dataset, body, addresses=(IP,)):
    return audit_nxos_owner_table(dataset, body, native(dataset, body), addresses=addresses)


class NexusOwnerAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.simple = native(BRIEF, SIMPLE)
        self.rich = native(DETAIL, RICH)

    def held(self, report, reason=None, *, status="unqualified"):
        self.assertEqual(report["status"], status)
        if reason:
            self.assertEqual(report["reason"], reason)
        self.assertEqual(report["witnesses"], [])
        self.assertNotIn("192.0.2.", json.dumps(report))
        self.assertNotIn("Vlan18", json.dumps(report))

    def test_packaged_miniature_examples_and_literal_scope(self):
        for key, rel, address, vrf, row, line in (
            (BRIEF, "forwarding/path/responses/fabric-b/interfaces.txt", "192.0.2.2", "default", 1, 3),
            (BRIEF, "lab/before/core-01/interfaces.txt", "198.51.100.1", "default", 2, 4),
            (DETAIL, "ip-interfaces/responses/blue-gw/ip_interfaces.txt", "198.51.100.1", "BLUE", 2, 6),
            (DETAIL, "routing/responses/red-gw/ip_interfaces.txt", "192.0.2.3", "RED", 1, 3),
        ):
            body = (EXAMPLES / rel).read_bytes()
            report = assess(key, body, addresses=(address,))
            self.assertEqual(report["status"], "qualified")
            self.assertEqual(report["raw_count"], report["parsed_count"])
            witness, = report["witnesses"]
            self.assertEqual((witness["address"], witness["vrf"], witness["role"]), (address, vrf, "primary"))
            self.assertEqual((witness["row_number"], witness["line_number"]), (row, line))
            self.assertTrue(address.encode() in body.splitlines()[line - 1])

    def test_primary_and_secondaries_share_a_native_row_not_a_physical_line(self):
        for ending in (b"\n", b"\r\n", b"\r\r\n"):
            text = RICH.replace(END, b"\n" + SECONDARY.replace(b"192.0.2.9", b"192.0.2.10") + END)
            body = text.replace(b"\n", ending)
            result = assess(DETAIL, body, addresses=iter((EXTRA, IP, IP, "192.0.2.10")))
            self.assertEqual(result, {
                "status": "qualified", "reason": None, "raw_count": 1, "parsed_count": 1,
                "witnesses": [
                    {"row_number": 1, "line_number": n, "interface": "Vlan18", "vrf": "default",
                     "address": address, "role": role}
                    for n, address, role in ((3, IP, "primary"), (4, EXTRA, "secondary"),
                                             (6, "192.0.2.10", "secondary"))
                ],
            })
            self.assertEqual(result, json.loads(json.dumps(result)))

    def test_only_requested_addresses_leave_the_helper(self):
        report = assess(DETAIL, RICH, addresses=(EXTRA,))
        self.assertEqual([w["address"] for w in report["witnesses"]], [EXTRA])
        self.assertNotIn(IP, json.dumps(report))
        for selected in ((), ("203.0.113.19",)):
            result = assess(DETAIL, RICH, addresses=selected)
            self.assertEqual(result["status"], "qualified")
            self.assertEqual(result["witnesses"], [])
        unassigned = SIMPLE.replace(IP.encode(), b"unassigned")
        self.assertEqual(assess(BRIEF, unassigned)["witnesses"], [])

    def test_unseen_duplicate_primary_is_lost_by_scalar_projection(self):
        visible = RICH.replace(SECONDARY, b"")
        hidden = visible.replace(PRIMARY, PRIMARY.replace(IP.encode(), EXTRA.encode()) + PRIMARY)
        self.assertEqual(native(DETAIL, visible), native(DETAIL, hidden))
        for target in ((IP,), (EXTRA,), ()):
            self.held(assess(DETAIL, hidden, addresses=target), "duplicate_primary")
        self.held(assess(DETAIL, visible.replace(PRIMARY, PRIMARY * 2)), "duplicate_primary")

    def test_accepted_legacy_tail_is_not_a_complete_owner_display(self):
        for key, original, changed, issue in (
            (BRIEF, SIMPLE, SIMPLE.rstrip() + b" 192.0.2.9\n", "unsupported_brief_row"),
            (DETAIL, RICH, RICH.replace(b"tag: 0", b"tag: 0 192.0.2.10"), "unsupported_address_line"),
            (DETAIL, RICH, RICH + END, "unsupported_interface_header"),
        ):
            rows = native(key, changed)
            self.assertEqual(rows, native(key, original))
            self.held(audit_nxos_owner_table(key, changed, rows, addresses=(IP,)), issue)

    def test_uncertain_or_contradictory_context_declines_entire_table(self):
        for changed in (
            RICH.replace(b"default", b""), RICH.replace(b"default", b"B L U E"),
            RICH.replace(PRIMARY, b""), RICH.replace(SECONDARY, SECONDARY * 2),
            RICH.replace(b"192.0.2.0/24", b"198.51.100.0/24"),
            RICH.replace(b"192.0.2.0/24", b"192.0.2.1/24"),
            RICH.replace(b"192.0.2.9", b"192.0.2.8"), RICH.replace(b"192.0.2.9", b"192.0.2.255"),
            RICH.replace(b"192.0.2.8", b"192.0.2.0"), RICH.replace(b"192.0.2.8", b"224.0.0.1"),
            RICH.replace(b"Vlan18", b"Vlan4095"), RICH.replace(b"tag: 20", b"tag: 4294967296"),
            RICH.replace(END, b"  IP unnumbered interface (Ethernet1/1)\n" + END),
            RICH.replace(END, b""), RICH + RICH, RICH + BLOCK + PRIMARY + END,
            RICH + b"unrecognized output\n", RICH + b"tracked but unsupported field\n",
        ):
            with self.subTest(body=changed):
                self.held(audit_nxos_owner_table(DETAIL, changed, self.rich, addresses=(IP,)))

    def test_wrong_scope_and_nonprojected_header_suffix_are_not_trusted(self):
        for changed in (
            SIMPLE.replace(b"default", b""), SIMPLE.replace(b"(1)", b"(17)"),
            SIMPLE.replace(b"(1)", b""), SIMPLE.replace(COLUMNS, b""),
            SIMPLE + LINE, SIMPLE + HEAD + b"(1)\n" + COLUMNS + LINE,
        ):
            self.held(audit_nxos_owner_table(BRIEF, changed, self.simple, addresses=(IP,)))
        for key, body, rows in ((BRIEF, SIMPLE, self.simple), (DETAIL, RICH, self.rich)):
            self.held(audit_nxos_owner_table(key, body.replace(b"default", b"BLUE"), rows, addresses=(IP,)),
                      "row_mismatch", status="mismatch")

    def test_native_schema_count_and_row_order(self):
        for key, body, original in ((BRIEF, SIMPLE, self.simple), (DETAIL, RICH, self.rich)):
            for column in original[0]:
                damaged = deepcopy(original)
                damaged[0][column] = None
                with self.subTest(key=key, column=column):
                    self.held(audit_nxos_owner_table(key, body, damaged, addresses=(IP,)),
                              "row_mismatch", status="mismatch")
            for changed in ([], original * 2):
                self.held(audit_nxos_owner_table(key, body, iter(changed), addresses=(IP,)),
                          "row_count_mismatch", status="mismatch")
        two = SIMPLE + LINE.replace(b"Vlan18", b"Vlan19")
        rows = native(BRIEF, two)
        self.held(audit_nxos_owner_table(BRIEF, two, reversed(rows), addresses=(IP,)),
                  "row_mismatch", status="mismatch")
        both = assess(BRIEF, two)
        self.assertEqual([w["interface"] for w in both["witnesses"]], ["Vlan18", "Vlan19"])

    def test_witness_budget_never_hides_an_unchecked_late_error(self):
        body = BRIEF_HEAD + b"".join(
            LINE.replace(b"Vlan18", f"Vlan{i}".encode()) for i in range(1, 257)
        )
        report = assess(BRIEF, body)
        self.assertEqual(report["status"], "qualified")
        self.assertEqual(len(report["witnesses"]), 256)
        long = body + LINE.replace(b"Vlan18", b"Vlan257")
        self.held(assess(BRIEF, long), "witness_limit")
        rows = native(BRIEF, long)
        self.held(audit_nxos_owner_table(BRIEF, long + b"invalid\n", rows, addresses=(IP,)),
                  "unsupported_brief_row")
        rows[-1]["vrf"] = "other"
        self.held(audit_nxos_owner_table(BRIEF, long, rows, addresses=(IP,)), "row_mismatch", status="mismatch")

    def test_requested_address_validation_and_framing(self):
        for addresses in (None, IP, b"", {}, [None], [True], ["::1"], ["0.0.0.0"],
                          ["255.255.255.255"], ["224.0.0.1"], ["192.0.2.8/24"]):
            self.held(audit_nxos_owner_table(BRIEF, SIMPLE, self.simple, addresses=addresses), "invalid_addresses")
        self.held(audit_nxos_owner_table(BRIEF, SIMPLE, self.simple, addresses=repeat(IP)), "address_limit")
        for bad in (None, {}, b"", "not rows"):
            self.held(audit_nxos_owner_table(BRIEF, SIMPLE, bad), "invalid_rows")
        self.held(audit_nxos_owner_table("inventory", SIMPLE, self.simple), "unsupported_dataset")
        for body in (None, b"", SIMPLE[:-1], SIMPLE + b"\r\r\r\n", SIMPLE + b"\xc2\xa0\n",
                     SIMPLE + b" " * 4097 + b"\n", SIMPLE + b"\x00\n"):
            self.held(audit_nxos_owner_table(BRIEF, body, self.simple, addresses=(IP,)))

    def test_underlying_integrity_exception_stays_a_hard_failure(self):
        def unreadable():
            yield self.simple[0]
            raise ValueError("underlying evidence changed")

        for body in (SIMPLE, SIMPLE + b"bad\n", b"wrong first line\n"):
            with self.assertRaisesRegex(ValueError, "underlying evidence changed"):
                audit_nxos_owner_table(BRIEF, body, unreadable(), addresses=(IP,))


if __name__ == "__main__":
    unittest.main()
