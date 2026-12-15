"""Exercise the UDLD membership proof with projected rows from offline examples."""

import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import recorded_udld as reader
from relaymap.archive_reader import MAX_EVENTS, encoded, sha
from relaymap.catalog import parse
from relaymap.recorded_udld_inventory import confirm
from tests.test_recorded_udld import bank, body, panel

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def receipt(rows, event=3):
    return {"event": event, "rows": rows, "rows_sha256": sha(encoded(rows))}


def inventory(labels, *, switch=False, event=3):
    sample = EXAMPLES / (
        "switching/responses/core-01/switchports.txt"
        if switch
        else "ip-interfaces/responses/gateway/ip_interfaces.txt"
    )
    model = parse("cisco_ios", sample.stem, sample.read_bytes())[0]
    return receipt([{**model, "interface": name} for name in labels], event)


class Membership(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )
        self.data = body()
        self.rows = reader.parse(self.data)
        self.labels = [f"Ethernet0/{n}" for n in range(4)]
        self.ip = inventory(self.labels)
        self.switch = inventory(
            [r["interface"] for r in self.rows], switch=True, event=6
        )
        self.failed = {"event": 2, "status": "interface_layout_unconfirmed"}

    def rejected(self, ips=(), switches=(), event=8):
        with self.assertRaisesRegex(ValueError, "^udld_inventory_[a-z_]+$"):
            confirm(self.data, self.rows, event, ips, switches)

    def test_earlier_ip_table_is_primary_even_with_a_partial_switch_list(self):
        extras = ["Vlan23", "Port-channel1", "Tunnel10", "Loopback0"]
        full = inventory([*extras, *reversed(self.labels)])
        subset = receipt(self.switch["rows"][1:], event=6)
        proof = confirm(self.data, self.rows, 8, (full,), (subset,))
        self.assertEqual(
            proof,
            {
                "basis": "ip_interfaces",
                "inventory_event": 3,
                "inventory_sha256": full["rows_sha256"],
                "inventory_rows": 8,
                "linked_rows": 4,
                "subblock_rows": 0,
                "abbreviation_rows": 4,
                "excluded_rows": 4,
            },
        )
        self.assertNotIn(b"Ethernet", encoded(proof))
        self.assertEqual(
            proof,
            confirm(
                self.data,
                self.rows,
                8,
                (full,),
                ({"event": 5, "status": "recorded_incomplete_section"},),
            ),
        )

    def test_literal_fallback_needs_all_labels_and_a_later_success(self):
        switch = inventory(
            [row["interface"] for row in self.rows] + ["Po1"], switch=True, event=6
        )
        for previous in ((), (self.failed,)):
            proof = confirm(self.data, self.rows, 8, previous, (switch,))
            self.assertEqual(
                (proof["basis"], proof["inventory_event"]), ("switchports", 6)
            )
            self.assertEqual(proof["abbreviation_rows"], 0)
            self.assertEqual(proof["excluded_rows"], 1)
        self.rejected((self.failed,), ({**switch, "event": 1},))
        self.rejected((self.failed,), ({**switch, "event": 2},))
        self.rejected((self.failed,), (receipt(switch["rows"][1:], event=6),))
        self.rejected((), (inventory(self.labels, switch=True),))
        self.rejected((), (self.ip,))
        self.rejected((self.switch,), ())

    def test_both_member_orders_include_every_remark(self):
        for missing in (1, 2):
            data = body(panel(1, missing == 1), panel(2, missing == 2))
            rows = reader.parse(data)
            labels = [
                f"{kind}{member}/0/{i}"
                for member in (1, 2)
                for kind, count in (("GigabitEthernet", 28), ("TenGigabitEthernet", 2))
                for i in range(1, count + 1)
            ]
            full = inventory(labels + ["FastEthernet0"])
            proof = confirm(data, rows, 8, (full,))
            self.assertEqual(
                (
                    proof["linked_rows"],
                    proof["subblock_rows"],
                    proof["abbreviation_rows"],
                    proof["excluded_rows"],
                ),
                (30, 30, 60, 1),
            )
            short = [r["interface"] for r in rows] + reader.subblock_mentions(
                data, rows
            )
            literal = inventory(short, switch=True, event=6)
            self.assertEqual(
                confirm(data, rows, 8, (self.failed,), (literal,))["inventory_rows"], 60
            )
            for extra in (
                "FastEthernet00",
                "FastEthernet1",
                "FastEthernet0/0",
                "FastEthernet0.1",
            ):
                bad = inventory(labels + [extra])
                with self.assertRaisesRegex(
                    ValueError, "^udld_inventory_unsupported_label$"
                ):
                    confirm(data, rows, 8, (bad,))
            with self.assertRaisesRegex(ValueError, "^udld_inventory_mismatch$"):
                confirm(data, rows, 8, (), (receipt(literal["rows"][:-1]),))

    def test_no_fallback_on_a_conflict_or_modified_ip_receipt(self):
        for replacement in (
            "Ethernet0/5",
            "Et0/1",
            "Ethernet0/00",
            "Ethernet0/0.7",
            "Eth0/0",
            "ethernet0/0",
            "Ethernet0/0 ",
        ):
            changed = inventory([replacement, *self.labels[1:]])
            self.rejected((changed,), (self.switch,))
        for extra in (
            "Ethernet0/3",
            "Ethernet1/0",
            "Eth0/1",
            "Et0/1",
            "Ethernet0/1.2",
            "FastEthernet0",
            "GigabitEthernet0/1",
            "Vlan01",
        ):
            self.rejected((inventory(self.labels + [extra]),), (self.switch,))
        shorter = receipt(self.ip["rows"][:-1])
        self.rejected((shorter,), (self.switch,))
        self.rejected(({**self.ip, "rows_sha256": "0" * 64},), (self.switch,))

    def test_no_receipt_or_ambiguous_refresh(self):
        self.rejected()
        self.rejected((self.failed,))
        self.rejected((), (self.failed,))
        self.rejected((self.ip, self.ip), (self.switch,))
        self.rejected((self.failed, self.ip), (self.switch,))
        self.rejected((self.ip, {**self.failed, "event": 5}), (self.switch,))
        self.rejected((), (self.failed, self.switch))
        self.rejected((self.ip,), ({**self.switch, "event": 3},))
        for malformed in (None, [], [self.ip], (None,), ({"event": 3},), ({},)):
            self.rejected(malformed, (self.switch,))
        for event in (False, 0, -1, 8, 12, "2"):
            self.rejected(({**self.ip, "event": event},), (self.switch,))
        for target in (True, 0, 1, 2, 3, MAX_EVENTS + 1):
            self.rejected((self.ip,), event=target)
        for status in (None, 1, "", "parsed", "not_an_archive_outcome"):
            self.rejected(({**self.failed, "status": status},), (self.switch,))

    def test_receipt_shape_and_projection_checks(self):
        source = self.ip["rows"][0]
        for changed in (
            None,
            {},
            {"interface": self.labels[0]},
            {**source, "interface": False},
            {**source, "ip_address": ""},
            {**source, "ip_helper": [None]},
            {**source, "ip_helper": [""] * 257},
            {**source, "vrf": " " * 513},
            {**source, "link_status": "\t"},
        ):
            self.rejected((receipt([changed, *self.ip["rows"][1:]]),), (self.switch,))
        for records in ((), [], [source] * 4097):
            self.rejected((receipt(records),), (self.switch,))
        self.rejected(({**self.ip, "status": "reported_error"},), (self.switch,))
        with self.assertRaisesRegex(ValueError, "^udld_inventory_projection$"):
            confirm(self.data, list(reversed(self.rows)), 8, (self.ip,))

    def test_missed_complete_bank_remains_locally_valid_but_fails_the_join(self):
        complete = body(bank(0), bank(1))
        prior = inventory(self.labels + [f"Ethernet1/{n}" for n in range(4)])
        self.assertEqual(
            confirm(complete, reader.parse(complete), 8, (prior,))["linked_rows"], 8
        )
        self.assertTrue(complete.startswith(self.data))
        self.rejected((prior,), (self.switch,))
