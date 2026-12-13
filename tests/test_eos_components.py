"""Aggregate port counts must not create individual components."""

import unittest

from relaymap.eos_inventory import port_summary
from relaymap.facts import components
from tests.test_eos_inventory import SAMPLE, inventory
from tests.test_eos_physical import capture, earlier_display, read


class EosComponents(unittest.TestCase):
    def test_aggregate_rows_keep_their_number_without_inflating_components(self):
        for rows, aggregates in (
            (inventory(SAMPLE), [2, 3, 4]),
            (read(capture()), [7, 8, 9]),
            (read(earlier_display()), [6, 7]),
        ):
            with self.subTest(positions=aggregates):
                item = {
                    "name": "box",
                    "platform": "arista_eos",
                    "results": [
                        {
                            "dataset": "inventory",
                            "status": "ok",
                            "rows": rows,
                            "sha256": "0" * 64,
                        }
                    ],
                }
                self.assertEqual(
                    [pos for pos, row in enumerate(rows, 1) if port_summary(row)],
                    aggregates,
                )
                actual = list(components(item))
                self.assertEqual(
                    [r["row"] for r in actual],
                    [i for i in range(1, len(rows) + 1) if i not in aggregates],
                )
                self.assertEqual(len(actual) + len(aggregates), len(rows))
                self.assertEqual(
                    len(list(components({**item, "platform": "cisco_ios"}))), len(rows)
                )

    def test_component_identity_and_unrecognized_types_are_retained(self):
        row = inventory(SAMPLE)[1]
        self.assertEqual(port_summary(row), ("Management", 1))
        for key, value in (
            ("pid", "line-card"),
            ("sn", "LAB"),
            ("vid", "1.1"),
            ("port", "1/2"),
            ("descr", "unrecognized"),
        ):
            self.assertIsNone(port_summary({**row, key: value}))
