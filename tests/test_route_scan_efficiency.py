"""Route candidate evidence must reuse only the exact winning lookup rows."""

from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from relaymap.analysis import lookup
from relaymap.pages import PAGE_ROWS, PagedRows, compact
from relaymap.paths import route_candidates


DEVICE = "edge"
DESTINATION = "198.51.100.20"


def row(network, length, *, vrf="", port="Vlan10"):
    return {
        "vrf": vrf, "network": network, "prefix_length": str(length),
        "protocol": "C", "nexthop_ip": "", "nexthop_if": port, "nexthop_vrf": "",
    }


def table(rows, *, dataset="routes", backup=(), sha="a"):
    return {
        "dataset": dataset, "status": "ok", "rows": rows, "sha256": sha * 64,
        "backup_rows": list(backup),
    }


def sample(*tables):
    return {"id": "d" * 32, "devices": [
        {"name": DEVICE, "host": "192.0.2.1", "platform": "cisco_ios",
         "results": list(tables)},
    ]}


class CountingRows(list):
    def __init__(self, values):
        super().__init__(values)
        self.passes = self.visits = 0

    def __iter__(self):
        self.passes += 1
        for value in super().__iter__():
            self.visits += 1
            yield value


class RouteScanEfficiency(unittest.TestCase):
    def test_two_passes_with_plain_rows_and_no_new_lookup_fields(self):
        rows = CountingRows([row("0.0.0.0", 0), row(DESTINATION, 32)])
        snap = sample(table(rows))
        view = route_candidates(snap, DEVICE, DESTINATION)
        self.assertEqual((rows.passes, rows.visits), (2, 4))
        self.assertEqual(view["branches"][0]["steps"][0]["row"], 2)
        plain = lookup(snap, DEVICE, DESTINATION)
        self.assertEqual((rows.passes, rows.visits), (4, 8))
        self.assertEqual(plain, {
            "device": DEVICE, "address": DESTINATION, "snapshot": snap["id"],
            "dataset": "routes", "vrf": "", "sha256": "a" * 64,
            "status": "matched", "prefix_length": 32, "rows": [rows[-1]],
        })

    def test_real_paged_rows_load_once_per_required_pass_and_keep_last_page_locator(self):
        with tempfile.TemporaryDirectory() as directory:
            total = 2 * PAGE_ROWS + 1
            values = [row("0.0.0.0", 0), *[row("192.0.2.0", 24)] * (total - 2),
                      row(DESTINATION, 32)]
            snap = sample(table(values))
            device = snap["devices"][0]
            compact(Path(directory), 0, device, create=True)
            paged = device["results"][0]["rows"]
            self.assertIsInstance(paged, PagedRows)
            original = PagedRows._load
            page_loads = []

            def counted(rows, page):
                page_loads.append((page.name, page.rows))
                return original(rows, page)

            with patch.object(PagedRows, "_load", counted):
                path = route_candidates(snap, DEVICE, DESTINATION)
            page_names = [entry["name"] for entry in paged.manifest()["pages"]]
            self.assertEqual([name for name, _ in page_loads], page_names * 2)
            self.assertEqual(sum(count for _, count in page_loads), total * 2)
            self.assertEqual(path["branches"][0]["steps"][0]["row"], total)

    def test_duplicate_winning_rows_keep_order_caps_backup_indexes_and_row_payload(self):
        exact = row(DESTINATION, 32)
        rows = [
            row("0.0.0.0", 0), exact, {**exact, "nexthop_if": "Vlan40"},
            exact, {**exact, "nexthop_if": "Vlan50"},
        ]
        snap = sample(table(rows, backup=[3]))
        direct = lookup(snap, DEVICE, DESTINATION)
        self.assertEqual(direct["rows"], [rows[1], rows[3], rows[4]])
        self.assertEqual(direct["backup_rows"], [3])
        path = route_candidates(snap, DEVICE, DESTINATION)
        self.assertEqual([view["steps"][0]["row"] for view in path["branches"]], [2, 4, 5])
        with patch("relaymap.paths.LIMIT", 2):
            bounded = route_candidates(snap, DEVICE, DESTINATION)
        self.assertTrue(bounded["truncated"])
        self.assertEqual([view["steps"][0]["row"] for view in bounded["branches"]], [2, 4])
        only_backup = sample(table([rows[0], exact], backup=[2]))
        self.assertEqual(lookup(only_backup, DEVICE, DESTINATION)["reason"], "backup_only")
        self.assertEqual(
            route_candidates(only_backup, DEVICE, DESTINATION)["branches"][0]["stop"],
            "backup_only",
        )

    def test_scope_guard_and_later_independent_query_remain_exact(self):
        named = table([row(DESTINATION, 32, vrf="BLUE")], dataset="routes.BLUE", sha="b")
        snap = sample(table([row(DESTINATION, 32, port="Vlan1")]), named)
        self.assertEqual(lookup(snap, DEVICE, DESTINATION)["reason"], "select_vrf")
        first = route_candidates(snap, DEVICE, DESTINATION, "BLUE")["branches"][0]
        self.assertEqual(first["steps"][0]["sha256"], "b" * 64)
        next_run = deepcopy(snap)
        next_run["devices"][0]["results"][1]["rows"][0]["nexthop_if"] = "Vlan99"
        next_run["devices"][0]["results"][1]["sha256"] = "c" * 64
        second = route_candidates(next_run, DEVICE, DESTINATION, "BLUE")["branches"][0]
        self.assertEqual(second["steps"][0]["interfaces"], ["Vlan99"])
        self.assertEqual(second["steps"][0]["sha256"], "c" * 64)
        overlap = deepcopy(snap)
        overlap["devices"][0]["results"][0]["rows"][0]["vrf"] = "BLUE"
        self.assertEqual(lookup(overlap, DEVICE, DESTINATION, "BLUE")["reason"],
                         "overlapping_route_tables")

    def test_nonidentical_tables_use_legacy_choice_caller(self):
        # A raw internal caller can supply two records with a duplicate
        # dataset key. This is outside the verified plan, but the original
        # first/last selector split is retained instead of reusing foreign rows.
        first = table([row(DESTINATION, 32, vrf="BLUE", port="Vlan1")],
                      dataset="routes.BLUE", sha="a")
        last = table([row(DESTINATION, 32, vrf="BLUE", port="Vlan99")],
                     dataset="routes.BLUE", sha="b")
        snap = sample(first, last)
        self.assertEqual(lookup(snap, DEVICE, DESTINATION, "BLUE")["sha256"], "b" * 64)
        result = route_candidates(snap, DEVICE, DESTINATION, "BLUE")
        step = result["branches"][0]["steps"][0]
        self.assertEqual(step["sha256"], "a" * 64)
        self.assertEqual(step["interfaces"], ["Vlan1"])
