"""Private migration worksheet: rendered roles, data minimization and exact saved receipts."""

from collections import Counter
from copy import deepcopy
from html.parser import HTMLParser
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import digest, encode
from relaymap.migration_worksheet_report import render_migration_worksheet

_A, _B, _OLD = "1" * 32, "2" * 32, "3" * 32
_PRIVATE_IP = "198.51.100.82"
_PRIVATE_MAC = "02:00:00:fe:00:82"
_PRIVATE_BODY = "ORIGINAL TEXT /private/operator/input secret-serial-1"


def _receipt(device, dataset, run, *, earlier=False):
    ref = {"device": device, "dataset": dataset, "snapshot": run, "sha256": "d" * 64,
           "origin_snapshot": _OLD if earlier else run, "origin_snapshot_sha256": "9" * 64 if earlier else None,
           "kind": "native_table_receipt" if earlier else "raw_field_receipt",
           "basis": "retained" if earlier else "current", "row": None if earlier else 3,
           "device_number": 1, "result_number": 4, "raw_body": _PRIVATE_BODY}
    lines = {"ports": {"header_line": 2, "status_line": 4},
             "switchports": {"name_line": 7, "mode_line": 10, "membership_line": 16, "membership_end_line": 17}}
    ref["raw_lines"] = {} if earlier else lines.get(dataset, {"row_line": 10})
    return ref


def _fact(value, ref):
    return {"state": "recorded", "value": value, "reason": None, "receipt": ref}


def _side(device, run, port, switchport, *, scope="lab-reviewed", vlan=381, member="listed", status="connected"):
    return {"selection": {"device": device, "port": port, "switchport": switchport, "vlan": vlan, "l2_scope": scope},
            "status": "recorded_fields", "reason": None, "basis": "current", "origin_snapshot": run,
            "label_basis": "paired",
            "port_status": _fact({"status": status, "vlan_id": "trunk", "type": _PRIVATE_BODY}, _receipt(device, "ports", run)),
            "switchport_membership": _fact({"membership": member, "mode": "trunk", "source_field": "trunking_vlans"},
                                             _receipt(device, "switchports", run))}


def _row(label, source, target, *, endpoint=None, marks=()):
    if endpoint is None:
        endpoint = {"selection": None, "status": "not_selected", "reason": None,
                    "observed_candidate": None, "local_label_kind": None, "locators": []}
    a, b = source["selection"], target["selection"]
    return {"id": label, "source": source, "target": target, "source_endpoint": endpoint,
            "status": "needs_review" if any(m["effect"] == "hold" for m in marks) else "reviewed_fields_recorded",
            "mapping": {"status": "unique_declared_mapping", "conflicting_row_ids": []},
            "review_marks": list(marks), "declared_relation": {
                "scope_labels": "same_declared_label" if a["l2_scope"] == b["l2_scope"] else "different_declared_labels",
                "vlan_numbers": "same_declared_vlan_number" if a["vlan"] == b["vlan"] else "different_declared_vlan_numbers",
                "equivalence": "not_established",
            }}


def _model(rows=None):
    if rows is None:
        endpoint = {"selection": {"address": _PRIVATE_IP, "arp_context": "default"},
                    "status": "recorded_source_learned_label", "reason": None,
                    "observed_candidate": {"device": "lab-nexus", "port": "Eth1/17", "mac": _PRIVATE_MAC, "vlan": 381,
                                           "arp_context": "default"},
                    "local_label_kind": "selected_trunk_local_learned_label",
                    "locators": [_receipt("lab-nexus", k, _A) for k in ("arp", "mac")]}
        first = _row("CABLE-LAB-01", _side("lab-nexus", _A, "Eth1/17", "Ethernet1/17"),
                     _side("lab-ios", _B, "Gi1/0/1", "Gi1/0/1"), endpoint=endpoint)
        another = _side("lab-nexus", _A, "Eth1/18", "Ethernet1/18", status="disabled", scope="source-other")
        another["switchport_membership"] = {"state": "unknown", "value": None, "reason": "earlier_or_recovered",
                                           "receipt": _receipt("lab-nexus", "switchports", _A, earlier=True)}
        another["status"], another["reason"] = "needs_review", "earlier_or_recovered"
        second = _row("CABLE-LAB-02", another, _side("lab-ios", _B, "Gi1/0/2", "Gi1/0/2", member="unlisted", vlan=20),
                      marks=[{"side": "source", "code": "earlier_or_recovered", "effect": "hold"},
                             {"side": "source", "code": "recorded_port_status_other_than_connected", "effect": "observation"},
                             {"side": "target", "code": "selected_vlan_unlisted_in_saved_field", "effect": "hold"}])
        rows = [first, second]
    counts = Counter(row["status"] for row in rows)
    by_ep = Counter(row["source_endpoint"]["status"] for row in rows)
    norm = {"schema": 1, "source_snapshot_sha256": "a" * 64, "target_snapshot_sha256": "b" * 64,
            "rows": [{"id": r["id"], "source": r["source"]["selection"], "target": r["target"]["selection"],
                     "source_endpoint": r["source_endpoint"]["selection"]} for r in rows]}
    return {"schema": 1, "kind": "saved_migration_worksheet",
            "status": "needs_review" if counts["needs_review"] else "reviewed_fields_recorded",
            "source": {"sha256": "a" * 64, "snapshot": _A, "method": "files"},
            "target": {"sha256": "b" * 64, "snapshot": _B, "method": "files"},
            "plan_sha256": digest(encode(norm)), "plan_file_sha256": "f" * 64, "statement_scope": _PRIVATE_BODY,
            "rows": rows, "counts": {
                "rows": len(rows), "reviewed_fields_recorded": counts["reviewed_fields_recorded"],
                "needs_review": counts["needs_review"], "mapping_conflicts": sum(
                    r["mapping"]["status"] != "unique_declared_mapping" for r in rows),
                "source_learned_labels": by_ep["recorded_source_learned_label"],
                "source_endpoint_unselected": by_ep["not_selected"], "source_endpoint_needs_review": by_ep["needs_review"],
            }}


def _card(page, i):
    return page.split(f'id="row-{i}"'.encode(), 1)[1].split(b"</article>", 1)[0]


class _Layout(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.tags = []
        self.feed(page.decode())

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


class MigrationWorksheetReportTests(TestCase):
    def test_known_and_held_facts_keep_exact_source_and_target_roles(self):
        example = _model()
        with (patch("socket.socket", side_effect=AssertionError("renderer must be offline")),
              patch("builtins.open", side_effect=AssertionError("renderer must not read files"))):
            page = render_migration_worksheet(example)
        self.assertEqual(example, _model())
        self.assertEqual(page, render_migration_worksheet(deepcopy(example)))
        one, two = _card(page, 1), _card(page, 2)
        for token in (b"Source plan role", b"Target plan role", b"Eth1/17", b"Ethernet1/17", b"Gi1/0/1",
                      b"declared VLAN numbers match", b"Equivalent L2 scope is not established",
                      b"Recorded source-local learned label", b"source-local trunk observation",
                      b"no target-port or endpoint-move evidence", b"One-based native result row",
                      b"Physical line in saved response", b"Saved source ARP display", b"Saved source MAC forwarding table"):
            self.assertIn(token, one)
        self.assertIn(b"Unknown", two)
        self.assertIn(b"Retained earlier evidence", two)
        self.assertIn(b"Earlier source snapshot SHA-256", two)
        self.assertIn(b"Saved table reference only", two)
        self.assertIn(b"Recorded field", two)
        self.assertIn(b"unlisted", two)
        self.assertIn(b"Check needed", two)
        self.assertIn(b"Saved observation", two)
        self.assertIn(b"Do not use this worksheet as a change approval.", page)

    def test_static_html_has_internal_links_full_scope_and_no_address_or_body(self):
        outcome = _model()
        outcome["rows"][1]["source"]["selection"]["l2_scope"] = _PRIVATE_IP
        page = render_migration_worksheet(_model(outcome["rows"]))
        for secret in (_PRIVATE_IP, _PRIVATE_MAC, _PRIVATE_BODY, "secret-serial-1"):
            self.assertNotIn(secret.encode(), page)
        self.assertIn(b"Address-like label withheld", page)
        self.assertIn(b"Exact migration plan file SHA-256", page)
        self.assertIn(b"Canonical migration plan SHA-256", page)
        self.assertIn(b"default-src 'none'", page)
        self.assertIn(b":focus-visible", page)
        layout = _Layout(page)
        ids = {a["id"] for _, a in layout.tags if "id" in a}
        self.assertFalse({name for name, _ in layout.tags} & {"script","img","image","iframe","form","object","link"})
        for _, attrs in layout.tags:
            self.assertNotIn("src",attrs)
            if "href" in attrs:
                self.assertTrue(attrs["href"].startswith("#"))
                self.assertIn(attrs["href"][1:],ids)

    def test_rejects_cross_side_receipt_bad_pin_and_unsafe_advancement_of_held_roles(self):
        for bad in ("file_pin", "plan_pin", "linked_l2", "foreign_origin", "raw_field", "recorded_target", "scope", "denominator"):
            fixture = _model()
            if bad == "file_pin":
                fixture["plan_file_sha256"] = "?"
            elif bad == "plan_pin":
                fixture["plan_sha256"] = "0" * 64
            elif bad == "linked_l2":
                fixture["rows"][0]["declared_relation"]["equivalence"] = "established"
            elif bad == "foreign_origin":
                fixture["rows"][0]["target"]["port_status"]["receipt"]["origin_snapshot"] = _A
            elif bad == "raw_field":
                fixture["rows"][0]["source"]["port_status"]["receipt"]["raw_lines"] = {}
            elif bad == "recorded_target":
                fixture["rows"][1]["status"] = "reviewed_fields_recorded"
            elif bad == "scope":
                fixture["rows"][0]["source"]["selection"]["l2_scope"] = "other-reviewed-scope"
            elif bad == "denominator":
                fixture["counts"]["rows"] = 1
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                render_migration_worksheet(fixture)

    def test_twenty_four_declared_rows_remain_in_original_order(self):
        source = _model()["rows"]
        rows = []
        for i in range(24):
            item = deepcopy(source[i % 2])
            item["id"] = f"ROW-{i+1:02}"
            rows.append(item)
        page = render_migration_worksheet(_model(rows))
        self.assertEqual(sum(tag == "article" and attrs.get("id", "").startswith("row-")
                             for tag, attrs in _Layout(page).tags), 24)
        self.assertIn(b"24 declared plan rows", page)
        self.assertIn(b"ROW-01", _card(page, 1))
        self.assertIn(b"ROW-24", _card(page, 24))
        self.assertLess(len(page), 192 << 10)

    def test_real_cli_html_and_values_only_csv_respond_to_the_same_pinned_two_run_plan(self):
        if find_spec("tests.test_migration_worksheet_entry") is None:
            self.skipTest("Shipped worksheet entries and fixture are not present in this checkout")
        from tests.test_migration_worksheet_entry import MigrationWorksheetEntryTests

        cls = MigrationWorksheetEntryTests
        try:
            cls.setUpClass()
            fixture = cls()
            with TemporaryDirectory(prefix="private worksheet html ") as tmp:
                output = Path(tmp) / "Saved worksheet.html"
                csv_file = Path(tmp) / "Saved worksheet.csv"
                original = {f: digest(f.read_bytes()) for run in (fixture.source, fixture.target)
                            for f in run.rglob("*") if f.is_file()}
                code, result, reason = fixture.inspect(page=output)
                self.assertEqual((code, reason), (2, ""))
                page = output.read_bytes()
                self.assertEqual(page, render_migration_worksheet(result))
                self.assertEqual(fixture.inspect(csv_path=csv_file)[1], result)
                self.assertEqual(fixture.inspect()[1], result)
                self.assertIn(b"recorded", _card(page, 1).lower())
                self.assertIn(b"unlisted", _card(page, 2))
                self.assertNotIn(_PRIVATE_IP.encode(), page)
                self.assertNotIn(_PRIVATE_MAC.encode(), page)
                for root in (fixture.source, fixture.target):
                    blocked = root / "no worksheet written here.html"
                    self.assertEqual(fixture.inspect(page=blocked)[0], 1)
                    self.assertFalse(blocked.exists())
                self.assertEqual(fixture.inspect(page=output)[0], 1)
                self.assertEqual(output.read_bytes(), page)
                self.assertEqual(original, {f: digest(f.read_bytes()) for run in (fixture.source, fixture.target)
                                           for f in run.rglob("*") if f.is_file()})
        finally:
            cls.doClassCleanups()
