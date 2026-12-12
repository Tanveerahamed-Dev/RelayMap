"""Traceability and unknowns in the mixed-vendor lab and controlled variants."""

import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from relaymap.analysis import compare, lookup
from relaymap.changes import changes
from relaymap.checks import assurance, columns, evaluate, validate_rules
from relaymap.cli import main
from relaymap.endpoint import locate
from relaymap.engine import Files, run, verify
from relaymap.facts import BGP_FIELDS, INTERFACE_FIELDS, VERSION_FIELDS, inventory_facts
from relaymap.inventory import inventory, read_json
from relaymap.paths import adjacency, route_candidates
from relaymap.topology import circuits, links

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
DESTINATION = "198.51.100.55"


def dataset(snapshot, name, key):
    device = next(d for d in snapshot["devices"] if d["name"] == name)
    return next(r for r in device["results"] if r["dataset"] == key)


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.base = Path(directory.name)
        cls.rules = read_json(LAB / "checks.json")
        devices = inventory(read_json(LAB / "inventory.json"))
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            for name in ("before", "after"):
                out = cls.base / name
                snap = run(devices, Files(LAB / name), out)
                if verify(out) != snap:
                    raise AssertionError("different replay")
                setattr(cls, name, snap)

    def test_verified_schema_columns_for_all_bindings(self):
        for p, fields in VERSION_FIELDS.items():
            self.assertLessEqual(set(filter(None, fields)), set(columns(p, "version")), p)
        for p, fields in BGP_FIELDS.items():
            key = "bgp_neighbors" if p == "cisco_xr" else "bgp"
            self.assertLessEqual(set(filter(None, fields)), set(columns(p, key)), p)
        for (p, key), fields in INTERFACE_FIELDS.items():
            names = [*fields[:-1], *fields[-1]]
            self.assertLessEqual(set(filter(None, names)), set(columns(p, key)), (p, key))

    def test_mixed_lab_provenance_and_inventory(self):
        for snap, successes, row_count in [(self.before, 51, 101), (self.after, 49, 97)]:
            results = [r for d in snap["devices"] for r in d["results"]]
            self.assertEqual(len(results), 51)
            self.assertEqual(sum(r["status"] == "ok" for r in results), successes)
            self.assertEqual(sum(len(r["rows"]) for r in results), row_count)
            self.assertEqual([d["depth"] for d in snap["devices"]], [0, 1, 1, 1, 1, 1])
            facts = inventory_facts(snap)
            self.assertEqual([len(facts[k]) for k in ("devices", "components", "interfaces", "addresses", "peers")],
                             [6, 6, 32, 8, 4])
            self.assertFalse(facts["identity_review"])
            for category in ("components", "interfaces", "addresses", "peers"):
                for row in facts[category]:
                    raw = dataset(snap, row["device"], row["dataset"])
                    self.assertEqual(row["sha256"], raw["sha256"])
                    self.assertTrue(1 <= row["row"] <= len(raw["rows"]))
            self.assertEqual(facts["devices"][0]["serials"], ["SIMCORE0001"])
            self.assertNotIn("SIMSLOT0001", facts["devices"][0]["serials"])
            self.assertEqual(facts["devices"][1]["reported_names"], ["border-01", "border-01.example"])
            self.assertEqual(facts["devices"][2]["serials"], ["SIMLAB0031"])

    def test_aliases_and_serial_collisions_are_reviewed_without_merging(self):
        snap = copy.deepcopy(self.before)
        a = dataset(snap, "floor-01", "version")["rows"][0]
        b = dataset(snap, "floor-02", "version")["rows"][0]
        b["serial"], b["hostname"] = a["serial"], a["hostname"]
        addr = dataset(snap, "floor-02", "interfaces")["rows"][0]
        addr["ip_address"] = "192.0.2.11"
        facts = inventory_facts(snap)
        self.assertEqual(len(facts["devices"]), 6)
        self.assertEqual({x["kind"] for x in facts["identity_review"]},
                         {"shared_serial", "shared_name", "shared_address", "login_address_elsewhere"})
        self.assertEqual(len([x for x in facts["addresses"] if x["address"] == "192.0.2.11"]), 2)

    def test_lldp_detail_and_summary_unique_only(self):
        snap = copy.deepcopy(self.before)
        ext = dataset(snap, "floor-02", "lldp_summary")
        detail = dataset(snap, "floor-02", "lldp")
        self.assertFalse(detail["rows"][0]["local_interface"])

        def current():
            return next(l for l in links(snap["devices"]) if l["source"] == "floor-02")

        self.assertEqual(current()["local_port_source"], "summary")
        self.assertEqual(current()["support"]["sha256"], ext["sha256"])
        self.assertEqual(current()["local_port"], "Gi1/0/24")
        ext["rows"].append(ext["rows"][0])
        self.assertEqual(current()["local_port_source"], "ambiguous")
        self.assertFalse(current()["local_port"])
        ext["rows"].pop()
        ext["rows"][0]["neighbor_name"] = "core"
        self.assertFalse(current()["local_port"])
        ext["rows"][0]["neighbor_name"] = "core-01"
        detail["rows"][0]["local_interface"] = "Gi1/0/2"
        self.assertEqual(current()["local_port_source"], "disagreement")
        self.assertEqual(current()["local_port"], "Gi1/0/2")

    def test_path_has_port_evidence_and_incomplete_link_is_not_loss(self):
        before = adjacency(self.before, "lab-01", "floor-02")
        self.assertEqual(before["devices"], ["lab-01", "core-01", "floor-02"])
        self.assertEqual(len(circuits(self.before["links"])), 5)
        for link in before["hops"]:
            self.assertTrue(link["both_ends"])
            self.assertEqual(len(link["observations"]), 2)
        self.assertEqual(adjacency(self.after, "lab-01", "floor-02")["status"], "no_observed_chain")
        relaxed = adjacency(self.after, "lab-01", "floor-02", one_sided=True)
        self.assertEqual(relaxed["status"], "one_sided_chain")
        self.assertEqual(relaxed["hops"][0]["from_port"], "ge-0/0/0")

    def test_candidate_path_ends_on_connected_route_instead_of_self_loop(self):
        before = route_candidates(self.before, "border-01", DESTINATION)
        branch, = before["branches"]
        self.assertEqual(branch["stop"], "connected_route")
        self.assertEqual([s["device"] for s in branch["steps"]], ["border-01", "core-01"])
        self.assertEqual(branch["steps"][0]["owners"][0]["interface"], "Vlan10")
        self.assertIsNone(branch["steps"][-1]["via"])
        after = route_candidates(self.after, "border-01", DESTINATION)
        self.assertEqual(after["branches"][0]["stop"], "no_captured_match")
        limited = route_candidates(self.before, "border-01", DESTINATION, max_hops=1)
        self.assertEqual(limited["branches"][0]["stop"], "hop_limit")
        with self.assertRaises(ValueError):
            route_candidates(self.after, "border-01", DESTINATION, max_hops=0)

    def test_route_owner_requires_real_interface_not_just_login_ip(self):
        snap = copy.deepcopy(self.before)
        rows = dataset(snap, "core-01", "interfaces")["rows"]
        original = rows.pop(0)
        branch, = route_candidates(snap, "border-01", DESTINATION)["branches"]
        self.assertEqual(branch["stop"], "next_hop_unobserved")
        rows.extend([original, {**original, "interface": "Vlan20"}])
        branch, = route_candidates(snap, "border-01", DESTINATION)["branches"]
        self.assertEqual(branch["stop"], "ambiguous_owner")
        rows.pop()
        original["vrf"] = "other"
        branch, = route_candidates(snap, "border-01", DESTINATION)["branches"]
        self.assertEqual(branch["stop"], "scope_unconfirmed")

    def test_equal_prefix_branches_and_recursion_bound(self):
        snap = copy.deepcopy(self.before)
        routes = dataset(snap, "border-01", "routes")["rows"]
        entry = next(r for r in routes if r["network"] == "198.51.100.0")
        routes.append({**entry, "next_hop": ["192.0.2.99"]})
        found = lookup(snap, "border-01", DESTINATION)
        self.assertEqual(len(found["rows"]), 2)
        self.assertEqual(found["prefix_length"], 24)
        result = route_candidates(snap, "border-01", DESTINATION)
        self.assertEqual({r["stop"] for r in result["branches"]}, {"connected_route", "next_hop_unobserved"})
        routes.extend([entry] * 4)
        with patch("relaymap.paths.LIMIT", 3):
            result = route_candidates(snap, "border-01", DESTINATION)
            self.assertTrue(result["truncated"])
            self.assertLessEqual(len(result["branches"]), 3)
        routes[:] = [{**entry, "next_hop": ["192.0.2.21"]}]
        dataset(snap, "border-01", "routes")["rows"][0]["vrf"] = ""
        result = route_candidates(snap, "border-01", DESTINATION)
        self.assertEqual(result["branches"][0]["stop"], "repeated_device")

    def test_comparison_separates_timer_rows_and_incomparable_evidence(self):
        result = changes(self.before, self.after)
        self.assertEqual((result["before"], result["after"]), (self.before["id"], self.after["id"]))
        self.assertEqual(result["summary"], {"timers_only": 1, "rows_changed": 6, "unchanged": 42,
                                             "coverage_lost": 2})
        self.assertTrue(any(x["dataset"] == "arp" and x["kind"] == "timers_only" for x in result["datasets"]))
        for item in result["datasets"]:
            if item["kind"] == "coverage_lost":
                self.assertNotIn("removed", item)
        self.assertEqual(len(compare(self.before, self.after)["changed"]), 7)
        self.assertEqual(len(compare(self.before, self.after)["not_comparable"]), 2)

    def test_same_endpoint_rename_and_inconsistent_serial(self):
        followup = copy.deepcopy(self.before)
        followup["devices"][0]["name"] = "new-label"
        delta = changes(self.before, followup)
        self.assertEqual(delta["summary"], {"unchanged": 51})
        self.assertEqual(delta["inventory"][0]["kind"], "inventory_label_changed")
        dataset(followup, "new-label", "version")["rows"][0]["serial"] = "SYNTHETIC-REPLACEMENT"
        delta = changes(self.before, followup)
        self.assertEqual(delta["inventory"][0]["kind"], "serial_set_changed")
        self.assertTrue(all(r["device"] != "new-label" for r in delta["datasets"]))

    def test_exact_mac_search_and_review_candidates(self):
        for data, expected in [(self.before, "floor-01"), (self.after, "floor-02")]:
            result = locate(data, DESTINATION)
            self.assertEqual(result["status"], "partial")
            self.assertEqual([m["device"] for m in result["mac"]], ["core-01", expected])
            self.assertEqual(result["mac"][1]["ports"], ["Gi1/0/7"])
            self.assertEqual(locate(data, "0200-0000-0055")["mac"], locate(data, "02:00:00:00:00:55")["mac"])
        self.assertEqual(assurance(self.before)["review"], [])
        checks = assurance(self.after)
        self.assertEqual(len(checks["gaps"]), 2)
        self.assertEqual([r["check"] for r in checks["review"]].count("bgp_transitional_state"), 2)
        self.assertEqual([r["check"] for r in checks["review"]].count("neighbor_review"), 1)

    def test_operator_checks_distinguish_unknown_from_failed(self):
        self.assertEqual(evaluate(self.before, self.rules)["summary"], {"pass": 6})
        result = evaluate(self.after, self.rules)
        self.assertEqual(result["summary"], {"pass": 3, "fail": 1, "unknown": 2})
        self.assertEqual(result["evaluations"][0]["reason"], "noncomparable_values")
        self.assertEqual(result["evaluations"][2]["reason"], "missing_capture")
        rule = {**self.rules["checks"][0], "where": {"bgp_neigh": "192.0.2.99"}}
        case = evaluate(self.before, {"checks": [rule]})["evaluations"][0]
        self.assertEqual((case["state"], case["reason"]), ("unknown", "no_matching_rows"))
        rule["devices"] = ["absent"]
        self.assertEqual(evaluate(self.before, {"checks": [rule]})["summary"], {"unknown": 1})
        for change in [{"column": "?"}, {"test": "?"}, {"where": {"?": ""}},
                       {"expect": True}, {"expect": []}, {"devices": []}, {"expression": ""}]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_rules({"checks": [{**rule, **change}]})

    def test_operator_cli_is_offline_and_replays_before_analysis(self):
        cases = [
            (["fields", "cisco_ios", "lldp"], 0),
            (["inventory", "before", "--table", "peers"], 0),
            (["assurance", "before"], 0),
            (["assurance", "after"], 2),
            (["changes", "before", "after"], 2),
            (["path", "after", "floor-02", "lab-01"], 2),
            (["path", "before", "floor-02", "lab-01"], 0),
            (["explain", "before", "border-01", DESTINATION], 0),
            (["explain", "after", "border-01", DESTINATION], 2),
            (["check", "before", str(LAB / "checks.json")], 0),
            (["check", "after", str(LAB / "checks.json")], 3),
        ]
        for argv, code in cases:
            with (self.subTest(argv=argv), redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()),
                  patch("socket.socket", side_effect=AssertionError("network"))):
                args = [str(self.base / k) if k in {"before", "after"} else k for k in argv]
                self.assertEqual(main(args), code)
                self.assertTrue(json.loads(stdout.getvalue()))
