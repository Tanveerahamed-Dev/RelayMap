"""Capability claims describe selected saved observations, not vendor breadth."""

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from relaymap.engine import Files, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.observed_capability import MAX_INPUTS, summarize_observed_capabilities
from relaymap.pages import PagedRows, compact
from relaymap.workspace import (
    build_apic_demo, build_identification_demo, build_limit_demo, build_routeros_demo,
    build_vedge_demo, build_xr_demo,
)


LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
CORE = "core-01"


def cell(view, profile, dataset, *, section="direct"):
    return next(row for row in view[section] if (row["profile"], row["dataset"]) == (profile, dataset))


class ObservedCapabilities(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.root = Path(folder.name)
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            devices = inventory(read_json(LAB / "inventory.json"))
            baseline = cls.root / "base"
            run(devices, Files(LAB / "before"), baseline)
            cls.main = verify(baseline)
            refresh = cls.root / "refresh"
            run(devices, Files(LAB / "before"), refresh, refresh=baseline, selected=[CORE])
            cls.retained = verify(refresh)
            cls.other = {}
            for label, builder in (
                ("xr", build_xr_demo), ("routeros", build_routeros_demo),
                ("vedge", build_vedge_demo), ("named", build_limit_demo),
                ("controller", build_apic_demo), ("identification", build_identification_demo),
            ):
                out = cls.root / label
                builder(out)
                cls.other[label] = verify(out)

    def test_catalog_and_native_profiles_have_different_basis(self):
        result = summarize_observed_capabilities({
            "baseline": self.main, "Xr lab": self.other["xr"],
            "RouterOS lab": self.other["routeros"], "vEdge lab": self.other["vedge"],
        })
        self.assertEqual(result["status"], "recorded_matrix")
        self.assertGreater(result["counts"]["catalog_declared_cells"], 200)
        for profile in ("cisco_ios", "cisco_nxos", "arista_eos", "juniper_junos",
                        "cisco_xr", "mikrotik_routeros", "cisco_viptela"):
            with self.subTest(profile=profile):
                rows = [item for item in result["direct"] if item["profile"] == profile]
                self.assertTrue(rows)
                self.assertTrue(any(item["counts"].get("current_nonempty") for item in rows))
        unexercised = cell(result, "cisco_asa", "version")
        self.assertEqual((unexercised["catalog_state"], unexercised["state"],
                          unexercised["selection_count"]), ("declared", "not_exercised", 0))
        self.assertEqual(unexercised["counts"], {})
        self.assertIsNone(unexercised["evidence"])
        proof = cell(result, "cisco_nxos", "routes")["evidence"]
        device = self.main["devices"][proof["device_number"] - 1]
        route = device["results"][proof["result_number"] - 1]
        self.assertEqual(proof["sha256"], route["sha256"])
        self.assertEqual(proof["sha256_kind"], "raw_reply")
        self.assertEqual(proof["row_number"], 1)
        self.assertEqual(proof["row_count"], len(route["rows"]))
        self.assertNotIn("floor-02", json.dumps(result))
        self.assertNotIn("192.0.2.12", json.dumps(result))

    def test_aliases_share_one_saved_run_and_exact_manifest_identity(self):
        first = summarize_observed_capabilities({"June": self.main, "Baseline": self.main})
        second = summarize_observed_capabilities({"Baseline": deepcopy(self.main), "June": self.main})
        self.assertEqual(first, second)
        self.assertEqual(first["counts"]["aliases"], 1)
        self.assertEqual(first["counts"]["unique_snapshots"], 1)
        self.assertEqual(first["inputs"][0]["aliases"], ["June"])
        self.assertEqual(first["inputs"][0]["label"], "Baseline")
        changed = deepcopy(self.main)
        changed["finished"] = "conflicting-test"
        with self.assertRaisesRegex(ValueError, "same snapshot identity"):
            summarize_observed_capabilities({"A": self.main, "B": changed})

    def test_retained_and_recovered_records_do_not_inflate_current_counts(self):
        pair = summarize_observed_capabilities({"original": self.main, "refreshed": self.retained})
        original = cell(pair, "juniper_junos", "inventory")
        self.assertEqual(original["counts"], {"current_nonempty": 1, "retained": 1})
        self.assertEqual(original["evidence"]["snapshot"], self.main["id"])
        old_only = summarize_observed_capabilities({"refreshed": self.retained})
        held = cell(old_only, "juniper_junos", "inventory")
        self.assertEqual(held["counts"], {"retained": 1})
        self.assertEqual(held["state"], "earlier_only")
        self.assertEqual(held["evidence"]["origin_snapshot"], self.main["id"])
        # Explicit model control for recovery origin; not a new saved run.
        recovered = deepcopy(self.main)
        recovered["source"] = "recovery"
        state = summarize_observed_capabilities({"recovered": recovered})
        self.assertEqual(cell(state, "juniper_junos", "inventory")["counts"], {"recovery": 1})
        continued = deepcopy(self.main)
        index = next(i for i, d in enumerate(continued["devices"]) if d["platform"] == "juniper_junos")
        continued["continuation"] = {"retained": {str(index): "a" * 64},
                                     "parent_id": "b" * 32, "parent_sha256": "c" * 64}
        prior = summarize_observed_capabilities({"continued": continued})
        cell_continued = cell(prior, "juniper_junos", "inventory")
        self.assertEqual(cell_continued["counts"], {"continued": 1})
        self.assertEqual(cell_continued["evidence"]["origin_snapshot"], "b" * 32)

    def test_named_scopes_and_controller_projections_stay_separate(self):
        result = summarize_observed_capabilities({
            "direct named": self.other["named"], "controller": self.other["controller"],
        })
        named = cell(result, "cisco_ios", "routes.BLUE")
        self.assertEqual(named["catalog_state"], "explicit_scope_selection")
        self.assertEqual(named["counts"], {"current_nonempty": 1})
        self.assertEqual(cell(result, "cisco_ios", "routes")["state"], "not_exercised")
        skipped = cell(result, "cisco_ios", "routes.RED")
        self.assertEqual(skipped["counts"], {"skipped": 1})
        self.assertTrue(result["controllers"])
        for row in result["controllers"]:
            self.assertEqual(row["provider"], "apic")
            self.assertEqual(row["catalog_state"], "controller_projection")
            self.assertEqual(row["selection_count"], 0)
            if row["evidence"]:
                self.assertNotEqual(row["evidence"]["sha256_kind"], "raw_reply")
        self.assertNotIn("projection_nonempty", result["counts"]["direct"])
        self.assertGreater(result["counts"]["controller"]["projection_nonempty"], 0)

    def test_empty_failed_and_unresolved_profile_never_claim_broad_support(self):
        modeled = deepcopy(self.main)
        device = next(d for d in modeled["devices"] if d["name"] == CORE)
        version = next(row for row in device["results"] if row["dataset"] == "version")
        version["rows"] = []
        outcome = summarize_observed_capabilities({"modeled empty": modeled})
        empty = cell(outcome, "cisco_nxos", "version")
        self.assertEqual(empty["counts"], {"current_empty": 1})
        self.assertEqual(empty["evidence"]["row_count"], 0)
        self.assertIsNone(empty["evidence"]["row_number"])
        discovery = summarize_observed_capabilities({"mixed model": self.other["identification"]})
        unknown = cell(discovery, "auto", "version")
        self.assertEqual(unknown["catalog_state"], "unresolved_profile")
        self.assertEqual(unknown["counts"], {"failed": 1})
        self.assertEqual(unknown["state"], "no_qualified_current_input")

    def test_verified_paged_shape_never_reads_page_payloads(self):
        modeled = deepcopy(self.main)
        record = next(d for d in modeled["devices"] if d["name"] == CORE)
        routes = next(result for result in record["results"] if result["dataset"] == "routes")
        routes["rows"] = [routes["rows"][0]] * 1100
        with tempfile.TemporaryDirectory() as pages:
            compact(Path(pages), 0, record, create=True)
            self.assertIsInstance(routes["rows"], PagedRows)
            with patch.object(PagedRows, "_load", side_effect=AssertionError("pure view read a page")):
                matrix = summarize_observed_capabilities({"hot": modeled, "alias": deepcopy(modeled)})
            proof = cell(matrix, "cisco_nxos", "routes")["evidence"]
            self.assertEqual((proof["shape"], proof["row_count"]), ("verified_paged", 1100))
            self.assertEqual(proof["row_number"], 1)
            self.assertIsNone(proof["sample_fields"])

    def test_bounded_matrix_reports_every_outside_result_without_claiming_full_rows(self):
        catalog = summarize_observed_capabilities({"main": self.main})["counts"]["catalog_declared_cells"]
        source = {"controller": self.other["controller"]}
        total = sum(len(d["results"]) for d in source["controller"]["devices"])
        with patch("relaymap.observed_capability.MAX_CELLS", catalog + 1):
            view = summarize_observed_capabilities(source)
        self.assertEqual(view["status"], "partial")
        self.assertEqual((len(view["direct"]), len(view["controllers"])), (catalog, 1))
        visible = sum(view["controllers"][0]["counts"].values())
        self.assertEqual(view["counts"]["result_positions_outside_matrix"], total - visible)
        self.assertEqual(sum(view["counts"]["controller"].values()), total)

    def test_shape_and_unsupported_input_checks_are_bounded(self):
        legacy = deepcopy(self.main)
        legacy["schema"] = 2
        matrix = summarize_observed_capabilities({"older format": legacy})
        self.assertEqual(matrix["status"], "partial")
        self.assertEqual(matrix["counts"]["unsupported_inputs"], 1)
        self.assertFalse(matrix["counts"]["direct"])
        for candidate in (
            {}, {"bad/label": self.main}, {"same": self.main, "SAME": self.main},
            {"bad snapshot": {"id": 7}},
            {str(i): self.main for i in range(MAX_INPUTS + 1)},
        ):
            with self.subTest(size=len(candidate)), self.assertRaises(ValueError):
                summarize_observed_capabilities(candidate)
