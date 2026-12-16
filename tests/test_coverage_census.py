"""The census preserves every required position without guessing a scope."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from relaymap import collection_scope
from relaymap.coverage_census import MAX_REQUIREMENTS, explain_coverage_census
from relaymap.engine import Files, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.workspace import build_apic_demo
from tests import test_feature_plan_evidence as fixtures


LAB = fixtures.LAB
CORE, FLOOR = fixtures.CORE, fixtures.FLOOR
OTHER = "floor-01"


def req(device, goal="endpoint", scope=None):
    return {"device": device, "goal": goal, "scope": scope}


def requested(census, device, goal="endpoint", scope=None):
    return next(row for row in census["requirements"]
                if (row["device"], row["goal"], row["scope"]) == (device, goal, scope))


def inputs(row):
    return {item["dataset"]: item for item in row["inputs"]}


class CoverageCensusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.FeaturePlanEvidenceTests.setUpClass.__func__(cls)
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            fleet = inventory(read_json(LAB / "inventory.json"))
            selected = collection_scope.prepare(fleet, {"rules": [
                {"name": "whole-private-rule", "devices": [FLOOR], "omit_device": True},
                {"name": "task-private-rule", "devices": [OTHER], "omit": ["mac"]},
            ]})
            out = cls.root / "filtered"
            run(selected, Files(LAB / "before"), out)
            cls.filtered = verify(out)
            none = cls.root / "nothing-files"
            none.mkdir()
            approved = inventory({"devices": [
                {"name": "explicit", "host": "192.0.2.246", "platform": "cisco_ios",
                 "confirm_platform": True, "datasets": ["version", "arp", "mac"]},
            ]})
            out = cls.root / "missing-version"
            run(approved, Files(none), out)
            cls.missing_version = verify(out)

    def test_complete_scope_requires_every_current_position_and_canonical_digest(self):
        manifest = [req(FLOOR), req(CORE, "ipv4-rib", "default")]
        unknown_before = deepcopy(self.lab)
        actual = explain_coverage_census(self.lab, manifest)
        self.assertEqual(actual, explain_coverage_census(self.lab, list(reversed(manifest))))
        self.assertEqual(self.lab, unknown_before)
        canonical = json.dumps([manifest[1], manifest[0]], ensure_ascii=True,
                               separators=(",", ":"), sort_keys=True).encode("ascii")
        self.assertEqual(actual["requirements_sha256"], hashlib.sha256(canonical).hexdigest())
        self.assertEqual(actual["status"], "recorded_scope_complete")
        self.assertEqual(actual["counts"], {
            "requirements": 2, "completed_requirements": 2, "required_inputs": 4,
            "covered_inputs": 4, "unresolved_inputs": 0,
            "by_state": {"current_nonempty": 4}, "gates": {},
        })
        on_floor = inputs(requested(actual, FLOOR))
        self.assertEqual(on_floor["arp"]["receipt"]["sha256"],
                         fixtures.dataset(self.lab, FLOOR, "arp")["sha256"])

    def test_an_accepted_empty_shape_counts_but_not_missing_failed_or_unselected(self):
        # A state-shape control, not a claim the original lab printed a zero table.
        model = deepcopy(self.lab)
        fixtures.dataset(model, FLOOR, "arp")["rows"] = []
        view = explain_coverage_census(model, [req(FLOOR)])
        self.assertEqual(view["status"], "recorded_scope_complete")
        self.assertEqual(view["counts"]["by_state"], {"current_empty": 1, "current_nonempty": 1})
        self.assertEqual(inputs(requested(view, FLOOR))["arp"]["receipt"]["row_count"], 0)
        missing = explain_coverage_census(self.incomplete, [req(FLOOR)])
        self.assertEqual(missing["status"], "inconclusive")
        self.assertEqual(missing["counts"]["by_state"], {"failed": 1, "missing": 1})
        self.assertEqual(missing["counts"]["required_inputs"], 2)
        self.assertIsNone(inputs(requested(missing, FLOOR))["arp"]["receipt"]["row_count"])
        unselected = explain_coverage_census(self.auto, [req(OTHER)])
        self.assertEqual(inputs(requested(unselected, OTHER))["mac"]["state"], "unselected")
        self.assertIsNone(inputs(requested(unselected, OTHER))["mac"]["receipt"])

    def test_checked_scope_proves_device_and_command_exclusions_without_shrinking(self):
        out = explain_coverage_census(self.filtered, [req(FLOOR), req(OTHER), req("absent"), req(CORE)])
        self.assertEqual(out["status"], "inconclusive")
        self.assertEqual(out["counts"]["required_inputs"], 8)
        self.assertEqual(out["counts"]["by_state"], {
            "absent_device": 2, "current_nonempty": 3, "excluded": 3,
        })
        omitted = requested(out, FLOOR)
        self.assertTrue(all(item["exclusion"]["state"] == "excluded" for item in omitted["inputs"]))
        one = inputs(requested(out, OTHER))["mac"]
        self.assertEqual(one["exclusion"]["state"], "task_excluded")
        self.assertIsInstance(one["exclusion"]["omission_row"], int)
        self.assertEqual(one["exclusion"]["scope_sha256"], out["collection_scope_sha256"])
        self.assertIsNone(inputs(requested(out, "absent"))["arp"]["exclusion"])
        text = json.dumps(out)
        self.assertNotIn("whole-private-rule", text)
        self.assertNotIn("task-private-rule", text)

    def test_scope_is_exact_and_cannot_borrow_a_base_table_or_other_goal(self):
        scope_set = [
            req(CORE, "ipv4-rib", "default"), req(CORE, "ipv4-rib", "DEFAULT"),
            req(CORE, "ipv4-rib", "@unnamed"), req(CORE, "ipv4-rib", "BLUE"), req(CORE),
        ]
        view = explain_coverage_census(self.lab, scope_set)
        self.assertEqual(view["counts"]["required_inputs"], 10)
        self.assertEqual(view["counts"]["covered_inputs"], 7)
        self.assertEqual(view["counts"]["completed_requirements"], 2)
        for label in ("DEFAULT", "@unnamed"):
            wrong = inputs(requested(view, CORE, "ipv4-rib", label))["routes"]
            self.assertEqual(wrong["state"], "scope_not_qualified")
            self.assertIsNotNone(wrong["receipt"])
        named = inputs(requested(view, CORE, "ipv4-rib", "BLUE"))["routes.BLUE"]
        self.assertEqual(named["state"], "unselected")
        self.assertIsNone(named["receipt"])

    def test_a_rejected_prerequisite_is_not_an_unplanned_or_unreached_statement(self):
        mismatch = explain_coverage_census(self.mismatch, [req(FLOOR)])
        self.assertEqual(mismatch["counts"]["by_state"], {"withheld_by_prerequisite": 2})
        self.assertEqual(mismatch["counts"]["gates"], {"withheld": 1})
        self.assertEqual(inputs(requested(mismatch, FLOOR))["arp"]["receipt"]["delivery"], "not_sent")
        missed = explain_coverage_census(self.missing_version, [req("explicit")])
        self.assertEqual(missed["counts"]["by_state"], {"prerequisite_not_reached": 2})
        unresolved = explain_coverage_census(self.auto, [req("mixed-01")])
        self.assertEqual(inputs(requested(unresolved, "mixed-01"))["arp"]["state"],
                         "withheld_by_prerequisite")
        self.assertEqual(inputs(requested(unresolved, "mixed-01"))["mac"]["state"], "unselected")

    def test_guard_counts_separate_from_fixed_native_denominator(self):
        actual = explain_coverage_census(self.named, [req("edge-01", "ipv4-rib", "BLUE")])
        self.assertEqual(actual["status"], "recorded_scope_complete")
        self.assertEqual(actual["counts"]["required_inputs"], 2)
        self.assertEqual(actual["counts"]["covered_inputs"], 2)
        self.assertEqual(actual["counts"]["gates"], {"accepted": 2})
        red = explain_coverage_census(self.named, [req("edge-01", "ipv4-rib", "RED")])
        self.assertEqual(red["counts"]["required_inputs"], 2)
        self.assertEqual(red["counts"]["gates"], {"accepted": 1, "withheld": 1})
        self.assertEqual(inputs(requested(red, "edge-01", "ipv4-rib", "RED"))["routes.RED"]["reason"],
                         "bgp_route_limit")
        amber = explain_coverage_census(self.named, [req("edge-01", "ipv4-rib", "AMBER")])
        self.assertEqual(amber["counts"]["gates"], {"not_evaluated": 1, "withheld": 1})

    def test_preserved_earlier_receipt_and_unsupported_provider_cannot_cover_current(self):
        out = explain_coverage_census(self.retained, [req(CORE), req(FLOOR)])
        self.assertEqual(out["status"], "inconclusive")
        self.assertEqual(out["counts"]["by_state"], {"current_nonempty": 2, "retained": 2})
        retained = inputs(requested(out, FLOOR))["arp"]
        self.assertEqual(retained["receipt"]["origin_snapshot"], self.lab["id"])
        self.assertEqual(retained["coverage"], "parsed")
        for basis in ("recovery", "continued"):
            modeled = deepcopy(self.lab)
            if basis == "recovery":
                modeled["source"] = "recovery"
            else:
                i = next(j for j, d in enumerate(modeled["devices"]) if d["name"] == FLOOR)
                modeled["continuation"] = {"retained": {str(i): "a" * 64},
                                            "parent_id": "b" * 32, "parent_sha256": "c" * 64}
            with self.subTest(basis=basis):
                earlier = explain_coverage_census(modeled, [req(FLOOR)])
                self.assertEqual(earlier["counts"]["by_state"], {basis: 2})
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            out = self.root / "census-provider"
            build_apic_demo(out)
            provider = verify(out)
        controller = explain_coverage_census(provider, [req(provider["devices"][0]["name"])])
        self.assertEqual(controller["counts"]["by_state"], {"unsupported": 2})

    def test_maximum_closed_set_never_becomes_a_vacuous_success(self):
        many = [req(f"not-in-inventory-{i}") for i in range(MAX_REQUIREMENTS)]
        view = explain_coverage_census(self.lab, many)
        self.assertEqual(view["counts"]["required_inputs"], 128)
        self.assertEqual(view["counts"]["by_state"], {"absent_device": 128})
        self.assertEqual(view["status"], "inconclusive")
        for specs in ([], many + [req("too-many")], [req(FLOOR), req(FLOOR)],
                      [{"device": FLOOR, "goal": "endpoint"}], [req(FLOOR, scope="10")],
                      [req("../etc")], [req(CORE, "ipv4-rib", "@auto")], [req(CORE, "unknown")]):
            with self.subTest(specs=specs[:2]), self.assertRaises(ValueError):
                explain_coverage_census(self.lab, specs)
