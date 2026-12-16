"""Saved feature statement, profile and native input proof stays distinct."""

from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from relaymap.engine import Files, run, verify
from relaymap.feature_plan_evidence import explain_feature_plan
from relaymap.inventory import inventory, read_json
from relaymap.workspace import build_apic_demo


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
LAB = EXAMPLES / "lab"
IDENTIFICATION = EXAMPLES / "identification"
LIMITS = EXAMPLES / "route-limits"
FLOOR, CORE = "floor-02", "core-01"


def projected(view, dataset):
    return next(table for table in view["tables"] if table["dataset"] == dataset)


def dataset(snapshot, device, key):
    record = next(d for d in snapshot["devices"] if d["name"] == device)
    return next(t for t in record["results"] if t["dataset"] == key)


class FeaturePlanEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = tempfile.TemporaryDirectory()
        cls.addClassCleanup(root.cleanup)
        cls.root = Path(root.name)

        def collect(label, fleet, source, **options):
            out = cls.root / label
            raw = run(fleet, Files(source), out, **options)
            replay = verify(out)
            if replay != raw:
                raise AssertionError("different replay")
            return replay

        with patch("socket.socket", side_effect=AssertionError("offline only")):
            fleet = inventory(read_json(LAB / "inventory.json"))
            cls.lab = collect("lab", fleet, LAB / "before")
            cls.retained = collect("retained", fleet, LAB / "before",
                                   refresh=cls.root / "lab", selected=[CORE])
            auto = inventory(read_json(IDENTIFICATION / "inventory.json"))
            cls.auto = collect("auto", auto, IDENTIFICATION / "responses")

            named_files = cls.root / "named-files" / "edge-01"
            named_files.mkdir(parents=True)
            copied = LIMITS / "responses" / "edge-01"
            for source in copied.glob("*.txt"):
                (named_files / source.name).write_bytes(source.read_bytes())
            (named_files / "interfaces.txt").write_bytes(
                (LAB / "before" / FLOOR / "interfaces.txt").read_bytes()
            )
            reviewed = read_json(LIMITS / "inventory.json")["devices"][0]
            spec = {**reviewed, "datasets": [*reviewed["datasets"], "interfaces"]}
            cls.named = collect("named", inventory({"devices": [spec]}), named_files.parent)

            bad_files = cls.root / "incomplete-files" / FLOOR
            bad_files.mkdir(parents=True)
            (bad_files / "version.txt").write_bytes(
                (LAB / "before" / CORE / "version.txt").read_bytes()
            )
            (bad_files / "mac.txt").write_bytes(b"% Invalid input detected" + bytes((10,)))
            configured = {"name": FLOOR, "host": "192.0.2.12", "platform": "cisco_ios",
                          "datasets": ["version", "arp", "mac"]}
            cls.incomplete = collect("incomplete", inventory({"devices": [configured]}),
                                     bad_files.parent)
            cls.mismatch = collect("mismatch", inventory({"devices": [
                {**configured, "confirm_platform": True}
            ]}), bad_files.parent)

    def test_complete_explicit_ios_inputs_and_optional_bound_family(self):
        body = (LAB / "before" / FLOOR / "version.txt").read_bytes()
        snapshot = deepcopy(self.lab)
        view = explain_feature_plan(snapshot, FLOOR, "endpoint", version_body=body)
        self.assertEqual(snapshot, self.lab)
        self.assertEqual(view["status"], "inputs_recorded")
        self.assertEqual((view["profile"]["declared"], view["profile"]["effective"],
                          view["profile"]["selection"]), ("cisco_ios", "cisco_ios", "declared"))
        self.assertIsNone(view["profile"]["accepted_version_match"])
        self.assertEqual(view["profile"]["family_evidence"]["family"], "ios-xe")
        self.assertEqual(view["profile"]["family_evidence"]["sha256"],
                         view["profile"]["version_receipt"]["sha256"])
        self.assertEqual(view["normalization"]["ios_scoped_projection"],
                         "requires_separate_device_vlan_query")
        self.assertIn("physical_attachment", view["normalization"]["unestablished"])
        for key, command in (("arp", "show ip arp"), ("mac", "show mac address-table")):
            table = projected(view, key)
            self.assertEqual((table["coverage"], table["planned_command"]), ("parsed", command))
            self.assertEqual(table["receipt"]["sha256"], dataset(self.lab, FLOOR, key)["sha256"])
            self.assertEqual(table["receipt"]["delivery"], "offline")
            self.assertEqual(table["receipt"]["clock"], "local_processing")
            self.assertGreater(table["receipt"]["row_count"], 0)
        refused = explain_feature_plan(snapshot, FLOOR, "endpoint", version_body=body + bytes((10,)))
        self.assertEqual(refused["status"], "inputs_recorded")
        self.assertEqual(refused["profile"]["family_evidence"]["reason"], "version_digest_mismatch")
        self.assertEqual(refused["tables"], view["tables"])

    def test_auto_selected_and_unselected_or_failed_branches_do_not_generate_commands(self):
        good = explain_feature_plan(self.auto, "floor-01", "endpoint")
        self.assertEqual(good["profile"]["selection"], "auto_selected")
        self.assertEqual(good["profile"]["accepted_version_match"], "cisco_ios")
        self.assertIsNone(projected(good, "mac")["planned_command"])
        self.assertEqual(projected(good, "mac")["coverage"], "not_recorded")
        mixed = explain_feature_plan(self.auto, "mixed-01", "endpoint")
        self.assertEqual(mixed["status"], "inconclusive")
        self.assertIsNone(mixed["profile"]["effective"])
        self.assertNotIn("accepted_native_inputs", mixed["normalization"].values())
        self.assertEqual(projected(mixed, "arp")["plan"], "conditional")
        self.assertIsNone(projected(mixed, "arp")["planned_command"])

    def test_confirmation_mismatch_records_unaccepted_match_and_guard(self):
        view = explain_feature_plan(self.mismatch, FLOOR, "endpoint", version_body=(
            LAB / "before" / CORE / "version.txt").read_bytes())
        self.assertEqual(view["profile"]["candidate_version_match"], "cisco_nxos")
        self.assertIsNone(view["profile"]["accepted_version_match"])
        self.assertEqual(view["profile"]["family_evidence"]["reason"], "version_not_accepted")
        self.assertEqual(view["dependencies"][0]["state"], "withheld")
        for key in ("arp", "mac"):
            table = projected(view, key)
            self.assertEqual((table["plan"], table["coverage"]), ("guarded", "skipped"))
            self.assertEqual(table["receipt"]["delivery"], "not_sent")
            self.assertEqual(table["receipt"]["reason"], "identification_failed")

    def test_missing_failed_skipped_and_recorded_empty_are_distinct(self):
        incomplete = explain_feature_plan(self.incomplete, FLOOR, "endpoint")
        self.assertEqual(projected(incomplete, "arp")["coverage"], "missing")
        self.assertIsNone(projected(incomplete, "arp")["receipt"]["row_count"])
        self.assertEqual(projected(incomplete, "mac")["coverage"], "failed")
        self.assertIsNotNone(projected(incomplete, "mac")["receipt"]["sha256"])
        self.assertEqual(projected(incomplete, "mac")["receipt"]["reason"], "command_rejected")
        # Independent result-shape control, not a claim the IOS lab printed zero.
        model = deepcopy(self.lab)
        dataset(model, FLOOR, "arp")["rows"] = []
        empty = explain_feature_plan(model, FLOOR, "endpoint")
        self.assertEqual(projected(empty, "arp")["coverage"], "known_empty")
        self.assertEqual(projected(empty, "arp")["receipt"]["row_count"], 0)

    def test_literal_base_labels_and_nxos_endpoint_inputs_never_select_a_named_command(self):
        base = explain_feature_plan(self.lab, CORE, "ipv4-rib")
        self.assertEqual(base["routing_scope"]["state"], "base_table_no_vrf_selected")
        default = explain_feature_plan(self.lab, CORE, "ipv4-rib", scope="default")
        self.assertEqual(default["status"], "inputs_recorded")
        self.assertEqual(default["routing_scope"]["dataset"], "routes")
        self.assertEqual(default["routing_scope"]["state"], "recorded_scope")
        self.assertEqual(projected(default, "routes")["planned_command"], "show ip route")
        self.assertEqual(default["dependencies"], [])
        for label in ("@unnamed", "global", "DEFAULT"):
            with self.subTest(label=label):
                unknown = explain_feature_plan(self.lab, CORE, "ipv4-rib", scope=label)
                self.assertEqual(unknown["status"], "inconclusive")
                self.assertEqual(unknown["routing_scope"]["reason"], "routing_scope_not_observed")
        endpoint = explain_feature_plan(self.lab, CORE, "endpoint")
        self.assertEqual(endpoint["status"], "inputs_recorded")
        self.assertEqual(endpoint["normalization"]["ios_scoped_projection"], "not_applicable")

    def test_named_scope_guard_and_counts_retain_exact_receipts(self):
        blue = explain_feature_plan(self.named, "edge-01", "ipv4-rib", scope="BLUE")
        self.assertEqual(blue["status"], "inputs_recorded")
        self.assertEqual(blue["routing_scope"]["state"], "recorded_scope")
        self.assertEqual(projected(blue, "routes.BLUE")["planned_command"], "show ip route vrf BLUE")
        self.assertEqual(projected(blue, "routes.BLUE")["guarded_by"], ["vrfs", "route_summary.BLUE"])
        dep = {d["kind"]: d for d in blue["dependencies"]}
        self.assertEqual(dep["named_vrf"]["detail"]["row"], 1)
        self.assertEqual(dep["named_vrf"]["receipt"]["sha256"],
                         dataset(self.named, "edge-01", "vrfs")["sha256"])
        self.assertEqual(dep["route_count"]["state"], "accepted")
        red = explain_feature_plan(self.named, "edge-01", "ipv4-rib", scope="RED")
        self.assertEqual(red["status"], "inconclusive")
        self.assertEqual(projected(red, "routes.RED")["receipt"]["reason"], "bgp_route_limit")
        self.assertIn({"reason": "bgp_route_limit", "dataset": "routes.RED"}, red["evidence_gaps"])
        amber = explain_feature_plan(self.named, "edge-01", "ipv4-rib", scope="AMBER")
        self.assertEqual(amber["status"], "inconclusive")
        self.assertEqual(amber["dependencies"][0]["reason"], "vrf_not_observed")
        self.assertEqual(amber["dependencies"][1]["state"], "not_evaluated")
        self.assertEqual(amber["dependencies"][1]["reason"], "named_vrf_prerequisite_withheld")
        self.assertIsNone(amber["dependencies"][1]["detail"])
        self.assertEqual(projected(amber, "routes.AMBER")["coverage"], "skipped")
        unplanned = explain_feature_plan(self.named, "edge-01", "ipv4-rib", scope="NEW")
        self.assertIsNone(projected(unplanned, "routes.NEW")["planned_command"])
        self.assertEqual(unplanned["dependencies"], [])

    def test_retained_basis_and_provider_limits_never_qualify_current_inputs(self):
        earlier = explain_feature_plan(self.retained, FLOOR, "endpoint")
        self.assertEqual((earlier["status"], earlier["basis"]), ("inconclusive", "retained"))
        self.assertEqual(earlier["origin_snapshot"], self.lab["id"])
        self.assertIn({"reason": "earlier_or_recovered_evidence"}, earlier["evidence_gaps"])
        self.assertEqual(projected(earlier, "arp")["coverage"], "parsed")
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            dest = self.root / "controller"
            build_apic_demo(dest)
            provider = verify(dest)
        rejected = explain_feature_plan(provider, provider["devices"][0]["name"], "endpoint")
        self.assertEqual(rejected["status"], "inconclusive")
        self.assertEqual(rejected["evidence_gaps"], [{"reason": "requires_direct_schema3"}])
        self.assertEqual(rejected["tables"], [])

    def test_recovery_and_continuation_expose_earlier_proof_clock(self):
        for status in ("recovery", "continued"):
            # Isolate the provenance combinations from the capture transaction.
            model = deepcopy(self.lab)
            if status == "recovery":
                model["source"] = "recovery"
            else:
                i = next(j for j, d in enumerate(model["devices"]) if d["name"] == FLOOR)
                model["continuation"] = {"retained": {str(i): "a" * 64},
                                         "parent_id": "b" * 32, "parent_sha256": "c" * 64}
            with self.subTest(status=status):
                view = explain_feature_plan(model, FLOOR, "endpoint")
                self.assertEqual((view["status"], view["basis"]), ("inconclusive", status))
                proof = projected(view, "arp")["receipt"]
                self.assertEqual(proof["basis"], status)
                self.assertEqual(proof["clock"], "local_processing")
                self.assertTrue(proof["captured"])

    def test_invalid_arguments_and_absence_are_separate(self):
        for goal, scope, device in (
            ("invalid", None, FLOOR), ("endpoint", 10, FLOOR),
            ("ipv4-rib", "@auto", CORE), ("ipv4-rib", "ALL", CORE),
            ("endpoint", None, "absent"),
        ):
            with self.subTest(goal=goal, scope=scope), self.assertRaises(ValueError):
                explain_feature_plan(self.lab, device, goal, scope=scope)
