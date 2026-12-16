"""The optional adjacency qualifier is bound to the saved neighbor origin."""

import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap.engine import Files, run, verify
from relaymap.inventory import read_json, inventory
from relaymap.meraki_capture import collect
from relaymap.meraki_contract import parse_scope
from relaymap.meraki_input import Responses
from relaymap.neighbor_evidence import explain_neighbor_evidence
from relaymap.paths import adjacency


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
LAB = EXAMPLES / "lab"
CORE, FLOOR = "core-01", "floor-02"


class NeighborEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.root = Path(folder.name)
        fleet = inventory(read_json(LAB / "inventory.json"))
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            cls.before = run(fleet, Files(LAB / "before"), cls.root / "before")
            cls.after = run(fleet, Files(LAB / "after"), cls.root / "after")
            cls.mixed = run(
                fleet, Files(LAB / "before"), cls.root / "mixed",
                refresh=cls.root / "before", selected=[CORE],
            )
            cls.current_pair = run(
                fleet, Files(LAB / "before"), cls.root / "current-pair",
                refresh=cls.root / "before", selected=[CORE, FLOOR],
            )
            cls.earlier_pair = run(
                fleet, Files(LAB / "before"), cls.root / "earlier-pair",
                refresh=cls.root / "before", selected=["border-01"], allow_retained=True,
            )
            for label, snapshot in (
                ("before", cls.before), ("after", cls.after), ("mixed", cls.mixed),
                ("current-pair", cls.current_pair), ("earlier-pair", cls.earlier_pair),
            ):
                if verify(cls.root / label) != snapshot:
                    raise AssertionError("different replay")

    def test_exact_reciprocal_receipts_and_required_local_port_support(self):
        for source, target in ((CORE, FLOOR), (FLOOR, CORE)):
            with self.subTest(source=source):
                snapshot = copy.deepcopy(self.before)
                old = adjacency(snapshot, source, target)
                out = explain_neighbor_evidence(snapshot, source, target)
                self.assertEqual(snapshot, self.before)
                self.assertEqual(out["devices"], old["devices"])
                self.assertEqual(out["chain_status"], old["status"])
                self.assertEqual(out["status"], "recorded_adjacency")
                self.assertFalse(out["evidence_gaps"])
                (hop,) = out["hops"]
                self.assertEqual(hop["observations"], old["hops"][0]["observations"])
                self.assertEqual({w["direction"] for w in hop["witnesses"]}, {"forward", "reverse"})
                for w in hop["witnesses"]:
                    link = snapshot["links"][w["observation"] - 1]
                    self.assertEqual(w["source"], link["source"])
                    self.assertEqual(w["receipt"]["row"], link["row"])
                    self.assertEqual(w["receipt"]["sha256"], link["sha256"])
                    self.assertEqual(w["receipt"]["binding"], "bound")
                    self.assertTrue(w["receipt"]["captured"])
                    self.assertEqual((w["basis"], w["origin_snapshot"]), ("current", snapshot["id"]))
                    self.assertTrue(w["qualifies"])
                floor = next(w for w in hop["witnesses"] if w["source"] == FLOOR)
                self.assertEqual(floor["local_port_source"], "summary")
                summary = floor["local_port_receipt"]
                self.assertEqual((summary["dataset"], summary["binding"]), ("lldp_summary", "bound"))
                self.assertNotEqual(floor["receipt"]["sha256"], summary["sha256"])

    def test_retained_witness_cannot_qualify_as_current_reciprocity(self):
        out = explain_neighbor_evidence(self.mixed, CORE, FLOOR)
        self.assertEqual((out["chain_status"], out["status"]), ("reciprocal_chain", "inconclusive"))
        self.assertIn("mixed_origins", out["evidence_gaps"])
        (hop,) = out["hops"]
        by_source = {w["source"]: w for w in hop["witnesses"]}
        self.assertEqual(by_source[CORE]["origin_snapshot"], self.mixed["id"])
        self.assertEqual(by_source[CORE]["basis"], "current")
        self.assertEqual(by_source[FLOOR]["origin_snapshot"], self.before["id"])
        self.assertEqual(by_source[FLOOR]["origin_snapshot_sha256"],
                         (self.root / "before" / "snapshot.sha256").read_text().strip())
        self.assertEqual(by_source[FLOOR]["basis"], "retained")
        self.assertFalse(by_source[FLOOR]["qualifies"])
        self.assertEqual(hop["evidence_status"], "withheld")
        self.assertIn("link_origin_retained", hop["evidence_gaps"])

    def test_scope_is_the_selected_chain_not_the_at_risk_whole_run(self):
        fresh = explain_neighbor_evidence(self.current_pair, CORE, FLOOR)
        self.assertTrue(self.current_pair["refresh"]["retained"])
        self.assertEqual(fresh["status"], "recorded_adjacency")
        old = explain_neighbor_evidence(self.earlier_pair, CORE, FLOOR)
        self.assertEqual(old["status"], "inconclusive")
        self.assertIn("link_origin_retained", old["evidence_gaps"])
        self.assertNotIn("mixed_origins", old["evidence_gaps"])

    def test_no_chain_zero_hops_and_one_sided_remain_inconclusive(self):
        cases = (
            (self.before, CORE, CORE, False, "no_link_observations"),
            (self.after, "lab-01", FLOOR, False, "no_observed_chain"),
            (self.after, "lab-01", FLOOR, True, "one_sided_observations"),
        )
        for snapshot, source, target, allow, gap in cases:
            with self.subTest(gap=gap):
                out = explain_neighbor_evidence(snapshot, source, target, one_sided=allow)
                self.assertEqual(out["status"], "inconclusive")
                self.assertIn(gap, out["evidence_gaps"])

    def test_locators_distinguish_duplicate_rows_and_disqualify_missing_support(self):
        altered = copy.deepcopy(self.before)
        floor = next(i for i in altered["links"] if i["source"] == FLOOR)
        altered["links"].append(floor)
        out = explain_neighbor_evidence(altered, CORE, FLOOR)
        self.assertEqual(out["status"], "recorded_adjacency")
        (hop,) = out["hops"]
        positions = [w["observation"] for w in hop["witnesses"] if w["source"] == FLOOR]
        self.assertEqual(len(set(positions)), 2)
        self.assertIn(len(altered["links"]), positions)
        # An isolated projection mutant checks the secondary receipt boundary.
        floor["support"] = {**floor["support"], "sha256": "0" * 64}
        out = explain_neighbor_evidence(altered, CORE, FLOOR)
        self.assertEqual(out["status"], "inconclusive")
        self.assertIn("local_port_reference_mismatch", out["evidence_gaps"])

    def test_recovery_and_continuation_are_not_current_replication(self):
        for basis in ("recovery", "continued"):
            # Declare the lineage shapes independently of the capture engine.
            # The refresh tests above use full on-disk verified artifacts.
            modeled = copy.deepcopy(self.before)
            if basis == "recovery":
                modeled["source"] = "recovery"
            else:
                i = next(j for j, d in enumerate(modeled["devices"]) if d["name"] == FLOOR)
                modeled["continuation"] = {
                    "retained": {str(i): "1" * 64},
                    "parent_id": "2" * 32,
                    "parent_sha256": "3" * 64,
                }
            with self.subTest(basis=basis):
                out = explain_neighbor_evidence(modeled, CORE, FLOOR)
                self.assertEqual(out["status"], "inconclusive")
                self.assertIn("link_origin_" + basis, out["evidence_gaps"])

    def test_controller_history_does_not_become_a_direct_device_receipt(self):
        base = EXAMPLES / "dashboard"
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            folder = self.root / "controller"
            collect(parse_scope(read_json(base / "scope.json")),
                    Responses(base / "responses"), folder)
            snapshot = verify(folder)
        out = explain_neighbor_evidence(
            snapshot, "DEMO-CORE-01", "DEMO-EDGE-03", one_sided=True
        )
        self.assertEqual(out["chain_status"], "historical_controller_chain")
        self.assertEqual(out["status"], "inconclusive")
        self.assertIn("link_origin_controller", out["evidence_gaps"])
