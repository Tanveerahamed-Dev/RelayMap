"""Source entry for saved feature selection and separate version evidence."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from relaymap.engine import Files, digest, encode, run
from relaymap.inventory import inventory, read_json
from tests.test_route_evidence import LAB, cli


class FeaturePlanEntryTests(unittest.TestCase):
    def test_advisory_family_does_not_change_saved_requested_features(self):
        with TemporaryDirectory() as td, patch("socket.socket", side_effect=AssertionError("offline only")):
            root = Path(td)
            devices = inventory(read_json(LAB / "inventory.json"))
            before, after = root / "before", root / "after"
            first = run(devices, Files(LAB / "before"), before)
            run(devices, Files(LAB / "after"), after)
            pin = digest(encode(first))
            code, view, err = cli("why-plan", before, "floor-01", "endpoint", "--expected", pin)
            self.assertEqual((code, err, view["status"]), (0, "", "inputs_recorded"))
            self.assertTrue(view["expected_digest_checked"])
            identity = view["profile"]
            self.assertEqual((identity["declared"], identity["effective"], identity["selection"]),
                             ("cisco_ios", "cisco_ios", "declared"))
            family = identity["family_evidence"]
            self.assertEqual(family["family"], "ios-xe")
            self.assertEqual(family["sha256"], digest((LAB / "before" / "floor-01" / "version.txt").read_bytes()))
            self.assertEqual({item["dataset"] for item in view["tables"]}, {"arp", "mac", "version"})
            self.assertIn("packet_delivery", view["normalization"]["unestablished"])

            code, view, err = cli("why-plan", after, "floor-03", "endpoint")
            self.assertEqual((code, err, view["status"]), (2, "", "inconclusive"))
            self.assertTrue(any(g.get("dataset") == "arp" for g in view["evidence_gaps"]))
            code, view, err = cli("why-plan", before, "floor-01", "endpoint", "--expected", "0" * 64)
            self.assertEqual((code, view), (1, None))
            self.assertIn("snapshot digest mismatch", err)

            request = root / "Why plan.json"
            request.write_bytes(encode({"schema": 1, "questions": [
                {"id": "recorded-collection-plan", "kind": "feature_plan", "device": "floor-01", "goal": "endpoint"},
            ]}))
            out = root / "Plan review"
            code, saved, err = cli("evidence-review", "create", before, request, "--out", out)
            self.assertEqual((code, err, saved["counts"]), (0, "", {"recorded": 1, "needs_review": 0}))
            review = read_json(out / "review.json")
            self.assertEqual(review["questions"][0]["evidence"]["profile"]["family_evidence"]["family"], "ios-xe")
            self.assertEqual(cli("evidence-review", "verify", out, before,
                                 "--expected-review", saved["review_sha256"])[0], 0)

    def test_provider_feature_hold_does_not_abort_rendering(self):
        from relaymap.workspace import build_catalyst_demo

        with TemporaryDirectory() as td, patch("socket.socket", side_effect=AssertionError("offline only")):
            root = Path(td)
            source = root / "controller file replay"
            snapshot = build_catalyst_demo(source)
            name = snapshot["devices"][0]["name"]
            question = root / "controller request.json"
            question.write_bytes(encode({"schema": 1, "questions": [
                {"id": "unsupported-goal", "kind": "feature_plan", "device": name, "goal": "endpoint"},
                {"id": "unrelated-baseline", "kind": "changes"},
            ]}))
            out = root / "Review controller"
            code, result, err = cli("evidence-review", "create", source, question, "--out", out)
            self.assertEqual((code, err, result["counts"]), (2, "", {"recorded": 0, "needs_review": 2}))
            profile = read_json(out / "review.json")["questions"][0]["evidence"]
            self.assertIsNone(profile["profile"])
            self.assertIn({"reason": "requires_direct_schema3"}, profile["evidence_gaps"])
            self.assertIn("Explained feature task selection", (out / "index.html").read_text(encoding="utf-8"))
            self.assertEqual(cli("evidence-review", "verify", out, source,
                                 "--expected-review", result["review_sha256"])[0], 2)
