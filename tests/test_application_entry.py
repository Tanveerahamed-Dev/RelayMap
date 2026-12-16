"""Independent source and route evidence through the pinned local entry point."""

import os
from pathlib import Path
from shutil import move
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import digest, encode
from relaymap.inventory import decode_json
from tests.test_route_evidence import cli


LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"


class ApplicationEntryTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("no executable workflow")))
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.run = self.root / "saved service topology"
        code, snapshot, _ = cli("import", LAB / "service-network.json", LAB / "service-network", "--out", self.run)
        self.assertEqual((code, snapshot["parsed"], snapshot["requested"]), (0, 6, 6))
        self.pin = snapshot["sha256"]
        self.binds = self.root / "service declarations.json"
        self.question = self.root / "one reviewed flow.json"
        self.manifest = decode_json((LAB / "service-bindings-template.json").read_bytes())
        self.manifest["snapshot"] = snapshot["snapshot"]
        self.query = decode_json((LAB / "service-question.json").read_bytes())
        self.rewrite()

    def rewrite(self):
        self.binds.write_bytes(encode(self.manifest))
        self.question.write_bytes(encode(self.query))

    def query_cli(self, *, expected=None, bindings=None, question=None, extras=()):
        return cli("application-evidence", self.run, self.binds, self.question, "--expected", expected or self.pin,
                   "--expected-bindings", bindings or digest(self.binds.read_bytes()),
                   "--expected-question", question or digest(self.question.read_bytes()), *extras)

    def test_same_address_selects_exact_service_but_never_simulates_transport(self):
        code, first, _ = self.query_cli()
        self.assertEqual((code, first["status"], first["identity"]["row_number"]), (0, "recorded_service_rib_pair", 1))
        self.assertFalse(first["routing_uses_service_fields"])
        self.assertIn("service_health", first["unestablished"])
        self.assertIn("delivery", first["unestablished"])
        for leg, names in (("forward", ["service-west", "service-east"]),
                           ("return", ["service-east", "service-return", "service-west"])):
            self.assertEqual(first["routing"][leg]["pair_status"], "recorded_rib_direction")
            branch, = first["routing"][leg]["branches"]
            self.assertEqual([step["device"] for step in branch["steps"]], names)
            self.assertTrue(all(step["route_receipt"]["sha256"] for step in branch["steps"]))
        self.query["selection"].update(workload="training-reports", service="metrics", port=8443)
        self.rewrite()
        code, second, _ = self.query_cli()
        self.assertEqual((code, second["identity"]["row_number"]), (0, 2))
        self.assertNotEqual(first["identity"], second["identity"])
        self.assertEqual(first["routing"], second["routing"])
        self.query["selection"]["workload"] = "training-shadow"
        self.rewrite()
        code, held, _ = self.query_cli()
        self.assertEqual((code, held["reason"], held["identity"]["row_number"], held["routing"]),
                         (2, "cross_scope_routing_unmodeled", 3, None))

    def test_separate_pins_and_moved_original_inputs(self):
        before = self.run / "snapshot.json"
        files = (self.binds, self.question, before)
        initial = [item.read_bytes() for item in files]
        code, result, _ = self.query_cli()
        self.assertEqual(code, 0)
        self.assertTrue(all(result["input_pins"][f"expected_{name}_checked"]
                            for name in ("snapshot", "bindings", "question")))
        old = self.run
        self.run = self.root / "moved original"
        move(old, self.run)
        code, moved, _ = self.query_cli()
        self.assertEqual((code, moved), (0, result))
        self.assertEqual([item.read_bytes() for item in (*files[:2], self.run / "snapshot.json")], initial)
        for pin in ("expected", "bindings", "question"):
            code, result, err = self.query_cli(**{pin:"0" * 64})
            self.assertEqual((code, result), (1, None))
            self.assertIn("digest mismatch", err)

    def test_private_html_never_overwrites_or_writes_inside_original_run(self):
        target = self.root / "New service report.html"
        code, before, _ = self.query_cli()
        self.assertEqual(code, 0)
        code, attached, _ = self.query_cli(extras=("--report", target))
        self.assertEqual((code, attached), (0, before))
        page = target.read_bytes()
        if os.name == "posix":
            self.assertEqual(target.stat().st_mode & 0o077, 0)
        self.assertNotIn(str(self.root).encode(), page)
        self.assertNotIn(b"<script", page)
        self.assertIn(before["input_pins"]["bindings_file_sha256"].encode(), page)
        code, _, _ = self.query_cli(extras=("--report", target))
        self.assertEqual(code, 1)
        self.assertEqual(target.read_bytes(), page)
        under_raw = self.run / "raw" / "report.html"
        code, _, _ = self.query_cli(extras=("--report", under_raw))
        self.assertEqual(code, 1)
        self.assertFalse(under_raw.exists())
        held = self.root / "Wrong pin.html"
        code, _, _ = self.query_cli(bindings="0"*64, extras=("--report", held))
        self.assertEqual(code, 1)
        self.assertFalse(held.exists())

    def test_reviewed_revision_does_not_override_manifest_identity_or_missing_leg(self):
        self.query["selection"]["revision"] = "earlier-revision"
        self.rewrite()
        code, result, _ = self.query_cli()
        self.assertEqual((code, result["reason"], result["routing"]), (2, "revision_mismatch", None))
        self.query["selection"]["revision"] = self.manifest["revision"]
        self.manifest["bindings"].append(dict(self.manifest["bindings"][0]))
        self.rewrite()
        code, result, _ = self.query_cli()
        self.assertEqual((code, result["reason"], result["routing"]), (2, "manifest_identity_conflict", None))
        self.assertIn("duplicate_binding", result["evidence_gaps"])
        self.manifest["bindings"].pop()
        self.query["max_hops"] = 2
        self.rewrite()
        code, result, _ = self.query_cli()
        self.assertEqual((code, result["status"]), (2, "inconclusive"))
        self.assertEqual(result["identity"]["status"], "declared_binding_selected")
        self.assertEqual(result["routing"]["forward"]["pair_status"], "recorded_rib_direction")
        self.assertEqual(result["routing"]["return"]["pair_status"], "inconclusive")
        self.assertIn("return_hop_limit", result["evidence_gaps"])

    def test_duplicate_key_extra_instruction_and_unc_inputs_do_not_produce_a_result(self):
        raw = self.question.read_bytes()
        for change in (raw.replace(b'"schema":1', b'"schema":1,"schema":1'),
                       raw.replace(b'"schema":1', b'"schema":1,"action":"run"'),
                       raw.replace(b'"port":443', b'"port":NaN')):
            self.question.write_bytes(change)
            code, result, _ = self.query_cli()
            self.assertEqual((code, result), (1, None))
        code, result, _ = cli("application-evidence", self.run, "//not-a-local-source.example/invalid.json",
                              self.question, "--expected", self.pin, "--expected-bindings", "0" * 64)
        self.assertEqual((code, result), (1, None))
