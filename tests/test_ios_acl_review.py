"""Archived source receipts and a separately associated reviewed named ACL model."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import Files, digest, encode, run, verify
from relaymap.inventory import decode_json, inventory, read_json
from relaymap.ios_acl_review import explain_saved_acl_reference
from tests.test_route_evidence import cli


LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
TARGETS = LAB / "policy-interface.json"
CAPTURES = LAB / "policy-interface"
DISPLAY = LAB / "acl-review.txt"
IFACE, DEVICE, ACL = "GigabitEthernet0/0", "policy-gateway", "REVIEW-LAB"


class IosAclReviewTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("saved files only")))
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.snapshot = self.folder / "saved reference"
        code, run_summary, _ = cli("import", TARGETS, CAPTURES, "--out", self.snapshot)
        self.assertEqual((code, run_summary["parsed"]), (0, 1))
        self.sha = run_summary["sha256"]
        self.display = self.folder / "Reviewed ACL.txt"
        self.display.write_bytes(DISPLAY.read_bytes())
        self.declaration = self.folder / "Declared scope.json"
        self.question = decode_json((LAB / "acl-reference-template.json").read_bytes())
        self.question["snapshot"] = run_summary["snapshot"]
        self.declaration.write_bytes(encode(self.question))

    def model(self, bad_pin=None):
        pins = {"--expected": self.sha, "--expected-declaration": digest(self.declaration.read_bytes()),
                "--expected-display": digest(self.display.read_bytes())}
        if bad_pin:
            pins[bad_pin] = "0" * 64
        return cli("acl-saved-evidence", self.snapshot, self.declaration, self.display, *(p for pair in pins.items()
                                                                                        for p in pair))

    def test_actual_local_reference_and_separate_file_rule_receipts(self):
        code, ref, err = cli("acl-reference", self.snapshot, DEVICE, IFACE, ACL, "--direction", "inbound",
                             "--expected", self.sha)
        self.assertEqual((code, err, ref["status"]), (0, "", "recorded_reference"))
        original = (CAPTURES / DEVICE / "ip_interfaces.txt").read_bytes()
        line6 = original.splitlines()[5]
        proof = ref["raw_audit"]["observation"]
        self.assertEqual((proof["native_row"], proof["line_number"], proof["line_sha256"]),
                         (1, 6, digest(line6)))
        self.assertEqual(ref["receipt"]["sha256"], digest(original))
        self.assertEqual(ref["receipt"]["sha256"], ref["raw_audit"]["source"]["sha256"])
        self.assertEqual((proof["common_state"], proof["common_line"]), ("not_set", 5))

        code, result, err = self.model()
        self.assertEqual((code, err, result["status"]), (0, "", "reviewed_reference_and_model"))
        self.assertEqual(result["reference"]["receipt"], ref["receipt"])
        self.assertEqual((result["model"]["status"], result["model"]["decision"]["sequence"]),
                         ("modeled_deny", 10))
        self.assertIn("policy_enforcement", result["unestablished"])
        self.assertNotIn(str(self.folder), str(result))

    def test_a_matching_saved_model_cannot_repair_missing_or_wrong_reference(self):
        self.question["direction"] = "outgoing"
        self.declaration.write_bytes(encode(self.question))
        code, result, _ = self.model()
        self.assertEqual((code, result["reason"]), (2, "saved_reference_unqualified"))
        self.assertEqual(result["reference"]["raw_audit"]["observation"]["state"], "not_set")
        self.assertEqual(result["model"]["status"], "modeled_deny")
        self.question["direction"] = "inbound"
        self.question["expected_sequences"] = [10, 20, 40]
        self.declaration.write_bytes(encode(self.question))
        code, result, _ = self.model()
        self.assertEqual((code, result["reason"], result["reference"]["status"]),
                         (2, "saved_display_model_unqualified", "recorded_reference"))
        self.assertIsNone(result["model"]["decision"])

    def test_separate_byte_pins_and_exact_snapshot_id(self):
        for key in ("--expected", "--expected-declaration", "--expected-display"):
            code, result, err = self.model(bad_pin=key)
            self.assertEqual((code, result), (1, None))
            self.assertIn("digest mismatch", err)
        self.question["snapshot"] = "0" * 32
        self.declaration.write_bytes(encode(self.question))
        code, result, _ = self.model()
        self.assertEqual((code, result["reason"], result["reference"], result["model"]),
                         (2, "declaration_snapshot_mismatch", None, None))

    def test_changed_bytes_and_legacy_projection_of_hidden_direction_hold(self):
        verified = verify(self.snapshot)
        raw = self.snapshot / "raw" / "0-ip_interfaces.bin"
        raw.write_bytes(raw.read_bytes().replace(b"\n", b"\r\n"))
        with self.assertRaisesRegex(ValueError, "changed after verification"):
            explain_saved_acl_reference(self.snapshot, verified, DEVICE, IFACE, "inbound", ACL)
        self.assertEqual(self.model()[0], 1)

        source = self.folder / "hidden field" / DEVICE
        source.mkdir(parents=True)
        original = (CAPTURES / DEVICE / "ip_interfaces.txt").read_bytes()
        (source / "ip_interfaces.txt").write_bytes(original + b"   Inbound Packet Filter is NOT-PRINTED-ON-OLD-PROJECTION\n")
        other = self.folder / "alternate"
        run(inventory(read_json(TARGETS)), Files(source.parent), other)
        snap = verify(other)
        table = snap["devices"][0]["results"][0]
        self.assertEqual(table["status"], "ok")
        self.assertEqual(table["rows"], verified["devices"][0]["results"][0]["rows"])
        outcome = explain_saved_acl_reference(other, snap, DEVICE, IFACE, "inbound", ACL)
        self.assertEqual(outcome["status"], "inconclusive")
        self.assertIsNone(outcome["raw_audit"]["observation"])
