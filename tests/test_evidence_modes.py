"""Check the operator's optional saved-run endpoint and neighbor views."""

from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from relaymap.engine import Files, digest, encode, run
from relaymap.inventory import inventory, read_json

from tests.test_route_evidence import cli, LAB


class EvidenceModesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.devices = inventory(read_json(LAB / "inventory.json"))
        cls.before = cls.root / "before"
        cls.mixed = cls.root / "mixed"
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            cls.snapshot = run(cls.devices, Files(LAB / "before"), cls.before)
            cls.anchor = digest(encode(cls.snapshot))
            run(cls.devices, Files(LAB / "before"), cls.mixed,
                refresh=cls.before, selected=("core-01",), expected=cls.anchor)

    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))

    def lookup(self, folder, *more, ip="192.0.2.1", device="floor-01", vlan=10):
        return cli("locate", folder, ip, "--scope-device", device, "--scope-vlan", vlan, *more)

    def test_scoped_endpoint_has_verified_literal_line_witnesses(self):
        code, result, err = self.lookup(self.before, "--expected", self.anchor)
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(result["expected_digest_checked"])
        self.assertEqual((result["status"], result["raw_audit"]["status"]),
                         ("scoped_candidate", "qualified"))
        self.assertEqual(result["candidate"], {"mac": "02:00:00:00:00:01", "port": "Gi1/0/24"})
        self.assertEqual(result["raw_audit"]["arp"]["witnesses"], [{"row_number": 2, "line_number": 3}])
        self.assertEqual(result["raw_audit"]["mac"]["witnesses"], [{"row_number": 1, "line_number": 3}])
        for table in result["coverage"]:
            idx, record = next((i, d) for i, d in enumerate(self.snapshot["devices"])
                               if d["name"] == result["device"])
            original = self.before / "raw" / f"{idx}-{table['dataset']}.bin"
            self.assertEqual(digest(original.read_bytes()), table["sha256"])
            self.assertNotIn("body", result["raw_audit"][table["dataset"]])

    def test_early_scope_reason_and_valid_negative_remain_distinct(self):
        code, missing, _ = self.lookup(self.before, ip="192.0.2.222")
        self.assertEqual((code, missing["status"], missing["raw_audit"]["status"]),
                         (2, "no_captured_match", "qualified"))
        code, deferred, _ = self.lookup(self.mixed)
        self.assertEqual((code, deferred["basis"], deferred["raw_audit"]["reason"]),
                         (2, "retained", "not_current_ios_cli"))
        self.assertIsNone(deferred["candidate"])
        code, _, err = cli("locate", self.before, "192.0.2.1", "--scope-vlan", 10)
        self.assertEqual(code, 1)
        self.assertIn("supply both", err)
        code, _, err = self.lookup(self.before, "--expected", "0" * 64)
        self.assertEqual(code, 1)
        self.assertIn("snapshot digest mismatch", err)

    def test_legacy_accepted_hidden_content_never_qualifies_as_scoped(self):
        for dataset, needle, replacement in (
            ("mac", b"Gi1/0/24\n", b"Gi1/0/24 Gi1/0/16\n"),
            ("arp", b"9              0200.0000.0001    ARPA      Vlan10\n",
                    b"9              0200.0000.0001    ARPA      Vlan10 VRF BLUE\n"),
        ):
            with self.subTest(dataset=dataset):
                responses = self.root / f"{dataset}-loose-responses"
                shutil.copytree(LAB / "before", responses)
                raw = responses / "floor-01" / f"{dataset}.txt"
                before = raw.read_bytes()
                self.assertIn(needle, before)
                raw.write_bytes(before.replace(needle, replacement, 1))
                folder = self.root / f"{dataset}-loose-run"
                run(self.devices, Files(responses), folder)
                code, view, _ = self.lookup(folder)
                self.assertEqual((code, view["parsed_status"], view["status"], view["candidate"]),
                                 (2, "scoped_candidate", "partial", None))
                self.assertNotEqual(view["raw_audit"][dataset]["status"], "qualified")

    def test_changed_bytes_after_verification_never_join(self):
        with patch("relaymap.endpoint_evidence.read_file", return_value=b"local changed bytes\n"):
            code, data, err = self.lookup(self.before)
        self.assertEqual((code, data), (1, None))
        self.assertIn("response changed after verification", err)

    def test_path_qualifier_preserves_legacy_but_names_earlier_source(self):
        args = ("path", self.before, "core-01", "floor-02")
        code, original, _ = cli(*args)
        self.assertEqual((code, original["status"]), (0, "reciprocal_chain"))
        code, proof, _ = cli(*args, "--evidence", "--expected", self.anchor)
        self.assertEqual((code, proof["status"], proof["chain_status"]),
                         (0, "recorded_adjacency", "reciprocal_chain"))
        self.assertEqual(proof["hops"][0]["observations"], original["hops"][0]["observations"])
        code, mixed, _ = cli("path", self.mixed, "core-01", "floor-02", "--evidence")
        self.assertEqual((code, mixed["status"]), (2, "inconclusive"))
        self.assertIn("link_origin_retained", mixed["evidence_gaps"])
