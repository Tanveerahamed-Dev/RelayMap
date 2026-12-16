"""Exact saved port status is adjudicated as evidence, not live link health."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import Files, digest, encode, run, verify
from relaymap.inventory import Device, inventory, read_json
from relaymap.port_status_review import explain_saved_port_status
from tests.test_route_evidence import cli


DEMO = Path(__file__).resolve().parents[1]/"examples"/"demo"


class PortStatusEntryTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("use saved responses only")))
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.out = self.root/"run"

    def query(self, device, port, *, root=None):
        root = root or self.out
        return cli("port-status-evidence", root, device, port,
                   "--expected", digest((root/"snapshot.json").read_bytes()))

    def test_positive_status_token_does_not_mean_connected_or_current(self):
        code, loaded, err = cli("import", DEMO/"inventory.json", DEMO/"responses", "--out", self.out)
        self.assertEqual((code, loaded["parsed"], loaded["requested"]), (2, 19, 20), err)
        for device, port, literal, vlan, line in (
            ("floor-02", "Gi1/0/2", "connected", "20", 3),
            ("floor-02", "Gi1/0/1", "notconnect", "1", 2),
            ("core-01", "Eth1/1", "connected", "trunk", 4),
        ):
            with self.subTest(device=device, port=port):
                rc, view, err = self.query(device, port)
                self.assertEqual((rc, err, view["status"]), (0, "", "recorded_port_status"))
                self.assertTrue(view["expected_digest_checked"])
                unchecked = cli("port-status-evidence", self.out, device, port)[1]
                self.assertFalse(unchecked["expected_digest_checked"])
                self.assertEqual({**unchecked, "expected_digest_checked": True}, view)
                w = view["raw_audit"]["witness"]
                self.assertEqual((w["status"], w["vlan_id"], w["line_number"]), (literal, vlan, line))
                self.assertNotIn("name", w)
                self.assertEqual(view["receipt"]["sha256"], digest((DEMO/"responses"/device/"ports.txt").read_bytes()))
                self.assertIn("No current link", view["statement_scope"])
        shifted = self.root/"shifted floor"
        before = DEMO.parent/"lab"/"before"
        run([Device("floor-01", "192.0.2.11", "cisco_ios", ("ports",))], Files(before), shifted)
        rc, held, _ = self.query("floor-01", "Gi1/0/1", root=shifted)
        self.assertEqual((rc, held["status"], held["raw_audit"]["reason_line"]), (2, "inconclusive", 4))
        self.assertIsNone(held["raw_audit"]["witness"])
        self.assertEqual(self.query("core-01", "Ethernet1/1")[1]["reason"], "unsupported_literal_for_profile")

    def test_ambiguous_name_does_not_silently_change_status_and_vlan(self):
        device = Device("floor-02", "192.0.2.12", "cisco_ios", ("ports",))
        source = self.root/"changed"/device.name
        source.mkdir(parents=True)
        body = (DEMO/"responses"/device.name/"ports.txt").read_bytes()
        hidden = body.replace(b"workstation-02", b"disabled 10   ")
        self.assertEqual(len(body), len(hidden))
        (source/"ports.txt").write_bytes(hidden)
        loaded = run([device], Files(source.parent), self.out)
        self.assertEqual(loaded["devices"][0]["results"][0]["status"], "ok")
        rc, held, _ = self.query(device.name, "Gi1/0/2")
        self.assertEqual((rc, held["reason"], held["raw_audit"]["reason_line"]), (2, "row_mismatch", 3))
        self.assertIsNone(held["raw_audit"]["witness"])

    def test_retained_rows_are_not_promoted_and_raw_rebinding_is_checked(self):
        source = DEMO/"responses"
        devices = inventory(read_json(DEMO/"inventory.json"))
        run(devices, Files(source), self.out)
        sha = digest((self.out/"snapshot.json").read_bytes())
        later = self.root/"another selected device"
        run(devices, Files(source), later, refresh=self.out, selected=("core-01",), expected=sha)
        code, held, _ = self.query("floor-02", "Gi1/0/2", root=later)
        self.assertEqual((code, held["basis"], held["reason"]), (2, "retained", "earlier_or_recovered"))
        self.assertEqual(held["origin_snapshot_sha256"], sha)
        self.assertIsNone(held["raw_audit"])
        snapshot = verify(self.out)
        token = self.out/"raw"/"2-ports.bin"
        original = token.read_bytes()
        token.write_bytes(original.replace(b"workstation-02", b"workstation-03"))
        with self.assertRaisesRegex(ValueError, "changed after verification"):
            explain_saved_port_status(self.out, snapshot, "floor-02", "Gi1/0/2")

    def test_saved_review_keeps_unsupported_spelling_separate(self):
        run(inventory(read_json(DEMO/"inventory.json")), Files(DEMO/"responses"), self.out)
        sha = digest((self.out/"snapshot.json").read_bytes())
        spec = self.root/"request.json"
        spec.write_bytes(encode({"schema": 1, "questions": [
            {"id": "short", "kind": "port_status", "device": "core-01", "port": "Eth1/1"},
            {"id": "long", "kind": "port_status", "device": "core-01", "port": "Ethernet1/1"},
            {"id": "disabled", "kind": "port_status", "device": "floor-02", "port": "Gi1/0/1"},
        ]}))
        report = self.root/"review"
        code, data, err = cli("evidence-review", "create", self.out, spec, "--expected", sha, "--out", report)
        self.assertEqual((code, data["counts"]), (2, {"recorded": 2, "needs_review": 1}), err)
        shown = (report/"index.html").read_text(encoding="utf-8")
        for sample in ("printed connected", "VLAN field trunk", "printed notconnect",
                       "unsupported literal for profile"):
            self.assertIn(sample, shown)
        self.assertNotIn("workstation-02", shown)
        self.assertEqual(cli("evidence-review", "verify", report, self.out, "--expected", sha,
                             "--expected-review", data["review_sha256"])[1]["integrity"], "verified")
