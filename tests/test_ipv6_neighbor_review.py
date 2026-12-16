"""Use real saved, sealed runs at the operator API and CLI boundary."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import Files, digest, run, verify
from relaymap.inventory import Device, inventory, read_json
from relaymap.ipv6_neighbor_review import explain_saved_ipv6_neighbor
from tests.test_route_evidence import cli


_FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "ip-interfaces" / "ipv6-cache"
_DEV = "edge-cache"
_KEY = "ipv6_neighbors"


class IPv6NeighborReviewTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("no external program")))
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.run_root = self.root / "saved IPv6 run"
        self.raw_source = _FIXTURE / "responses" / _DEV / f"{_KEY}.txt"

    def build(self, file=None):
        if file is None:
            code, result, err = cli("import", _FIXTURE / "targets.json", _FIXTURE / "responses",
                                    "--out", self.run_root)
            self.assertEqual((code, err.rsplit("\n", 1)[-1]), (0, ""))
            return result["sha256"]
        source = self.root / "capture" / _DEV
        source.mkdir(parents=True)
        (source / f"{_KEY}.txt").write_bytes(file)
        run(inventory(read_json(_FIXTURE / "targets.json")), Files(source.parent), self.run_root)
        return self.sha()

    def sha(self, path=None):
        return digest(((path or self.run_root) / "snapshot.json").read_bytes())

    def query(self, address="FE80::2", interface="Vl6", run=None, expected=None):
        run = run or self.run_root
        return cli("ipv6-neighbor-evidence", run, _DEV, address, "--interface", interface,
                   "--expected", expected or self.sha(run))

    def test_exact_interface_separates_same_ipv6_address_and_printed_states(self):
        sha = self.build()
        for interface, mac, row, state in (("Vl6", "02:00:00:ab:12:01", 1, "STALE"),
                                           ("Vl7", "02:00:00:ab:12:02", 2, "REACH")):
            code, result, err = self.query(interface=interface, expected=sha)
            self.assertEqual((code, err, result["status"]), (0, "", "recorded_neighbor_observation"))
            witness, = result["raw_audit"]["witnesses"]
            self.assertEqual((witness["row_number"], witness["line_number"], witness["mac_address"], witness["state"]),
                             (row, row + 1, mac, state))
            self.assertIsNone(result["vrf"])
            self.assertTrue(result["expected_digest_checked"])
            self.assertEqual(result["receipt"]["sha256"], digest(self.raw_source.read_bytes()))
            self.assertIn("packet delivery", result["statement_scope"])
        code, result, _ = self.query(interface="Vlan6")
        self.assertEqual((code, result["reason"]), (2, "no_captured_match"))
        code, result, _ = self.query("2001:db8:10::2", "GigabitEthernet0/0/2")
        self.assertEqual((code, result["reason"]), (2, "incomplete"))
        self.assertEqual(len(result["raw_audit"]["witnesses"]), 1)

    def test_refuse_silent_extra_scope_and_wrong_saved_digest(self):
        raw = self.raw_source.read_bytes().replace(b"STALE Vl6", b"STALE Vl6 VRF BLUE")
        self.build(raw)
        code, result, _ = self.query()
        self.assertEqual((code, result["receipt"]["status"], result["reason"]), (2, "ok", "unsupported_row"))
        code, result, _ = self.query(expected="0"*64)
        self.assertEqual((code, result), (1, None))
        for address, interface in (("fe80::2%Vl6", "Vl6"), ("::1", "Vl6"), ("fe80::2", "Vl4096")):
            code, result, _ = self.query(address, interface)
            self.assertEqual((code, result), (1, None))

    def test_no_receipt_after_change_between_verify_and_raw_review(self):
        self.build()
        snap = verify(self.run_root)
        raw = self.run_root / "raw" / f"0-{_KEY}.bin"
        raw.write_bytes(raw.read_bytes().replace(b"1201", b"9901"))
        with self.assertRaisesRegex(ValueError, "changed after verification"):
            explain_saved_ipv6_neighbor(self.run_root, snap, _DEV, "fe80::2", interface="Vl6")
        code, result, _ = self.query()
        self.assertEqual((code, result), (1, None))

    def test_retention_keeps_witnesses_but_cannot_call_them_current(self):
        source = self.root / "capture"
        devices = [Device(_DEV, "192.0.2.71", "cisco_ios", (_KEY,)),
                   Device("review-only", "192.0.2.72", "cisco_ios", (_KEY,))]
        for d in devices:
            folder = source / d.name
            folder.mkdir(parents=True)
            (folder / f"{_KEY}.txt").write_bytes(self.raw_source.read_bytes())
        run(devices, Files(source), self.run_root)
        refreshed = self.root / "selective"
        run(devices, Files(source), refreshed, refresh=self.run_root, expected=self.sha(), selected=("review-only",))
        code, result, _ = self.query(run=refreshed)
        self.assertEqual((code, result["basis"], result["reason"]), (2, "retained", "earlier_or_recovered"))
        self.assertEqual(result["origin_snapshot_sha256"], self.sha())
        self.assertEqual(result["raw_audit"]["status"], "qualified")
