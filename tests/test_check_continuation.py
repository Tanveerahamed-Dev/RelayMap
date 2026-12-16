"""Operator rules use current saved evidence, not earlier recovered records."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from relaymap.engine import digest, encode, verify
from tests import test_continued_comparisons as fixture


class CheckContinuation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        captures = fixture.ContinuedComparisons
        cls.addClassCleanup(captures.doClassCleanups)
        captures.setUpClass()
        cls.controls = captures

    def setUp(self):
        self.home = Path(self.enterContext(TemporaryDirectory(prefix="Saved fictional check freshness ")))
        self.rules = self.home / "Reviewed rules.json"
        chosen_floor = self.controls.new[1]["devices"][1]["results"][0]["rows"][0]
        self.floor = {
            "name": "fresh-floor", "platform": "cisco_ios", "dataset": "interfaces",
            "column": "status", "test": "equals", "expect": chosen_floor["status"], "devices": ["floor-01"],
            "where": {"interface": chosen_floor["interface"]},
        }

    def capture(self, which, expected, *, floor=None, core=None):
        original, recorded, pin = which
        self.assertEqual(verify(original, expected=pin), recorded)
        if core is None:
            core = {"name": "one-saved-target", "platform": "cisco_nxos", "dataset": "mac",
                    "column": "ports", "test": "equals", "expect": expected, "devices": ["core-01"],
                    "where": {"vlan_id": "20", "mac_address": "0200.0000.0055"}}
        selected = (self.floor if floor is None else floor)
        rules = [core, selected]
        self.rules.write_bytes(encode({"checks": rules}))
        status, answer, stderr = fixture.cli("check", original, self.rules)
        self.assertEqual(stderr, "")
        self.assertEqual(answer["checks"], rules)
        return status, answer, answer["evaluations"]

    def _tree(self, root):
        return {p.relative_to(root).as_posix(): (digest(p.read_bytes()), p.stat().st_mtime_ns)
                for p in root.rglob("*") if p.is_file()}

    def test_continued_apparent_pass_and_apparent_fail_both_withheld_with_exact_raw_receipt(self):
        which = self.controls.carried
        old = self.controls.recovery
        before = [self._tree(x[0]) for x in (which, old)]
        table = fixture.core_tables(which[1])["mac"]
        digest_of_reply = digest((which[0] / "raw" / "0-mac.bin").read_bytes())
        self.assertEqual(digest_of_reply, table["sha256"])
        self.assertEqual((old[0] / "raw" / "0-mac.bin").read_bytes(),
                         (which[0] / "raw" / "0-mac.bin").read_bytes())
        for expected in ("Eth1/1", "Eth1/2"):
            with self.subTest(expected=expected):
                code, answer, (core, floor) = self.capture(which, expected)
                self.assertEqual((code, answer["summary"], floor["state"]), (2, {"unknown": 1, "pass": 1}, "pass"))
                self.assertEqual((core["state"], core["reason"]), ("unknown", "continued_evidence"))
                self.assertNotIn("samples", core)
                self.assertEqual(core["receipt"], {
                    "basis": "continued", "snapshot": which[1]["id"], "device_number": 1,
                    "result_number": 2, "dataset": "mac", "raw_sha256": digest_of_reply,
                    "origin": {"snapshot": old[1]["id"], "snapshot_sha256": old[2],
                               "device_record_sha256": digest(encode(old[1]["devices"][0]))},
                })
        self.assertEqual(before, [self._tree(x[0]) for x in (which, old)])

    def test_direct_before_after_and_selective_keep_their_exact_states(self):
        for expected, old, new in (("Eth1/1", 0, 3), ("Eth1/2", 3, 0)):
            with self.subTest(expected=expected):
                for scope, status in ((self.controls.old, old), (self.controls.new, new)):
                    code, _, (core, floor) = self.capture(scope, expected)
                    self.assertEqual((code, core["state"], floor["state"]),
                                     (status, "pass" if status == 0 else "fail", "pass"))
                    self.assertIsNone(core["reason"])
                    self.assertNotIn("receipt", core)
                code, _, (down, unaffected) = self.capture(self.controls.selective, expected)
                self.assertEqual((code, down["state"], down["reason"], unaffected["state"]),
                                 (2, "unknown", "not_refreshed", "pass"))
                self.assertNotIn("receipt", down)

    def test_recovery_holds_comparable_captured_result_but_keeps_interrupted_reason(self):
        earlier = self.controls.recovery
        for expected in ("Eth1/1", "Eth1/2"):
            with self.subTest(expected=expected):
                code, answer, (core, floor) = self.capture(earlier, expected)
                self.assertEqual((code, answer["source"], answer["summary"]), (2, "recovery", {"unknown": 2}))
                self.assertEqual((core["state"], core["reason"]), ("unknown", "recovered_evidence"))
                self.assertEqual(core["receipt"]["raw_sha256"], fixture.core_tables(earlier[1])["mac"]["sha256"])
                self.assertEqual(core["receipt"]["origin"], {
                    "snapshot": earlier[1]["id"], "recovered_from": earlier[1]["recovered_from"], "original_source": "files",
                })
                self.assertEqual((floor["state"], floor["reason"]), ("unknown", "interrupted"))
                self.assertNotIn("receipt", floor)

    def test_missing_stays_unrequested_and_current_failure_can_still_fail(self):
        current_floor_failure = {**self.floor, "expect": "invented-different-value"}
        code, result, (core, floor) = self.capture(
            self.controls.carried, "Eth1/1", floor=current_floor_failure,
        )
        self.assertEqual((code, result["summary"], core["state"], floor["state"]),
                         (3, {"unknown": 1, "fail": 1}, "unknown", "fail"))
        omitted = {"name": "never asked", "platform": "cisco_nxos", "dataset": "ports", "column": "status",
                   "test": "equals", "expect": "connected", "devices": ["core-01"]}
        code, _, (core, floor) = self.capture(self.controls.carried, "unused", core=omitted)
        self.assertEqual((code, core["state"], core["reason"], floor["state"]),
                         (2, "unknown", "not_requested", "pass"))
        self.assertNotIn("receipt", core)
