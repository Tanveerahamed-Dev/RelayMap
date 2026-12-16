"""The explicit saved forwarding review must withhold copied transactions."""

import shutil
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from relaymap import forwarding
from relaymap.engine import Files, digest, encode, recover, run
from relaymap.inventory import inventory, read_json
from relaymap.report import render
from relaymap.workspace import build_forwarding_path_demo, forwarding_assets
from tests.test_continued_comparisons import cli, pinned
from tests.test_forwarding import DEVICES, EDGE, INPUT, NEXUS, TARGET

NEXUS_ROLES = {"routes": "routing", "fib": "forwarding",
               "forwarding_adjacency": "adjacency"}


class ForwardingContinuation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("no sockets")))
        cls.enterClassContext(patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")))
        cls.enterClassContext(patch("subprocess.Popen", side_effect=AssertionError("no child processes")))
        cls.home = Path(cls.enterClassContext(TemporaryDirectory()))
        cls.devices = DEVICES[:2]
        cls.new_inputs = cls.home / "other fixture"
        shutil.copytree(INPUT, cls.new_inputs)
        fib = cls.new_inputs / NEXUS.name / "fib.txt"
        body = fib.read_bytes()
        changed = body.replace(b"198.51.100.0/24     192.0.2.2",
                               b"198.51.100.0/24     192.0.2.4", 1)
        assert changed != body and len(changed) == len(body)
        fib.write_bytes(changed)
        cls.old = cls.capture("original", INPUT)
        cls.new = cls.capture("independently assigned", cls.new_inputs)
        cls.selective = cls.capture("selected only", cls.new_inputs, refresh=cls.old[0],
                                    expected=cls.old[2], selected=[EDGE.name])
        # Retain both the positive and contradictory historical local results.
        cls.continued, cls.recovery = cls.continue_with("earlier match", INPUT, cls.new_inputs)
        cls.other_continued, cls.other_recovery = cls.continue_with("earlier mismatch",
                                                                   cls.new_inputs, INPUT)

    @classmethod
    def capture(cls, name, inputs, *, devices=None, **options):
        folder = cls.home / name
        run(cls.devices if devices is None else devices, Files(inputs), folder, workers=1, **options)
        return pinned(folder)

    @classmethod
    def continue_with(cls, label, earlier, later, *, devices=None):
        cut = cls.home / (label + " interrupted")
        stop = threading.Event()
        try:
            run(cls.devices if devices is None else devices, Files(earlier), cut,
                workers=1, stop=stop, progress=lambda *_: stop.set())
        except InterruptedError:
            pass
        else:
            raise AssertionError("fixture did not stop after its first complete transaction")
        restored = cls.home / (label + " recovered")
        recover(cut, restored)
        recovery = pinned(restored)
        continued = cls.capture(label + " continued", later, devices=devices,
                                resume=restored, expected=recovery[2])
        assert set(continued[1]["continuation"]["retained"]) == {"0"}
        return continued, recovery

    def lookup(self, saved, *, device=NEXUS.name, target=TARGET, table="fib", expected=None):
        return cli("forwarding", "lookup", saved[0], device, target, "--table", table,
                   "--expected", saved[2] if expected is None else expected)

    def coverage(self, saved):
        return cli("forwarding", "coverage", saved[0], "--expected", saved[2])

    def test_historical_match_or_difference_binds_all_saved_roles_but_never_returns_success(self):
        for continued, recovery, baseline, comparison, reviews in (
            (self.continued, self.recovery, self.old, "same_observations", ["earlier_or_recovered"]),
            (self.other_continued, self.other_recovery, self.new, "different_next_hops",
             ["earlier_or_recovered", "different_next_hops", "adjacency_needs_review"]),
        ):
            with self.subTest(comparison=comparison):
                code, actual, err = self.lookup(continued)
                self.assertEqual((code, err, actual["basis"], actual["comparison"], actual["review"]),
                                 (2, "", "continued", comparison, reviews))
                self.assertEqual((actual["address"], actual["routing"]["scope"],
                                  actual["forwarding"]["scope"]), (TARGET, "default", "default/base"))
                self.assertEqual(actual["origin"], {"snapshot": recovery[1]["id"],
                    "snapshot_sha256": recovery[2],
                    "device_record_sha256": digest(encode(recovery[1]["devices"][0]))})
                legacy = forwarding.lookup(continued[1], NEXUS.name, TARGET, "fib")
                self.assertEqual(legacy["basis"], "current")  # Historical report/path contract.
                self.assertEqual({**actual, "basis": legacy["basis"], "review": legacy["review"],
                                  "origin": None}, {**legacy, "origin": None})
                baseline_result = self.lookup(baseline)[1]
                for dataset, role in NEXUS_ROLES.items():
                    copied = (continued[0] / "raw" / ("0-" + dataset + ".bin")).read_bytes()
                    parent = (recovery[0] / "raw" / ("0-" + dataset + ".bin")).read_bytes()
                    self.assertEqual(copied, parent)
                    self.assertEqual(actual[role]["sha256"], digest(parent))
                    self.assertEqual(actual[role], baseline_result[role] |
                                     {"captured": actual[role]["captured"]})

    def test_coverage_marks_only_copied_devices_and_preserves_historical_parsed_count(self):
        old = forwarding.summary(self.continued[1])
        code, result, err = self.coverage(self.continued)
        self.assertEqual((code, err, result["incomplete"]), (2, "", True))
        self.assertEqual((result["requested"], result["accepted"]),
                         (old["requested"], old["accepted"]))
        self.assertEqual(result["accepted"], result["requested"])
        for corrected, previous in zip(result["coverage"], old["coverage"], strict=True):
            if corrected["device"] == NEXUS.name:
                self.assertEqual(corrected["basis"], "continued")
                self.assertEqual(corrected["origin"]["snapshot_sha256"], self.recovery[2])
                self.assertEqual({k: v for k, v in corrected.items() if k != "origin"},
                                 {**previous, "basis": "continued"})
            else:
                self.assertEqual(corrected, previous)
        current = self.lookup(self.continued, device=EDGE.name, table="cef_detail")
        self.assertEqual((current[1]["basis"], current[1]["routing"]["scope"]),
                         ("current", "unlabelled"))
        self.assertNotIn("origin", current[1])

    def test_direct_selective_and_recovery_projection_unchanged(self):
        for saved, code, basis in ((self.old, 0, "current"), (self.new, 2, "current"),
                                   (self.selective, 2, "retained"), (self.recovery, 2, "recovery")):
            with self.subTest(basis=basis, expected=code):
                status, result, err = self.lookup(saved)
                self.assertEqual((status, err, result["basis"]), (code, "", basis))
                self.assertEqual(result, forwarding.lookup(saved[1], NEXUS.name, TARGET, "fib"))
                self.assertEqual(self.coverage(saved)[1], forwarding.summary(saved[1]))

    def test_pinned_cli_no_mutation_and_legacy_sealed_html_exact(self):
        root, snapshot, pin = self.continued

        def fingerprint():
            return {p.relative_to(root).as_posix(): (p.stat().st_mtime_ns, p.stat().st_mode,
                                                    digest(p.read_bytes()) if p.is_file() else None)
                    for p in (root, *root.rglob("*"))}

        original = fingerprint()
        code, output, err = self.lookup(self.continued, expected="0" * 64)
        self.assertEqual((code, output), (1, None))
        self.assertIn("digest", err)
        self.assertEqual(self.lookup(self.continued)[0], 2)
        code, output, err = cli("replay", root, "--expected", pin)
        self.assertEqual((code, err, output["sha256"]), (0, "", pin))
        self.assertEqual((root / "report.html").read_bytes(), render(snapshot).encode())
        self.assertEqual(fingerprint(), original)

    def test_stronger_directional_review_still_qualifies_the_original_destination(self):
        root = self.home / "positive path example"
        build_forwarding_path_demo(root)
        saved = pinned(root)
        def path(item):
            return cli("forwarding", "path", item[0], "fabric-a", "198.51.100.74",
                       "--vrf", "default", "--select", "fabric-a=fib", "--select", "fabric-b=fib",
                       "--expected", item[2])

        code, out, err = path(saved)
        self.assertEqual((code, err, out["status"]), (0, "", "recorded_rib_fib_path"))
        self.assertEqual([x["device"] for x in out["hops"]], ["fabric-a", "fabric-b"])
        self.assertEqual([(x["vrf"], x["destination"]) for x in out["hops"]],
                         [("default", "198.51.100.74")] * 2)
        with forwarding_assets() as folder:
            sources = folder / "path" / "responses"
            devices = inventory(read_json(folder / "path" / "inventory.json"))
            continued, _ = self.continue_with("directional path", sources, sources, devices=devices)
        held_status, held, err = path(continued)
        self.assertEqual((held_status, err, held["status"]), (2, "", "inconclusive"))
        self.assertTrue(any("continued" in gap for gap in held["evidence_gaps"]))


if __name__ == "__main__":
    unittest.main()
