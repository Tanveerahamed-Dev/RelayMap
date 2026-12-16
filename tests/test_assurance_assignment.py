"""The explicit saved assurance result separates assigned from earlier coverage."""

from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from relaymap.assurance_assignment import review_assignment
from relaymap.checks import assurance
from relaymap.engine import Files, digest, encode, recover, run
from relaymap.inventory import inventory
from relaymap.refresh import context
from relaymap.report import render
from tests import test_continued_comparisons as fixture

LAB = fixture.LAB


def _suite(saved):
    return fixture.cli("assurance", saved[0])


class AssuranceAssignment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        captures = fixture.ContinuedComparisons
        cls.addClassCleanup(captures.doClassCleanups)
        captures.setUpClass()
        cls.fixtures = captures
        cls.home = Path(cls.enterClassContext(TemporaryDirectory(prefix="Saved assurance origins ")))

    def test_equal_saved_parse_count_cannot_qualify_the_current_assignment(self):
        before, before_result, _ = _suite(self.fixtures.old)
        after, after_result, _ = _suite(self.fixtures.new)
        held, result, err = _suite(self.fixtures.carried)
        self.assertEqual((before, after, held, err), (0, 2, 2, ""))
        for output in (before_result, after_result, result):
            self.assertEqual(output["dataset_coverage"], {"ok": 3})
        self.assertEqual(before_result["review"], [])
        self.assertEqual(after_result["review"][0]["detail"], "Idle")
        self.assertEqual((result["gaps"], result["review"]), ([], []))
        assessment = result["current_assignment"]
        self.assertEqual(assessment["status"], "held_earlier_assignments")
        self.assertEqual(assessment["requested_result_positions"], 3)
        self.assertEqual(assessment["result_positions_by_assignment"], {
            "assigned": {"requested": 1, "parsed": 1}, "retained": {"requested": 0, "parsed": 0},
            "continued": {"requested": 2, "parsed": 2},
        })
        prior = self.fixtures.recovery
        self.assertEqual(assessment["earlier_devices"], [{
            "device": "core-01", "device_number": 1, "basis": "continued",
            "result_positions": {"requested": 2, "parsed": 2},
            "origin": {"snapshot": prior[1]["id"], "snapshot_sha256": prior[2],
                       "device_record_sha256": digest(encode(prior[1]["devices"][0]))},
        }])
        self.assertEqual({k: v for k, v in result.items() if k != "current_assignment"},
                         assurance(self.fixtures.carried[1]))

    def test_untouched_wire_shapes_and_historical_report_replay(self):
        for case, expected in ((self.fixtures.old, 0), (self.fixtures.new, 2),
                               (self.fixtures.selective, 0), (self.fixtures.recovery, 2)):
            code, result, error = _suite(case)
            self.assertEqual((code, error), (expected, ""))
            self.assertEqual(result, assurance(case[1]))
        root, snapshot, pin = self.fixtures.carried
        before = {p.relative_to(root): (p.stat().st_mtime_ns, digest(p.read_bytes()))
                  for p in root.rglob("*") if p.is_file()}
        code, result, error = fixture.cli("replay", root, "--expected", pin)
        self.assertEqual((code, result["sha256"], error), (0, pin, ""))
        self.assertEqual((root / "report.html").read_bytes(), render(snapshot).encode())
        self.assertEqual(before, {p.relative_to(root): (p.stat().st_mtime_ns, digest(p.read_bytes()))
                                  for p in root.rglob("*") if p.is_file()})

    def _mirrored(self):
        earlier, later = self.home / "earlier mirror inputs", self.home / "latest mirror inputs"
        devices = inventory({"devices": [
            {"name": "core-carried", "host": "192.0.2.1", "platform": "cisco_nxos",
             "datasets": ["bgp", "mac"]},
            {"name": "core-new", "host": "192.0.2.2", "platform": "cisco_nxos",
             "datasets": ["bgp", "mac"]},
        ]})
        for root in (earlier, later):
            for device in devices:
                shutil.copytree(LAB / "after/core-01", root / device.name)
        (earlier / "core-carried/mac.txt").unlink()
        cut, restored, end = (self.home / n for n in ("mirror cut", "mirror recovered", "mirror continued"))
        stop = Event()
        try:
            run(devices, Files(earlier), cut, workers=1, stop=stop, progress=lambda *_: stop.set())
        except InterruptedError:
            pass
        else:
            raise AssertionError("expected completed first device before deterministic stop")
        recover(cut, restored)
        baseline = fixture.pinned(restored)
        run(devices, Files(later), end, workers=1, resume=restored, expected=baseline[2])
        return fixture.pinned(end)

    def test_shared_raw_and_native_ordinal_cannot_merge_earlier_and_assigned_findings(self):
        current = self._mirrored()
        status, result, err = _suite(current)
        self.assertEqual((status, err), (2, ""))
        marks = result["current_assignment"]
        self.assertEqual(marks["result_positions_by_assignment"], {
            "assigned": {"requested": 2, "parsed": 2}, "retained": {"requested": 0, "parsed": 0},
            "continued": {"requested": 2, "parsed": 1},
        })
        self.assertEqual(result["dataset_coverage"], {"ok": 3, "failed": 1})
        self.assertEqual(result["gaps"], [{"device": "core-carried", "dataset": "mac",
                                         "error": "missing_capture"}])
        left, right = (f["evidence"][0] for f in result["review"])
        self.assertEqual((left["row"], left["sha256"]), (right["row"], right["sha256"]))
        self.assertEqual(marks["review_sources"], [
            {"review_number": 1, "basis": "historical_only",
             "devices": [{"device": "core-carried", "assignment": "continued"}]},
            {"review_number": 2, "basis": "assigned_only",
             "devices": [{"device": "core-new", "assignment": "assigned"}]},
        ])
        def proof(refs):
            output = review_assignment(current[1], [{"evidence": refs}])
            return output["review_sources"][0]["basis"]
        self.assertEqual(proof([left, right]), "mixed")
        self.assertEqual(proof([left, {**right, "device": "different"}]), "unbound")
        self.assertEqual(proof([{**left, "row": 0}]), "unbound")
        self.assertEqual(proof([]), "unbound")

    def test_actual_mixed_retained_and_continued_positions_are_disjoint(self):
        devices = inventory({"devices": [
            {"name": "core-01", "host": "192.0.2.1", "platform": "cisco_nxos",
             "datasets": ["bgp", "mac"]},
            {"name": "border-01", "host": "192.0.2.21", "platform": "arista_eos", "datasets": ["bgp"]},
            {"name": "floor-01", "host": "192.0.2.11", "platform": "cisco_ios", "datasets": ["interfaces"]},
        ]})
        original, cut, restored, end = (self.home / n for n in
                                        ("mixed origin", "mixed cut", "mixed recovered", "mixed continued"))
        run(devices, Files(LAB/"before"), original, workers=1)
        ancestor = fixture.pinned(original)

        class StopBorder(Files):
            def collect(self, device, limit, stop):
                if device.name == "border-01":
                    raise InterruptedError
                yield from super().collect(device, limit, stop)

        with self.assertRaises(InterruptedError):
            run(devices, StopBorder(LAB/"before"), cut, workers=1, refresh=original,
                expected=ancestor[2], selected=["core-01", "border-01"])
        recover(cut, restored)
        base = fixture.pinned(restored)
        run(devices, Files(LAB/"before"), end, workers=1, resume=restored, expected=base[2])
        case = fixture.pinned(end)
        code, result, err = _suite(case)
        self.assertEqual((code, err, result["dataset_coverage"]), (2, "", {"ok": 4}))
        self.assertEqual(result["current_assignment"]["result_positions_by_assignment"], {
            "assigned": {"requested": 1, "parsed": 1}, "retained": {"requested": 1, "parsed": 1},
            "continued": {"requested": 2, "parsed": 2},
        })
        old = result["current_assignment"]["earlier_devices"]
        self.assertEqual([(item["device"], item["basis"], item["origin"]["snapshot_sha256"])
                          for item in old], [("core-01", "continued", base[2]),
                                              ("floor-01", "retained", ancestor[2])])
        self.assertEqual(result["observation_times"], context(case[1])["observation_times"])

    def test_changed_selected_body_stops_before_any_assurance_result(self):
        mirror = self.home / "scratch bad copied reply"
        shutil.copytree(self.fixtures.carried[0], mirror)
        path = mirror / "raw/0-mac.bin"
        body = path.read_bytes()
        updated = b"X" + body[1:]
        self.assertEqual(len(updated), len(body))
        self.assertNotEqual(updated, body)
        path.write_bytes(updated)
        code, result, err = fixture.cli("assurance", mirror)
        self.assertEqual((code, result), (1, None))
        self.assertTrue(err)
        self.assertEqual(path.read_bytes(), updated)


if __name__ == "__main__":
    unittest.main()
