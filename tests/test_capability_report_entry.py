"""Check local matrix report creation without modifying any supplied run."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import digest
from tests.test_route_evidence import cli


class CapabilityReportEntryTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))

    def set_up_runs(self, folder):
        code, lab, _ = cli("evidence-lab", "--out", folder / "lab")
        self.assertEqual(code, 0)
        import json
        before = folder / "lab" / "before"
        after = folder / "lab" / "after"
        path = folder / "inputs.json"
        path.write_text(json.dumps({"schema": 1, "snapshots": [
            {"label": label, "folder": str(run.relative_to(folder)),
             "expected_sha256": digest((run / "snapshot.json").read_bytes())}
            for label, run in (("Earlier", before), ("Earlier copy", before), ("Later", after))
        ]}), encoding="utf-8")
        self.assertIsNotNone(lab)
        return path, before, after

    def test_result_unchanged_and_report_has_no_source_filenames_or_raw_fields(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            manifest, before, after = self.set_up_runs(folder)
            first = cli("capability-matrix", manifest)
            seals = tuple((run / "snapshot.json").read_bytes() for run in (before, after))
            target = folder / "Operator report.html"
            second = cli("capability-matrix", manifest, "--report", target,
                         "--expected-manifest", digest(manifest.read_bytes()))
            self.assertEqual((first[0], second[0]), (0, 0))
            self.assertFalse(first[1]["expected_manifest_checked"])
            self.assertTrue(second[1]["expected_manifest_checked"])
            self.assertEqual({**first[1], "expected_manifest_checked": True}, second[1])
            self.assertEqual(tuple((run / "snapshot.json").read_bytes() for run in (before, after)), seals)
            html = target.read_bytes()
            if os.name == "posix":
                self.assertEqual(target.stat().st_mode & 0o077, 0)
            self.assertIn(b"Earlier copy", html)
            self.assertIn(digest(seals[0]).encode(), html)
            self.assertIn(b"No qualified current input", html)
            self.assertNotIn(str(folder).encode(), html)
            self.assertNotIn(b"<script", html)
            self.assertNotIn(b"Gi1/0/24", html)
            self.assertNotIn(b"src=", html)
            again = cli("capability-matrix", manifest, "--report", target)
            self.assertEqual(again[0], 1)
            self.assertEqual(target.read_bytes(), html)

    def test_output_refused_inside_any_input_or_before_failed_pin(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            manifest, before, _ = self.set_up_runs(folder)
            raw = manifest.read_bytes()
            for label, path in (("sealed root", before / "nested.html"),
                                ("sealed raw", before / "raw" / "nested.html"),
                                ("source request", manifest), ("non-html", folder / "review.json"),
                                ("invalid local output", Path("//external/refused.html"))):
                with self.subTest(label=label):
                    code, result, _ = cli("capability-matrix", manifest, "--report", path)
                    self.assertEqual((code, result), (1, None))
            target = folder / "bad-pin.html"
            code, result, _ = cli("capability-matrix", manifest, "--report", target,
                                  "--expected-manifest", "0" * 64)
            self.assertEqual((code, result), (1, None))
            self.assertFalse(target.exists())
            self.assertFalse((before / "nested.html").exists())
            self.assertFalse((before / "raw" / "nested.html").exists())
            self.assertEqual(manifest.read_bytes(), raw)

    def test_same_directory_under_lexically_distinct_local_path_is_not_an_output(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            manifest, before, _ = self.set_up_runs(folder)
            alias = folder / "Local alias of sealed store"
            alias.mkdir()
            target = alias / "report.html"
            actual_samefile = Path.samefile
            def samefile(one, two):
                return True if (one, two) == (alias, before) else actual_samefile(one, two)
            with patch.object(Path, "samefile", samefile):
                code, result, err = cli("capability-matrix", manifest, "--report", target)
            self.assertEqual((code, result), (1, None))
            self.assertIn("outside all input snapshot", err)
            self.assertFalse(target.exists())
