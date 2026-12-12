"""The portable activity log is a local diagnostic, never a replay input."""

import hashlib
import io
import json
import re
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from relaymap import activity, activity_report
from relaymap.activity_window import STAGES
from relaymap.engine import verify
from relaymap.operation_sources import _hash
from tests.test_activity import invoke
from tests.test_site_jobs import DEVICE, FLEET


def read(path):
    raw = path.read_text("utf-8")
    found = re.search(
        r'<script type="application/json" id="data">(.*?)</script>', raw, re.DOTALL
    )
    if not found:
        raise ValueError("missing data")
    return json.loads(found[1])


class ActivityExport(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.file = self.base / "activity report.html"
        self.out = self.base / "run"
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )

    def test_cli_uses_the_same_log_as_the_display_keeps_gaps_and_checks_bytes(self):
        result, events, logs = invoke(
            "--activity-report",
            self.file,
            "--activity",
            "route-limits",
            "demo",
            "--out",
            self.out,
            code=2,
        )
        report = read(self.file)
        self.assertEqual(report["recent"], events)
        self.assertEqual(report["phase"], "sealed")
        self.assertEqual(report["totals"]["accepted"], result["parsed"])
        self.assertEqual(report["totals"]["skipped"], 5)
        self.assertEqual(report["sequence"], len(events))
        self.assertTrue({e["stage"] for e in events} <= STAGES.keys())
        self.assertIn(hashlib.sha256(self.file.read_bytes()).hexdigest(), logs)
        self.assertFalse(any("BLUE" in str(e) or "AMBER" in str(e) for e in events))
        with self.assertRaises((ValueError, NotADirectoryError, OSError)):
            verify(self.file)
        self.assertEqual(len(verify(self.out)["devices"]), 3)

    def test_previous_records_and_new_work_do_not_add_together(self):
        _, events, _ = invoke(
            "--activity-report",
            self.file,
            "lab",
            "--refresh",
            "--site-limits",
            "--out",
            self.out,
            code=3,
        )
        data = read(self.file)
        self.assertFalse(events)
        self.assertEqual({r["run"] for r in data["recent"]}, {1, 2})
        self.assertEqual(data["totals"]["previous"], 4)
        self.assertEqual(data["totals"]["accepted"], 19)
        self.assertEqual(data["totals"]["finished"], 6)
        self.assertTrue(all(r["run"] == 2 for r in data["rows"]))
        for key in ("before", "after"):
            self.assertEqual(len(verify(self.out / key)["devices"]), 6)

    def test_control_counts_do_not_hide_independent_review(self):
        invoke(
            "--activity-report",
            self.file,
            "catalyst",
            "demo",
            "--out",
            self.out,
            code=2,
        )
        data = read(self.file)
        self.assertEqual(data["provider"], "catalyst_center")
        self.assertEqual(data["totals"]["stored"], 10)
        self.assertEqual(data["totals"]["failed"], 0)
        self.assertEqual(verify(self.out)["catalyst"]["review"], 4)
        self.assertNotIn("192.0.2.", self.file.read_text("utf8"))

    def test_path_validation_precedes_the_device_operation(self):
        self.file.write_bytes(b"original")
        for target in [
            self.file,
            self.base / "wrong.csv",
            self.base / "missing" / "trace.html",
        ]:
            invoke(
                "--activity-report",
                target,
                "route-limits",
                "demo",
                "--out",
                self.out,
                code=1,
            )
            self.assertFalse(self.out.exists())
        self.assertEqual(self.file.read_bytes(), b"original")
        same = self.base / "one.html"
        invoke("--activity-report", same, "route-limits", "demo", "--out", same, code=1)
        self.assertFalse(same.exists())
        _, _, message = invoke(
            "--activity-report", same, "collect", DEVICE, "--out", self.out, code=1
        )
        self.assertFalse(same.exists())
        self.assertFalse(self.out.exists())
        self.assertTrue(message)
        invoke("--activity-report", same, "sources", "build", "--out", self.out, code=1)
        self.assertFalse(self.out.exists())
        self.assertFalse(same.exists())

    def test_readback_rejects_a_changed_file_and_preserves_the_seal(self):
        with patch.object(activity_report, "local_read", return_value=b"different"):
            _, _, message = invoke(
                "--activity-report",
                self.file,
                "route-limits",
                "demo",
                "--out",
                self.out,
                code=1,
            )
        self.assertIn("Activity report write failed", message)
        self.assertEqual(len(verify(self.out)["devices"]), 3)
        self.assertTrue(self.file.exists())

    def test_report_content_policy_uses_exact_hashes_and_no_external_load(self):
        board = activity.Board()
        with self.assertRaises(ValueError):
            activity_report.render(board.frame())
        board.devices(FLEET, "files", {}, set())
        board.ready(0, 0)
        board.phase_at(0, "reading", 1, "version")
        html = activity_report.render(board.frame()).decode()
        self.assertNotIn("{{", html)
        self.assertIn("connect-src 'none'", html)
        self.assertNotIn("unsafe-inline", html)
        self.assertNotRegex(html, r"<script [^>]*src=")
        for body in re.findall(
            r"<(?:style|script)[^>]*>(.*?)</(?:style|script)>", html, re.DOTALL
        ):
            self.assertIn(_hash(body), html)
        state = board.frame()
        code = activity_report.save(state, self.file)
        self.assertEqual(code, hashlib.sha256(self.file.read_bytes()).hexdigest())
        self.assertEqual(read(self.file)["phase"], "collecting")
        board.end("aborted")
        with self.assertRaises(FileExistsError):
            activity_report.save(board.frame(), self.file)
        self.assertEqual(read(self.file)["phase"], "collecting")

    def test_last_state_export_after_interruption_does_not_mask_original_error(self):
        args = Namespace(
            action="import",
            operation=None,
            activity_report=self.file,
            activity=False,
            out=self.out,
        )

        def simulate(_):
            board = activity.current()
            board.devices(FLEET, "ssh", {}, set())
            board.phase_at(0, "command_pending", 1, "version")
            board.end("stopped")
            raise InterruptedError("stop in local simulation")

        with redirect_stderr(io.StringIO()), self.assertRaises(InterruptedError):
            activity_report.execute(args, simulate)
        data = read(self.file)
        self.assertEqual(data["totals"]["finished"], 0)
        self.assertEqual(data["totals"]["uncertain"], 1)
        self.assertEqual(data["phase"], "stopped")
        self.assertNotIn("stop in local simulation", self.file.read_text("utf8"))
        args.activity_report = self.base / "second.html"
        with (
            patch.object(activity_report, "save", side_effect=OSError),
            redirect_stderr(io.StringIO()),
            self.assertRaises(InterruptedError),
        ):
            activity_report.execute(args, simulate)
