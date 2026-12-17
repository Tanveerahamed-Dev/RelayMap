"""Verify local transfer form, exact backend dispatch and queued native controls."""

from importlib.util import find_spec
from pathlib import Path
from queue import SimpleQueue
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from relaymap import project_transfer_panel as panel
from relaymap.engine import Files, digest, encode, run
from relaymap.evidence_review import build_saved_review
from relaymap.inventory import inventory, read_json

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"


def packing(root):
    return {
        "review": str(root / "Saved review"),
        "current": str(root / "Selected snapshot"),
        "baseline": str(root / "Baseline snapshot"),
        "review_sha": "a" * 64,
        "current_sha": "b" * 64,
        "baseline_sha": "c" * 64,
        "archive_out": str(root / "Private project.zip"),
    }


def reopening(root):
    return {
        "archive_in": str(root / "Private project.zip"),
        "archive_sha": "d" * 64,
        "output_parent": str(root),
        "output_name": "New project",
    }


def summary(**changes):
    return {
        "kind": "relaymap_review_transfer", "integrity": "verified", "archive_sha256": "d" * 64,
        "index_sha256": "e" * 64, "counts": {"recorded": 3, "needs_review": 3},
        "anchors": {"review": "a" * 64, "current": "b" * 64, "baseline": "c" * 64},
        "entries": 123, "bytes": 4567, "report": "do/not/open/or/display/private.html",
    } | changes


class TransferModelTests(unittest.TestCase):
    def test_mode_paths_pins_are_separate_and_inactive_fields_are_unused(self):
        root = Path.cwd()
        mode = panel._make_action(panel._PACK, packing(root) | {"archive_in": "https://unused.invalid"})
        self.assertEqual(mode.archive, root / "Private project.zip")
        self.assertEqual(mode.baseline_sha, "c" * 64)
        self.assertIsNone(mode.archive_sha)
        self.assertIsNone(mode.index_sha)
        mode = panel._make_action(panel._OPEN, reopening(root) | {
            "archive_sha": "D" * 64, "index_sha": "E" * 64, "current": "https://unused.invalid",
        })
        self.assertEqual((mode.output, mode.archive_sha), (root / "New project", "d" * 64))
        self.assertEqual(mode.index_sha, "e" * 64)
        self.assertIsNone(mode.review)
        self.assertIsNone(mode.current)

    def test_invalid_plain_paths_baseline_pairs_and_digests_fail_before_backend(self):
        root = Path.cwd()
        for mode, change in (
            (panel._PACK, {"baseline": ""}),
            (panel._PACK, {"baseline_sha": ""}),
            (panel._PACK, {"review_sha": ""}),
            (panel._PACK, {"current_sha": "not independent"}),
            (panel._PACK, {"archive_out": "report.html"}),
            (panel._PACK, {"current": "https://outside.example/snapshot"}),
            (panel._PACK, {"review": r"\\server\share\review"}),
            (panel._OPEN, {"output_name": r"..\other"}),
            (panel._OPEN, {"output_name": "NUL"}),
            (panel._OPEN, {"output_parent": "somewhere/../elsewhere"}),
            (panel._OPEN, {"archive_sha": "a" * 63}),
            (panel._OPEN, {"index_sha": "a" * 63}),
        ):
            values = packing(root) if mode == panel._PACK else reopening(root)
            with self.subTest(mode=mode, change=change), self.assertRaises(ValueError):
                panel._make_action(mode, values | change)
        without_baseline = panel._make_action(panel._PACK, packing(root) | {"baseline": "", "baseline_sha": ""})
        self.assertIsNone(without_baseline.baseline)
        self.assertIsNone(without_baseline.baseline_sha)

    def test_exact_backend_dispatch_and_no_result_file_open_or_send(self):
        root = Path.cwd()
        create = panel._make_action(panel._PACK, packing(root))
        reopen = panel._make_action(panel._OPEN, reopening(root))
        backend = SimpleNamespace(
            build_project_transfer=Mock(return_value=summary()),
            reopen_project_transfer=Mock(return_value=summary()),
        )
        with patch.dict(sys.modules, {"relaymap.project_transfer": backend}):
            packed = panel._run_action(create)
            opened = panel._run_action(reopen)
        backend.build_project_transfer.assert_called_once_with(
            create.review, create.current, create.archive, expected_review="a" * 64, expected_current="b" * 64,
            baseline=create.baseline, expected_baseline="c" * 64,
        )
        backend.reopen_project_transfer.assert_called_once_with(reopen.archive, reopen.output, expected_archive="d" * 64,
                                                                  expected_index=None)
        self.assertIn("3 recorded · 3 need review", packed.detail)
        self.assertIn(f"Archive SHA-256: {'d' * 64}", opened.detail)
        self.assertIn(f"Project index SHA-256: {'e' * 64}", opened.detail)
        self.assertIn("Review SHA-256 in index", opened.detail)
        self.assertNotIn("private.html", opened.detail)
        self.assertNotIn("independently supplied project index", opened.detail)

    def test_optional_creation_index_is_checked_on_dispatch_and_in_the_summary(self):
        action = panel._make_action(panel._OPEN, reopening(Path.cwd()) | {"index_sha": "e" * 64})
        reopen = Mock(return_value=summary(index_sha256="f" * 64))
        with patch.dict(sys.modules, {"relaymap.project_transfer": SimpleNamespace(
            build_project_transfer=Mock(), reopen_project_transfer=reopen,
        )}):
            with self.assertRaisesRegex(ValueError, "index does not match"):
                panel._run_action(action)
        reopen.assert_called_once_with(action.archive, action.output, expected_archive="d" * 64,
                                       expected_index="e" * 64)
        self.assertIn("Matched the independently supplied project index", panel._project(action, summary()).detail)

    def test_invalid_integrity_or_pin_echo_never_projects_success(self):
        action = panel._make_action(panel._OPEN, reopening(Path.cwd()))
        for data in (
            summary(integrity="partial"),
            summary(index_sha256="malformed"),
            summary(archive_sha256="f" * 64),
            summary(counts={"recorded": True, "needs_review": 1}),
            summary(anchors={"current": "b" * 64}),
        ):
            with self.subTest(data=data), self.assertRaises(ValueError):
                panel._project(action, data)

    def test_worker_reports_existing_output_and_sanitizes_internal_failure(self):
        action = panel._make_action(panel._PACK, packing(Path.cwd()))
        for exc, text in ((FileExistsError(), "already exists"),
                          (FileNotFoundError(), "not found"),
                          (ValueError("archive digest mismatch"), "digest mismatch"),
                          (RuntimeError("PRIVATE backend details"), "did not finish")):
            events = SimpleQueue()
            with self.subTest(exc=exc), patch.object(panel, "_run_action", side_effect=exc):
                panel._worker(action, events)
                fail = events.get_nowait()
                self.assertIsInstance(fail, panel._Failure)
                self.assertIn(text, fail.message)
                self.assertNotIn("PRIVATE backend details", fail.message)


class ControllerTests(unittest.TestCase):
    def test_explicit_run_creates_one_worker_with_no_ui_args_and_busy_close_waits(self):
        view = object.__new__(panel._TransferPanel)
        view.mode, view.status, view.window, view._clear, view.close_button = Mock(), Mock(), Mock(), Mock(), Mock()
        view.mode.get.return_value = panel._PACK
        view.values = {k: Mock(**{"get.return_value": v}) for k, v in packing(Path.cwd()).items()}
        view.controls = [Mock()]
        view.events = SimpleQueue()
        view.busy = False
        with patch.object(panel, "Thread") as thread:
            self.assertEqual(view._start(), "break")
            self.assertEqual(view._start(), "break")
        thread.assert_called_once()
        chosen, queue = thread.call_args.kwargs["args"]
        self.assertIsInstance(chosen, panel._Action)
        self.assertIs(queue, view.events)
        self.assertTrue(thread.call_args.kwargs["daemon"])
        view.controls[0].state.assert_called_once_with(("disabled",))
        view.close_button.state.assert_called_once_with(("disabled",))
        view.close()
        view.window.destroy.assert_not_called()
        self.assertIn("still running", view.status.set.call_args.args[0])

    def test_poll_returns_held_counts_and_clears_evidence_when_selection_changes(self):
        view = object.__new__(panel._TransferPanel)
        view.status, view.window, view._show, view.run = Mock(), Mock(), Mock(), Mock()
        view.controls, view.close_button, view.details = [Mock()], Mock(), Mock()
        view.busy, view.result = True, None
        view.events = SimpleQueue()
        view._collect()
        self.assertTrue(view.busy)
        view.window.after.assert_called_once()
        good = panel._Success("ZIP verified", "1 recorded · 2 need review")
        view.events.put(good)
        view._collect()
        self.assertIs(view.result, good)
        self.assertFalse(view.busy)
        view.close_button.state.assert_called_once_with(("!disabled",))
        view._show.assert_called_once_with(good.detail)
        view.details.focus_set.assert_called_once_with()
        view._changed()
        self.assertIsNone(view.result)
        self.assertIn("Inputs changed", view.status.set.call_args.args[0])

    def test_a_failed_attempt_never_keeps_prior_digests_and_explains_incomplete_output(self):
        view = object.__new__(panel._TransferPanel)
        view._show, view.status, view.run, view.window, view.mode, view.close_button = (
            Mock(), Mock(), Mock(), Mock(), Mock(), Mock(),
        )
        view.mode.get.return_value = panel._OPEN
        view.values, view.controls = {}, []
        view.events = SimpleQueue()
        view.busy = False
        view.result = panel._Success("prior", "prior verified digest")
        view._start()
        self.assertIsNone(view.result)
        view.events.put(panel._Failure("archive digest mismatch"))
        view._collect()
        self.assertEqual(view.status.set.call_args.args[0], "archive digest mismatch")
        self.assertIn("incomplete output", view._show.call_args.args[0])
        self.assertNotIn("prior verified digest", view._show.call_args.args[0])
        view.poll = "after#9"
        view._destroyed(Mock(widget=view.window))
        view.window.after_cancel.assert_called_once_with("after#9")

    def test_native_lifecycle_only_if_display_is_available(self):
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("Tk not installed")
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("No usable local Tk display")
        try:
            first = panel.open_project_transfer(root)
            self.assertEqual(panel.open_project_transfer(root), first)
            control = root._relaymap_transfer_panel
            self.assertIsNone(control.result)
            self.assertFalse(control.busy)
            control.close()
            self.assertFalse(first.winfo_exists())
        finally:
            root.destroy()


@unittest.skipUnless(find_spec("relaymap.project_transfer"), "Project transfer backend not present at this revision")
class ActualSavedTransfer(unittest.TestCase):
    def test_create_and_reopen_a_shipped_review_without_changing_original_snapshots(self):
        with (TemporaryDirectory(prefix="RelayMap private transfer ") as folder,
              patch("socket.socket", side_effect=AssertionError("offline fixture")),
              patch("subprocess.Popen", side_effect=AssertionError("no subprocess or browser"))):
            root = Path(folder)
            values = packing(root)
            before, after, review = (Path(values[key]) for key in ("baseline", "current", "review"))
            fleet = inventory(read_json(LAB / "inventory.json"))
            before_sha = digest(encode(run(fleet, Files(LAB / "before"), before)))
            after_sha = digest(encode(run(fleet, Files(LAB / "after"), after)))
            checked = build_saved_review(after, LAB / "evidence-review.json", review, before=before,
                                         expected_run=after_sha, expected_before=before_sha)
            canonical = (before / "snapshot.json", after / "snapshot.json", review / "review.json")
            initial = [f.read_bytes() for f in canonical]
            action = panel._make_action(panel._PACK, values | {
                "review_sha": checked["review_sha256"], "current_sha": after_sha, "baseline_sha": before_sha,
            })
            result = panel._run_action(action)
            archive_sha = digest(action.archive.read_bytes())
            self.assertIn("3 recorded · 3 need review", result.detail)
            self.assertIn(f"Archive SHA-256: {archive_sha}", result.detail)
            settings = reopening(root) | {"archive_sha": archive_sha}
            opened = panel._run_action(panel._make_action(panel._OPEN, settings))
            self.assertIn("Project reopened and verified", opened.heading)
            self.assertIn("3 recorded · 3 need review", opened.detail)
            self.assertEqual(initial, [f.read_bytes() for f in canonical])
            rejected = panel._make_action(panel._OPEN, settings | {"archive_sha": "0" * 64, "output_name": "Rejected"})
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                panel._run_action(rejected)
            self.assertFalse((root / "Rejected").exists())
