"""Synthetic controller tests are not a substitute for the opt-in native exercise."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
from queue import Empty
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from relaymap import evidence_desktop_probe as probe
from relaymap import evidence_panel, project_transfer_panel


class Availability(unittest.TestCase):
    def test_no_display_and_nonlocal_display_are_nonpasses_without_opening_tk(self):
        with patch.object(probe.sys, "platform", "linux"), patch.object(probe, "_open_root") as opening:
            for value in ("", "other.invalid:0", "localhost:15.0", "unix/:host:0"):
                with self.subTest(value=value), patch.dict(os.environ, {"DISPLAY": value}):
                    result = probe.run_probe()
                    self.assertEqual(result["status"], "unavailable")
                    self.assertEqual(result["reason"], "local_tk_display_required")
                    self.assertFalse(result["windows_tk"])
                    self.assertEqual(result["stages"], [])
            opening.assert_not_called()

    def test_non_main_thread_fails_closed(self):
        with patch.object(probe, "current_thread", return_value=object()):
            self.assertEqual(probe.run_probe()["reason"], "main_thread_required")

    def test_unavailable_window_incomplete_execution_and_callback_error_never_pass(self):
        with TemporaryDirectory() as path, patch.object(probe, "_preflight", return_value=Path(path)):
            with patch.object(probe, "_open_root", side_effect=probe._Unavailable("tk_display_unavailable")):
                self.assertEqual(probe.run_probe()["status"], "unavailable")
            with patch.object(probe, "_exercise"):
                self.assertEqual(probe.run_probe()["reason"], "incomplete_observations")
            with patch.object(probe, "_exercise", side_effect=RuntimeError("private path must not leak")):
                receipt = probe.run_probe()
                self.assertEqual(receipt["status"], "failed")
                self.assertNotIn("private path", json.dumps(receipt))
            self.assertEqual(list(Path(path).iterdir()), [])

    def test_interrupted_worker_has_bounded_drain_or_retains_only_temporary_fixture(self):
        for pending in (True, False):
            events = Mock()
            if pending:
                events.get.side_effect = Empty
            panel = SimpleNamespace(busy=True, events=events)
            root = SimpleNamespace(_relaymap_transfer_panel=panel)

            def interrupt(home, receipt):
                (home / "synthetic").write_bytes(b"probe")
                probe._drain(root, receipt)
                raise probe._Failure("tk_interrupted_or_timeout")

            with (self.subTest(pending=pending), TemporaryDirectory() as directory,
                  patch.object(probe, "_preflight", return_value=Path(directory)),
                  patch.object(probe, "_exercise", interrupt)):
                result = probe.run_probe()
                self.assertEqual(result["status"], "failed")
                events.get.assert_called_once_with(timeout=1)
                self.assertEqual(len(list(Path(directory).glob("RM-GUI-*/synthetic"))), int(pending))
                self.assertEqual("temporary_fixture" in result, pending)
                self.assertNotIn(directory, json.dumps(result))

    def test_interrupted_event_loop_and_callback_failure_stop_waiting(self):
        root = Mock(callback_failed=False)
        with self.assertRaisesRegex(probe._Failure, "tk_interrupted_or_timeout"):
            probe._wait(root, lambda: True)
        root.callback_failed = True
        with self.assertRaisesRegex(probe._Failure, "tk_callback_failed"):
            probe._wait(root, lambda: True)

    def test_native_success_must_be_requested_and_observed(self):
        if os.environ.get("RELAYMAP_TEST_NATIVE_EVIDENCE") != "1":
            self.skipTest("Explicit local Tk display qualification only")
        receipt = probe.run_probe()
        self.assertEqual(receipt["status"], "passed", receipt)
        self.assertEqual(receipt["counts"], {"recorded": 3, "needs_review": 3})
        self.assertEqual(len(set(receipt["pins"].values())), 5)
        self.assertEqual(receipt["windows_tk"], os.name == "nt")
        self.assertEqual(receipt["stages"][-1], "second_desktop_closed")


class HeadlessContract(unittest.TestCase):
    """Exercise real fixture, worker-side methods and independent relocated verification."""

    def test_actual_one_process_model_operations_without_a_window(self):
        with (TemporaryDirectory(prefix="RM evidence ") as folder,
              patch("socket.socket", side_effect=AssertionError("offline only")),
              patch("webbrowser.open", side_effect=AssertionError("no browser")),
              patch("subprocess.Popen", side_effect=AssertionError("no external command"))):
            work = Path(folder)
            receipt = {"stages": []}
            operations = []

            @contextmanager
            def owner(_):
                yield None

            def panel(_, mode):
                # This is not Tk. The public run_probe success path is never invoked here.
                return SimpleNamespace(mode=mode, fields={}, window=Mock(), tree=Mock(), status=Mock(),
                                       counts=Mock(), details=Mock())

            def submit(view, values, *, refusal=False):
                operations.append((view.mode, refusal))
                view.fields.update({k: str(v) for k, v in values.items()})
                if view.mode in ("create_review", "verify_review"):
                    mode = "create" if view.mode == "create_review" else "verify"
                    command = evidence_panel._make_action(mode, view.fields)
                    result = evidence_panel._run_action(command)
                    checked = "selected snapshot, baseline" + ("" if mode == "create" else ", saved review")
                    view.status.get.return_value = (
                        f"Review SHA-256: {result.sha256}\nIndependent digest checks: {checked}.")
                    view.counts.get.return_value = (
                        f"Integrity verified · {result.recorded} recorded · {result.needs_review} need review")
                    view.tree.get_children.return_value = list(range(len(result.questions)))
                    view.tree.item.side_effect = lambda n, _: result.questions[n].id
                    view.tree.set.side_effect = lambda n, _: result.questions[n].qualification
                    view.details.get.return_value = result.questions[2].detail
                else:
                    mode = "create" if view.mode == "create_zip" else "reopen"
                    command = project_transfer_panel._make_action(mode, view.fields)
                    if refusal:
                        with self.assertRaisesRegex(ValueError, "archive digest mismatch") as error:
                            project_transfer_panel._run_action(command)
                        view.status.get.return_value = str(error.exception)
                        return
                    result = project_transfer_panel._run_action(command)
                    view.status.get.return_value = result.heading
                    view.details.get.return_value = result.detail
                view.result = result

            with (patch.object(probe, "_desktop", owner), patch.object(probe, "_panel", panel),
                  patch.object(probe, "_submit", submit), patch.object(probe, "_close"),
                  patch.object(probe, "_wait", lambda _root, ready, _: self.assertTrue(ready()))):
                probe._exercise(work, receipt)
            self.assertNotIn("status", receipt)
            self.assertEqual(operations, [("create_review", False), ("create_zip", False), ("open_zip", True),
                                          ("open_zip", False), ("verify_review", False)])
            self.assertEqual(receipt["counts"], {"recorded": 3, "needs_review": 3})
            pins = receipt["pins"]
            self.assertEqual(len(set(pins.values())), 5)
            for item in ("current", "baseline", "review"):
                name = "review.json" if item == "review" else "snapshot.json"
                self.assertEqual(pins[item], probe._digest(work / "Moved review" / item / name))
            self.assertEqual(pins["archive"], probe._digest(work / "Private review.zip"))
            self.assertEqual(pins["index"], probe._digest(work / "Moved review" / "project.json"))
            self.assertNotIn(str(work), json.dumps(receipt))
            with self.assertRaisesRegex(ValueError, "project index differs"):
                probe._read_back(work / "Moved review", pins, pins["archive"])

    def test_a_display_with_swapped_pin_labels_is_not_verified(self):
        panel = Mock()
        panel.status.get.return_value = "Private ZIP created and verified"
        panel.details.get.return_value = (
            "Archive SHA-256: INDEX\nProject index SHA-256: ZIP\nReview SHA-256 in index: REVIEW\n"
            "Selected snapshot SHA-256 in index: CURRENT\nBaseline snapshot SHA-256 in index: BASELINE\n"
            "Review questions: 3 recorded · 3 need review")
        with self.assertRaisesRegex(probe._Failure, "transfer_display"):
            probe._transfer_result(panel, {"review": "REVIEW", "current": "CURRENT", "baseline": "BASELINE"},
                                   "ZIP", "INDEX", panel.status.get.return_value)
        panel.close_button.invoke.assert_not_called()
