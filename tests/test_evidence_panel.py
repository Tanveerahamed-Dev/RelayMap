"""Saved-review panel entry, projection, worker completion and close behavior."""

from pathlib import Path
from queue import SimpleQueue
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from relaymap.engine import Files, digest, encode, run
from relaymap.inventory import inventory, read_json
from relaymap import evidence_panel as panel

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"


def selection(root):
    return {
        "current": str(root / "After capture"),
        "baseline": str(root / "Before capture"),
        "request": str(LAB / "evidence-review.json"),
        "output_parent": str(root),
        "output_name": "Evidence Review",
    }


class PanelControllerTests(unittest.TestCase):
    def test_only_active_fields_become_local_inputs(self):
        root = Path.cwd()
        values = selection(root)
        values["current_sha"] = "A" * 64
        values["review"] = "https://unused.example.test"
        made = panel._make_action("create", values)
        self.assertEqual(made.target, root / "Evidence Review")
        self.assertEqual(made.current_sha, "a" * 64)
        self.assertIsNone(made.review_sha)
        values.update(review=str(made.target), request="https://inactive.example.test", review_sha="f" * 64)
        opened = panel._make_action("verify", values)
        self.assertIsNone(opened.request)
        self.assertEqual(opened.review_sha, "f" * 64)
        self.assertEqual(opened.target, made.target)

    def test_rejects_missing_invalid_and_remote_inputs_before_worker(self):
        values = selection(Path.cwd())
        for changes in (
            {"current": ""},
            {"output_name": "../somewhere"},
            {"output_name": "CON"},
            {"output_name": "invalid:"},
            {"request": "https://not-a-file.example.test/x"},
            {"request": "smb://host/share/question.json"},
            {"request": r"\\server\share\question.json"},
            {"current": r"C:relative\snapshot"},
            {"baseline_sha": "not hexadecimal"},
            {"baseline_sha": "b" * 64, "baseline": ""},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                panel._make_action("create", values | changes)

    def test_builder_only_selects_a_verified_local_request_and_never_runs_a_review(self):
        instance = object.__new__(panel._EvidencePanel)
        instance.window, instance.status, instance.mode = Mock(), Mock(), Mock()
        instance.values = {"current": Mock(), "baseline": Mock(), "request": Mock()}
        instance.values["current"].get.return_value = "  current run  "
        instance.values["baseline"].get.return_value = "older input"
        instance.busy = False
        instance.mode.get.return_value = panel._MODE_CREATE
        with patch("relaymap.review_question_builder.open_question_builder") as builder:
            instance._build_questions()
            self.assertEqual(builder.call_args.args, (instance.window,))
            self.assertEqual(builder.call_args.kwargs["protected_folders"], ("current run", "older input"))
            called = builder.call_args.kwargs["on_saved"]
            instance.values["request"].set.assert_not_called()
            called(Path("new questions.json"))
            instance.values["request"].set.assert_called_once_with("new questions.json")
            self.assertIn("No review was run", instance.status.set.call_args.args[0])
        for busy, mode in ((True, panel._MODE_CREATE), (False, panel._MODE_VERIFY)):
            instance.busy, instance.mode.get.return_value = busy, mode
            with patch("relaymap.review_question_builder.open_question_builder") as builder:
                self.assertIsNone(instance._build_questions())
                builder.assert_not_called()
            called(Path("should not replace current request.json"))
            instance.values["request"].set.assert_called_once()

    def test_saved_reply_entry_uses_visible_selection_only_and_never_runs_review(self):
        instance = object.__new__(panel._EvidencePanel)
        instance.window = Mock()
        instance.values = {
            "current": Mock(**{"get.return_value": "  local chosen folder  "}),
            "current_sha": Mock(**{"get.return_value": "   independently typed digest   "}),
        }
        instance.busy = False
        instance._start = Mock()
        with patch("relaymap.saved_command_receipt_panel.open_saved_command_receipt") as opening:
            self.assertIs(instance._inspect_reply(), opening.return_value)
            opening.assert_called_once_with(instance.window, folder="local chosen folder",
                                            expected="independently typed digest")
            instance._start.assert_not_called()
            opening.reset_mock()
            instance.busy = True
            self.assertIsNone(instance._inspect_reply())
            opening.assert_not_called()

    def test_post_verify_substitution_rejected_before_json_decode(self):
        action = panel._make_action("create", selection(Path.cwd()))
        summary = {"integrity": "verified", "review_sha256": digest(b"verified receipt")}
        with (patch.object(panel, "read_file", return_value=b"changed") as reader,
              patch.object(panel, "decode_json", side_effect=AssertionError("read only a verified receipt"))):
            with self.assertRaisesRegex(ValueError, "Review changed"):
                panel._load_projection(action, summary)
        reader.assert_called_once_with(action.target / "review.json", 16 << 20)

    def test_worker_enqueues_failure_without_a_gui_reference(self):
        action = panel._make_action("create", selection(Path.cwd()))
        for exception, message in (
            (FileNotFoundError(), "not found"),
            (FileExistsError(), "already exists"),
            (ValueError("saved review digest mismatch"), "digest mismatch"),
            (RuntimeError("untrusted diagnostic that should not be displayed"), "CLI for diagnostics"),
        ):
            with self.subTest(exception=exception), patch.object(panel, "_run_action", side_effect=exception):
                events = SimpleQueue()
                panel._worker(action, events)
                result = events.get_nowait()
                self.assertIsInstance(result, panel._Failure)
                self.assertIn(message, result.message)
                self.assertTrue(events.empty())

    def test_close_does_not_pretend_to_cancel_a_write(self):
        instance = object.__new__(panel._EvidencePanel)
        instance.window, instance.status = Mock(), Mock()
        instance.busy = True
        self.assertEqual(instance.close(), "break")
        self.assertIn("cannot be cancelled safely", instance.status.set.call_args.args[0])
        instance.window.destroy.assert_not_called()
        instance.busy = False
        self.assertEqual(instance.close(), "break")
        instance.window.destroy.assert_called_once_with()

    def test_destroyed_panel_cancels_owned_poll_not_other_widget_events(self):
        instance = object.__new__(panel._EvidencePanel)
        instance.window = Mock()
        instance.poll = "after#1"
        instance._destroyed(Mock(widget=object()))
        instance.window.after_cancel.assert_not_called()
        instance._destroyed(Mock(widget=instance.window))
        instance.window.after_cancel.assert_called_once_with("after#1")
        self.assertIsNone(instance.poll)

    def test_busy_launch_enqueues_one_daemon_worker_without_widget_arguments(self):
        root = Path.cwd()
        instance = object.__new__(panel._EvidencePanel)
        instance.busy = False
        instance._clear = Mock()
        instance.window, instance.status, instance.mode = Mock(), Mock(), Mock()
        instance.mode.get.return_value = "create"
        instance.values = {k: Mock(**{"get.return_value": v}) for k, v in selection(root).items()}
        instance.inputs = [Mock(), Mock()]
        instance.events = SimpleQueue()
        with patch.object(panel, "Thread") as thread:
            self.assertEqual(instance._start(), "break")
            self.assertTrue(instance.busy)
            self.assertEqual(instance._start(), "break")
        thread.assert_called_once()
        params = thread.call_args.kwargs
        self.assertIs(params["target"], panel._worker)
        self.assertIsInstance(params["args"][0], panel._Action)
        self.assertIs(params["args"][1], instance.events)
        self.assertTrue(params["daemon"])
        thread.return_value.start.assert_called_once_with()
        for widget in instance.inputs:
            widget.state.assert_called_once_with(("disabled",))

    def test_worker_result_enables_controls_and_focuses_native_question_list(self):
        instance = object.__new__(panel._EvidencePanel)
        instance.window, instance.status, instance.counts, instance.tree = Mock(), Mock(), Mock(), Mock()
        instance._selection = Mock()
        instance.events = SimpleQueue()
        instance.inputs = [Mock()]
        instance.busy = True
        instance.result = None
        instance._collect()
        self.assertTrue(instance.busy)
        instance.window.after.assert_called_once()
        result = panel._Review(Path("private review"), "b" * 64, 1, 1, (True, False, True), (
            panel._Question("recorded-question", "Recorded", "Saved result"),
            panel._Question("held-question", "Needs review", "Explicit gap"),
        ))
        instance.events.put(result)
        instance._collect()
        self.assertFalse(instance.busy)
        self.assertIs(instance.result, result)
        instance.inputs[0].state.assert_called_once_with(("!disabled",))
        self.assertEqual(instance.tree.insert.call_count, 2)
        instance.tree.selection_set.assert_called_once_with("0")
        instance.tree.focus_set.assert_called_once_with()
        self.assertIn("1 recorded · 1 need review", instance.counts.set.call_args.args[0])
        self.assertIn("selected snapshot, saved review", instance.status.set.call_args.args[0])


class PanelEntryTests(unittest.TestCase):
    def test_real_create_verify_bounded_projection_read_only_and_offline(self):
        with TemporaryDirectory(prefix="RelayMap native evidence ") as folder:
            root = Path(folder)
            values = selection(root)
            fleet = inventory(read_json(LAB / "inventory.json"))
            before, after = Path(values["baseline"]), Path(values["current"])
            with patch("socket.socket", side_effect=AssertionError("saved review cannot create a socket")):
                before_sha = digest(encode(run(fleet, Files(LAB / "before"), before)))
                after_sha = digest(encode(run(fleet, Files(LAB / "after"), after)))
                values |= {"current_sha": after_sha, "baseline_sha": before_sha}
                action = panel._make_action("create", values)
                made = panel._run_action(action)
                self.assertEqual((made.recorded, made.needs_review), (3, 3))
                self.assertEqual(made.pins, (True, True, False))
                self.assertEqual(len(made.questions), 6)
                qs = {question.id: question for question in made.questions}
                self.assertIn("192.0.2.11", qs["local-address"].detail)
                self.assertIn("prefix length not recorded", qs["local-address"].detail)
                self.assertIn("Gi1/0/24", qs["local-arp-and-fdb"].detail)
                self.assertIn("raw line 3", qs["local-arp-and-fdb"].detail)
                self.assertIn("no_captured_match", qs["saved-office-route"].detail)
                self.assertIn("Next recheck:", qs["saved-office-route"].detail)
                self.assertEqual(qs["saved-office-route"].qualification, "Needs review")
                names = {"request.json", "review.json", "index.html"}
                original = {p.name: p.read_bytes() for p in action.target.iterdir()}
                self.assertEqual(set(original), names)
                opened = panel._make_action("verify", values | {"review": str(action.target), "review_sha": made.sha256})
                result = panel._run_action(opened)
                self.assertEqual(result.pins, (True, True, True))
                self.assertEqual(result.questions, made.questions)
                with self.assertRaisesRegex(ValueError, "saved review digest mismatch"):
                    panel._run_action(panel._make_action(
                        "verify", values | {"review": str(action.target), "review_sha": "0" * 64},
                    ))
                self.assertEqual({p.name: p.read_bytes() for p in action.target.iterdir()}, original)

    def test_native_window_open_reuse_and_close_when_a_display_exists(self):
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("Tk not installed")
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("No usable local Tk display")
        try:
            first = panel.open_evidence_review(root)
            self.assertEqual(first.winfo_toplevel(), first)
            self.assertEqual(panel.open_evidence_review(root), first)
            widget = root._relaymap_evidence_panel
            widget.mode.set("verify")
            widget._mode_changed()
            self.assertEqual(widget.run.cget("text"), "Verify review")
            self.assertFalse(widget.editors["request"].winfo_ismapped())
            widget.close()
            self.assertFalse(first.winfo_exists())
        finally:
            root.destroy()
