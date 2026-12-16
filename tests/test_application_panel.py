"""Saved application panel tests through the real review entry and headless controller."""

from dataclasses import FrozenInstanceError
from pathlib import Path
from queue import SimpleQueue
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from relaymap import application_panel as panel
from relaymap.engine import Files, digest, encode, run
from relaymap.inventory import inventory, read_json

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"


def input_fields(root):
    return {
        "snapshot": str(root / "Saved snapshot"),
        "bindings": str(root / "Service bindings.json"),
        "question": str(root / "Selected question.json"),
        "snapshot_sha": "a" * 64,
        "bindings_sha": "b" * 64,
    }


class InputAndControllerTests(unittest.TestCase):
    def test_pins_are_separate_and_paste_normalizes_hex_without_filling_defaults(self):
        fields = input_fields(Path.cwd())
        result = panel._make_action(fields | {"snapshot_sha": " A" + "A" * 63 + " "})
        self.assertEqual(result.snapshot_sha, "a" * 64)
        self.assertEqual(result.bindings_sha, "b" * 64)
        self.assertIsNone(result.question_sha)
        self.assertEqual(result.bindings.name, "Service bindings.json")
        with self.assertRaises(FrozenInstanceError):
            result.snapshot_sha = "moved"
        for changes in (
            {"snapshot_sha": ""}, {"bindings_sha": "g" * 64}, {"question_sha": "a" * 63},
            {"snapshot": ""}, {"bindings": "settings.html"}, {"question": "https://outside.example.test/a.json"},
            {"bindings": r"\\server\share\declarations.json"}, {"snapshot": "../missing directory"},
            {"question": r"C:relative\question.json"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                panel._make_action(fields | changes)

    def test_worker_uses_only_action_and_pure_local_entry_with_no_report(self):
        action = panel._make_action(input_fields(Path.cwd()))
        view = panel._View("ok", "declaration", "forward", "return", "limits")
        with (patch.object(panel, "explain_saved_application", return_value={"known": True}) as read,
              patch.object(panel, "_project", return_value=view) as project):
            events = SimpleQueue()
            panel._worker(action, events)
            self.assertIs(events.get_nowait(), view)
        read.assert_called_once_with(
            action.snapshot, action.bindings, action.question, expected=action.snapshot_sha,
            expected_bindings=action.bindings_sha, expected_question=None, report=None,
        )
        project.assert_called_once_with({"known": True})

    def test_worker_errors_are_status_not_digests_or_unexpected_tracebacks(self):
        action = panel._make_action(input_fields(Path.cwd()))
        control = {
            FileNotFoundError("secret path"): "was not found",
            ValueError("application bindings digest mismatch"): "digest mismatch",
            ValueError("unsafe_local_folder"): "not a stable",
            RuntimeError("unexpected details"): "No evidence is displayed",
        }
        for problem, status in control.items():
            with self.subTest(problem=problem), patch.object(panel, "_run_action", side_effect=problem):
                events = SimpleQueue()
                panel._worker(action, events)
                got = events.get_nowait()
                self.assertIsInstance(got, panel._Failure)
                self.assertIn(status, got.message)
                self.assertNotIn("secret path", got.message)
                self.assertNotIn("unexpected details", got.message)

    def test_start_disables_controls_and_busy_close_does_not_destroy(self):
        instance = object.__new__(panel._ApplicationPanel)
        values = input_fields(Path.cwd())
        instance.fields = {k: Mock(**{"get.return_value": v}) for k, v in values.items()}
        instance.busy = False
        instance.controls = [Mock()]
        instance.status, instance.window, instance._clear = Mock(), Mock(), Mock()
        instance.events = SimpleQueue()
        with patch.object(panel, "Thread") as worker:
            instance._start()
            self.assertTrue(instance.busy)
            instance._start()
        worker.assert_called_once()
        action, queue = worker.call_args.kwargs["args"]
        self.assertIsInstance(action, panel._Action)
        self.assertIs(queue, instance.events)
        self.assertIs(worker.call_args.kwargs["target"], panel._worker)
        instance.controls[0].state.assert_called_once_with(("disabled",))
        instance.close()
        self.assertIn("still running", instance.status.set.call_args.args[0])
        instance.window.destroy.assert_not_called()

    def test_collect_restores_controls_focus_and_changed_inputs_clear_stale_projections(self):
        instance = object.__new__(panel._ApplicationPanel)
        instance.status, instance.window, instance.book, instance._fill, instance.run = (Mock() for _ in range(5))
        instance.controls, instance.views = [Mock()], [Mock()]
        instance.events = SimpleQueue()
        instance.busy = True
        instance._collect()
        self.assertTrue(instance.busy)
        instance.window.after.assert_called_once()
        view = panel._View("evidence held", "declaration", "forward", "return", "limits")
        instance.events.put(view)
        instance._collect()
        self.assertEqual(instance.result, view)
        self.assertFalse(instance.busy)
        instance._fill.assert_called_once_with(view.tabs)
        instance.controls[0].state.assert_called_once_with(("!disabled",))
        instance.book.select.assert_called_once_with(0)
        instance.views[0].focus_set.assert_called_once_with()
        instance._changed()
        self.assertIsNone(instance.result)
        self.assertIn("Inputs changed", instance.status.set.call_args.args[0])
        self.assertEqual(instance._fill.call_args.args[0], (panel._EMPTY,) * 4)

    def test_error_does_not_leave_a_previous_success_visible_and_close_cancels_owned_poll(self):
        instance = object.__new__(panel._ApplicationPanel)
        instance.status, instance.window, instance._fill, instance.run = Mock(), Mock(), Mock(), Mock()
        instance.fields, instance.controls = {}, []
        instance.events = SimpleQueue()
        instance.result = panel._View("old", "old", "old", "old", "old")
        instance.busy = False
        instance._start()
        self.assertIsNone(instance.result)
        self.assertIn("Choose", instance.status.set.call_args.args[0])
        instance.events.put(panel._Failure("bindings mismatch"))
        instance._collect()
        self.assertEqual(instance.status.set.call_args.args[0], "bindings mismatch")
        instance.run.focus_set.assert_called_once_with()
        instance.poll = "after#123"
        instance._destroyed(Mock(widget=object()))
        instance.window.after_cancel.assert_not_called()
        instance._destroyed(Mock(widget=instance.window))
        instance.window.after_cancel.assert_called_once_with("after#123")
        instance.prior_grab = None
        instance.close()
        instance.window.destroy.assert_called_once_with()


class RealSavedInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        holder = TemporaryDirectory(prefix="RelayMap app view ")
        cls.addClassCleanup(holder.cleanup)
        cls.root = Path(holder.name)
        fields = cls.fields = input_fields(cls.root)
        cls.snapshot = Path(fields["snapshot"])
        cls.bindings = Path(fields["bindings"])
        cls.question = Path(fields["question"])
        with patch("socket.socket", side_effect=AssertionError("offline fixture")):
            fleet = inventory(read_json(LAB / "service-network.json"))
            saved = run(fleet, Files(LAB / "service-network"), cls.snapshot)
        declared = read_json(LAB / "service-bindings-template.json")
        declared["snapshot"] = saved["id"]
        cls.bindings.write_bytes(encode(declared))
        fields["snapshot_sha"] = digest(encode(saved))
        fields["bindings_sha"] = digest(cls.bindings.read_bytes())

    def run_saved(self, selection=None, *, hops=None, use_question_pin=True):
        query = read_json(LAB / "service-question.json")
        if selection:
            query["selection"].update(selection)
        if hops is not None:
            query["max_hops"] = hops
        self.question.write_bytes(encode(query))
        values = dict(self.fields, question_sha=digest(self.question.read_bytes()) if use_question_pin else "")
        action = panel._make_action(values)
        original_open = Path.open
        def only_read(path, mode="r", *args, **kwargs):
            if any(c in mode for c in "wax+"):
                raise AssertionError("native application review attempted a write")
            return original_open(path, mode, *args, **kwargs)
        with (patch.object(Path, "open", autospec=True, side_effect=only_read),
              patch("socket.socket", side_effect=AssertionError("native review is offline")),
              patch("subprocess.Popen", side_effect=AssertionError("native review is not an executable workflow"))):
            result = panel._run_action(action)
        self.assertFalse(list(self.root.glob("*.html")))
        return result

    def test_same_ipv4_selectors_differ_but_forward_and_return_evidence_does_not(self):
        first = self.run_saved()
        second = self.run_saved({"workload": "training-reports", "service": "metrics", "port": 8443})
        self.assertIn("TCP/443", first.declaration)
        self.assertIn("TCP/8443", second.declaration)
        self.assertIn("declared identity, not an observed service", first.declaration)
        self.assertIn("recorded RIB pair", first.heading)
        self.assertEqual((first.forward, first.returned), (second.forward, second.returned))
        self.assertIn("service-west", first.forward)
        self.assertNotIn("service-return", first.forward)
        self.assertIn("service-return", first.returned)
        self.assertIn("one-based saved row", first.returned)
        self.assertIn("not live", first.returned)
        self.assertIn("independent pin checked", first.limits)
        self.assertNotIn(str(self.root), "\n".join(first.tabs))
        self.assertNotIn("show ip route", "\n".join(first.tabs))

    def test_identity_and_one_direction_can_be_held_independently(self):
        held = self.run_saved({"workload": "training-shadow", "service": "metrics", "port": 8443})
        self.assertIn("Evidence held", held.heading)
        self.assertIn("Exact service declaration selected", held.declaration)
        self.assertIn("cross_scope_routing_unmodeled", held.declaration)
        self.assertIn("No saved RIB direction attached", held.forward)
        self.assertNotIn("Route locator:", held.returned)
        partial = self.run_saved(hops=2, use_question_pin=False)
        self.assertIn("Recorded RIB direction", partial.forward)
        self.assertIn("Held RIB direction", partial.returned)
        self.assertIn("hop_limit", partial.returned)
        self.assertIn("no independent question pin supplied", partial.limits)

    def test_native_lifecycle_when_display_is_present_only(self):
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("Tk not installed")
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("No usable local Tk display")
        try:
            first = panel.open_application_evidence(root)
            self.assertEqual(panel.open_application_evidence(root), first)
            self.assertEqual(len(root._relaymap_application_panel.book.tabs()), 4)
            self.assertIsNone(root._relaymap_application_panel.result)
            root._relaymap_application_panel.close()
            self.assertFalse(first.winfo_exists())
        finally:
            root.destroy()

class DesktopApplicationEntryTests(unittest.TestCase):
    def test_action_only_opens_the_owned_application_view_when_idle(self):
        from types import SimpleNamespace
        from relaymap import desktop

        root_window = object()
        view = SimpleNamespace(root=root_window, busy=False)
        with patch("relaymap.application_panel.open_application_evidence") as hook:
            desktop.Desktop.open_application_evidence(view)
            hook.assert_called_once_with(root_window)
            view.busy = True
            desktop.Desktop.open_application_evidence(view)
            hook.assert_called_once()
