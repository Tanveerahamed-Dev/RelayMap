"""Headless saved-topology panel state, typed receipts and real pinned offline workflows."""

from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from queue import SimpleQueue
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from relaymap import saved_topology_panel as panel
from relaymap.engine import Files, digest, run
from relaymap.evidence_review import build_saved_review
from relaymap.inventory import inventory, read_json
from tests.test_saved_topology_report import _model

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"


def _form(**overrides):
    return {"review": "selected review", "run": "selected run", "review_sha": "c" * 64, "run_sha": "b" * 64,
            "baseline": "", "baseline_sha": "", **overrides}


def _headless_view():
    return panel._project(_model(), panel._make_action(_form(baseline="original baseline", baseline_sha="e" * 64)))


class TopologyPanelModelTests(TestCase):
    def test_form_requires_independent_pins_and_absolute_or_ordinary_local_folders(self):
        action = panel._make_action(_form(baseline="review baseline", baseline_sha="E" * 64))
        self.assertEqual((action.review, action.run, action.baseline),
                         (Path("selected review"), Path("selected run"), Path("review baseline")))
        self.assertEqual((action.review_sha, action.run_sha, action.baseline_sha), ("c" * 64, "b" * 64, "e" * 64))
        with self.assertRaises(FrozenInstanceError):
            action.review_sha = "x"
        for changes, error in (
            ({"review": ""}, "saved evidence review"), ({"run_sha": "invalid"}, "Snapshot SHA-256"),
            ({"review_sha": ""}, "Review SHA-256"), ({"baseline": "prior"}, "both"),
            ({"baseline_sha": "e" * 64}, "both"), ({"run": "https://example.test/foo"}, "ordinary local"),
            ({"run": "//server/share"}, "ordinary local"), ({"review": r"\\server\share"}, "ordinary local"),
            ({"review": r"folder\..\other"}, "ordinary local"), ({"review": r"D:relative-dir"}, "ordinary local"),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, error):
                panel._make_action(_form(**changes))

    def test_project_uses_same_validated_questions_and_does_not_leak_a_body_or_wrong_pins(self):
        projection = _headless_view()
        states = [q.state for q in projection.questions]
        self.assertEqual(len(states), 7)
        self.assertEqual(states.count("Two current reciprocal details"), 3)
        self.assertEqual(states.count("Needs review"), 2)
        self.assertEqual(states.count("Saved evidence only"), 1)
        self.assertEqual(states.count("Outside topology selection"), 1)
        self.assertIn("2 qualifying saved pairs", projection.heading)
        pair = projection.questions[0].details
        self.assertIn("Physical line in saved response · Local port ID", pair)
        self.assertIn("One-based native result row", pair)
        self.assertIn("Eth1/2", pair)
        self.assertIn("Same saved port pair also reviewed by: Q2", pair)
        self.assertIn("only one directional detail", projection.questions[3].details.lower())
        self.assertIn("Retained from an earlier run", projection.questions[4].details)
        self.assertIn("Earlier origin snapshot SHA-256", projection.questions[4].details)
        self.assertIn("Conflicting current source claims", projection.questions[5].details)
        self.assertNotIn("Exact local port label", projection.questions[-1].details)
        self.assertIn("not a current reciprocal source", projection.limits)
        text = "\n".join(q.details for q in projection.questions)
        for value in ("192.0.2.123", "SIMSERIAL-92", "/private/local/path"):
            self.assertNotIn(value, text)
        action = panel._make_action(_form(baseline="review baseline", baseline_sha="e" * 64))
        for field in ("review_sha", "run_sha", "baseline_sha"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "does not match"):
                panel._project(_model(), replace(action, **{field: "0" * 64}))

    def test_frozen_worker_only_passes_local_anchors_and_hides_unknown_backend_detail(self):
        action = panel._make_action(_form(baseline="review baseline", baseline_sha="e" * 64))
        items = SimpleQueue()
        with patch.object(panel, "build_saved_topology", return_value=_model()) as backend:
            panel._worker(action, items)
        backend.assert_called_once_with(action.review, action.run, expected_review=action.review_sha,
                                        expected=action.run_sha, before=action.baseline,
                                        before_expected=action.baseline_sha, report=None)
        self.assertIsInstance(items.get_nowait(), panel._View)
        with patch.object(panel, "build_saved_topology", side_effect=ValueError("SECRET /private/raw.txt")):
            panel._worker(action, items)
        self.assertNotIn("SECRET", items.get_nowait().text)

    def test_busy_read_cannot_close_or_accept_stale_result_and_clears_old_questions(self):
        cycle = panel._Cycle()
        valid = _headless_view()
        self.assertEqual(cycle.finish(valid), (None, None))
        action = cycle.begin(_form())
        self.assertIsInstance(action, panel._Action)
        self.assertIsNone(cycle.begin(_form(run="second")))
        self.assertEqual(cycle.finish(valid), (valid, valid.heading))
        cycle.edit()
        self.assertIsNone(cycle.view)
        cycle.begin(_form())
        cycle.edit()
        result, message = cycle.finish(valid)
        self.assertIsNone(result)
        self.assertIn("Inputs changed", message)
        cycle.begin(_form())
        self.assertEqual(cycle.finish(panel._Failure("No evidence shown")), (None, "No evidence shown"))
        cycle.begin(_form())
        result, message = cycle.finish({"result": "injected"})
        self.assertIsNone(result)
        self.assertIn("valid display evidence", message)
        cycle.begin(_form())
        wrong_order = replace(valid, questions=valid.questions[::-1])
        result, message = cycle.finish(wrong_order)
        self.assertIsNone(result)
        self.assertIn("valid display evidence", message)
        with self.assertRaises(ValueError):
            cycle.begin(_form(review_sha="invalid"))
        self.assertIsNone(cycle.view)
        self.assertFalse(cycle.busy)

    def test_action_click_requires_frozen_worker_and_results_follow_visible_tree_order(self):
        component = panel._TopologyPanel.__new__(panel._TopologyPanel)
        component.cycle, component.queue, component.poll = panel._Cycle(), SimpleQueue(), None
        component.fields = {key: Mock(get=Mock(return_value=value)) for key, value in _form().items()}
        component.status, component.run, component.window, component.book = Mock(), Mock(), Mock(), Mock()
        component.tree, component.detail_label, component.detail, component.pins = Mock(), Mock(), Mock(), Mock()
        component._clear, component._lock, component._set_body = Mock(), Mock(), Mock()
        component.window.after.return_value = "next-poll"
        component.tree.selection.return_value = ("question-1",)
        evidence = _headless_view()
        with patch.object(panel, "Thread") as job:
            self.assertEqual(component.start(), "break")
            job.assert_called_once()
            self.assertIs(job.call_args.kwargs["target"], panel._worker)
            self.assertIsInstance(job.call_args.kwargs["args"][0], panel._Action)
            self.assertIs(job.call_args.kwargs["args"][1], component.queue)
            component._lock.assert_called_once_with(True)
            self.assertEqual(component.close(), "break")
            component.window.destroy.assert_not_called()
            self.assertEqual(component.poll, "next-poll")
            component._poll()
            self.assertTrue(component.cycle.busy)
            component.queue.put(evidence)
            component._poll()
        self.assertFalse(component.cycle.busy)
        component._lock.assert_called_with(False)
        self.assertEqual([call.kwargs["iid"] for call in component.tree.insert.call_args_list],
                         [f"question-{i}" for i in range(1, 8)])
        component.tree.focus_set.assert_called_once()
        component._set_body.assert_called_with(component.detail, evidence.questions[0].details)
        component.tree.selection.return_value = ("question-6",)
        self.assertEqual(component._focus_detail(), "break")
        component._set_body.assert_called_with(component.detail, evidence.questions[5].details)
        component.detail.focus_set.assert_called_once()


class TopologyPanelRealSavedTests(TestCase):
    @classmethod
    def setUpClass(cls):
        temp = TemporaryDirectory(prefix="RelayMap owned topology ")
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        cls.root = root
        fleet = inventory(read_json(LAB / "topology-inventory.json"))
        request = LAB / "topology-review.json"
        base, active = root / "Original snapshot", root / "Partially refreshed snapshot"
        base_review, active_review = root / "Detached review", root / "Detached review with baseline"
        with (patch("socket.socket", side_effect=AssertionError("no network")),
              patch("subprocess.Popen", side_effect=AssertionError("no command execution"))):
            run(fleet, Files(LAB / "topology-captures"), base)
            base_pin = digest((base / "snapshot.json").read_bytes())
            run(fleet, Files(LAB / "topology-captures"), active, refresh=base, selected=("core-01",),
                expected=base_pin)
            current_pin = digest((active / "snapshot.json").read_bytes())
            build_saved_review(base, request, base_review, expected_run=base_pin)
            build_saved_review(active, request, active_review, before=base, expected_run=current_pin, expected_before=base_pin)
        cls.regular = panel._make_action(_form(review=str(base_review), run=str(base),
                                              review_sha=digest((base_review / "review.json").read_bytes()),
                                              run_sha=base_pin))
        cls.based = panel._make_action(_form(review=str(active_review), run=str(active), baseline=str(base),
                                            review_sha=digest((active_review / "review.json").read_bytes()),
                                            run_sha=current_pin, baseline_sha=base_pin))

    @staticmethod
    def execute(action):
        queue = SimpleQueue()
        with (patch("socket.socket", side_effect=AssertionError("no network")),
              patch("subprocess.Popen", side_effect=AssertionError("no external processes"))):
            panel._worker(action, queue)
        return queue.get_nowait()

    def test_real_seven_questions_and_saved_pair_receipts_with_no_origin_writes(self):
        old = {f: digest(f.read_bytes()) for f in self.root.rglob("*") if f.is_file()}
        outcome = self.execute(self.regular)
        self.assertIsInstance(outcome, panel._View)
        self.assertIn("7 reviewed questions · 2 qualifying saved pairs", outcome.heading)
        self.assertEqual([q.state for q in outcome.questions], [
            "Two current reciprocal details", "Two current reciprocal details", "Two current reciprocal details",
            "Needs review", "Saved evidence only", "Needs review", "Outside topology selection",
        ])
        self.assertIn("Gi1/0/24", outcome.questions[0].details)
        self.assertIn("Eth1/2", outcome.questions[0].details)
        self.assertIn("Physical line in saved response · Explicit management match", outcome.questions[2].details)
        self.assertIn("Saved projection entries for this selection: 2", outcome.questions[3].details)
        self.assertIn("Legacy native observation", outcome.questions[4].details)
        self.assertIn("one sided observations", outcome.questions[5].details.replace("_", " "))
        self.assertNotIn(str(self.root), outcome.limits)
        self.assertEqual(old, {f: digest(f.read_bytes()) for f in self.root.rglob("*") if f.is_file()})

    def test_real_baseline_remains_earlier_and_is_required_with_its_independent_digest(self):
        outcome = self.execute(self.based)
        self.assertIsInstance(outcome, panel._View)
        self.assertIn("0 qualifying saved pairs", outcome.heading)
        self.assertEqual([q.state for q in outcome.questions].count("Needs review"), 6)
        self.assertIn("Current in the selected saved run", outcome.questions[4].details)
        self.assertIn("Retained from an earlier run", outcome.questions[4].details)
        self.assertIn("Earlier origin snapshot SHA-256", outcome.questions[4].details)
        self.assertIn(self.based.baseline_sha, outcome.limits)
        incomplete = self.execute(replace(self.based, baseline=None, baseline_sha=None))
        self.assertIsInstance(incomplete, panel._Failure)
        self.assertIn("same original baseline", incomplete.text)
        for key, title in (("baseline_sha", "Baseline SHA-256"), ("run_sha", "Snapshot SHA-256"),
                           ("review_sha", "Review SHA-256")):
            with self.subTest(pin=key):
                result = self.execute(replace(self.based, **{key: "0" * 64}))
                self.assertIsInstance(result, panel._Failure)
                self.assertIn(title, result.text)


class TopologyPanelNativeOnly(TestCase):
    def test_owner_reuses_window_without_reading_and_closes_to_clean_state(self):
        import tkinter as tk

        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"No Tk display ({type(exc).__name__})")
        self.addCleanup(root.destroy)
        root.update()
        with patch.object(panel, "build_saved_topology") as backend:
            window = panel.open_saved_topology(root)
            self.assertIs(window, panel.open_saved_topology(root))
            component = root._relaymap_saved_topology
            self.assertFalse(component.cycle.busy)
            self.assertFalse(component.tree.get_children())
            self.assertEqual(component.detail.get("1.0", "end-1c"), panel._EMPTY)
            component.close()
            self.assertFalse(window.winfo_exists())
            self.assertFalse(hasattr(root, "_relaymap_saved_topology"))
            backend.assert_not_called()
