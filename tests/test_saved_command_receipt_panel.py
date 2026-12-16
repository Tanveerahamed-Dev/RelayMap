"""Read-only reply inspector, exact saved receipts, and explicit native lifecycle."""

from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from queue import SimpleQueue
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from relaymap import saved_command_receipt_panel as panel
from relaymap.engine import digest
from relaymap.saved_command_receipt_demo import build_saved_command_demo
from tests import test_saved_command_receipt_report as _fixture

_PRIVATE = ("private-device-name", "192.0.2.23", "PASSWORD", "/host/private/response")


def _form(**updates):
    return {"folder": "selected local folder", "expected": "a" * 64, "device": "private-device-name", "dataset": "arp",
            "row": "2", **updates}


class SavedReplyPanelModelTests(TestCase):
    def test_local_frozen_selection_requires_pin_and_exact_dataset_ordinal(self):
        action = panel._make_action(_form(expected="A" * 64))
        self.assertEqual(action, panel._Action(Path("selected local folder"), "a" * 64, "private-device-name", "arp", 2))
        self.assertIsNone(panel._make_action(_form(row="")).row)
        with self.assertRaises(FrozenInstanceError):
            action.dataset = "mac"
        for inputs, expected in (
            ({"folder": ""}, "snapshot folder"), ({"folder": "//network/share"}, "ordinary local"),
            ({"folder": r"\\network\share"}, "ordinary local"), ({"folder": r"folder\..\new"}, "ordinary local"),
            ({"folder": "file://private"}, "ordinary local"), ({"expected": "wrong"}, "SHA-256"),
            ({"dataset": "show version"}, "device and dataset"), ({"dataset": "arp..next"}, "device and dataset"),
            ({"row": "0"}, "Native row"), ({"row": "1e2"}, "Native row"), ({"row": "1000001"}, "native row"),
        ):
            with self.subTest(inputs=inputs), self.assertRaisesRegex(ValueError, expected):
                panel._make_action(_form(**inputs))

    def test_native_tabs_keep_pins_typed_names_no_raw_or_device_path(self):
        action = panel._make_action(_form())
        view = panel._project(_fixture._model(), action)
        self.assertIn("Recorded native receipt", view.heading)
        saved, installed, native = view.tabs
        self.assertIn("Selected device (label withheld)", saved)
        self.assertIn("Snapshot SHA-256: " + action.expected, saved)
        self.assertIn("Saved dataset position (one-based): 2", saved)
        self.assertIn("not a recorded send", saved)
        self.assertIn("not device observation time", saved)
        self.assertIn("Installed configured template receipts in configured order", installed)
        self.assertIn("show ip arp", installed)
        self.assertIn("does not identify the historical reader", installed)
        self.assertIn("not a physical line): 2", native)
        self.assertIn("ip_address", native)
        for hidden in (*_PRIVATE, str(action.folder)):
            self.assertNotIn(hidden, "\n".join(view.tabs))
        for key, value in (("row", 3), ("dataset", "mac"), ("expected", "0" * 64), ("device", "different")):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "exact selection"):
                panel._project(_fixture._model(), replace(action, **{key: value}))

    def test_frozen_worker_calls_saved_backend_without_report_and_hides_raw_error(self):
        result = _fixture._model()
        action = panel._make_action(_form())
        queue = SimpleQueue()
        with patch.object(panel, "build_saved_command_receipt", return_value=result) as backend:
            panel._worker(action, queue)
        backend.assert_called_once_with(action.folder, action.device, action.dataset,
                                        expected=action.expected, native_row=action.row, report=None)
        self.assertIsInstance(queue.get_nowait(), panel._View)
        with patch.object(panel, "build_saved_command_receipt", side_effect=ValueError("PRIVATE /raw/source.txt")):
            panel._worker(action, queue)
        self.assertNotIn("PRIVATE", queue.get_nowait().message)

    def test_clear_stale_and_failed_outcomes_and_dont_restart_while_busy(self):
        cycle = panel._Cycle()
        view = panel._project(_fixture._model(), panel._make_action(_form()))
        self.assertEqual(cycle.finish(view), (None, None))
        self.assertIsInstance(cycle.start(_form()), panel._Action)
        self.assertIsNone(cycle.start(_form(dataset="mac")))
        self.assertEqual(cycle.finish(view), (view, view.heading))
        cycle.change()
        self.assertIsNone(cycle.view)
        cycle.start(_form())
        cycle.change()
        _, msg = cycle.finish(view)
        self.assertIn("Inputs changed", msg)
        self.assertIsNone(cycle.view)
        cycle.start(_form())
        self.assertEqual(cycle.finish(panel._Failure("Held input")), (None, "Held input"))
        cycle.start(_form())
        _, msg = cycle.finish({"injected": "data"})
        self.assertIn("did not return valid", msg)
        self.assertIsNone(cycle.view)
        self.assertFalse(cycle.busy)

    def test_triggered_worker_has_only_frozen_inputs_and_queue_then_focuses_saved_tab(self):
        ui = panel._ReceiptPanel.__new__(panel._ReceiptPanel)
        ui.cycle, ui.queue, ui.poll = panel._Cycle(), SimpleQueue(), None
        ui.fields = {key: Mock(get=Mock(return_value=value)) for key, value in _form().items()}
        ui._fill, ui._lock, ui.status, ui.window, ui.book, ui.run = [Mock() for _ in range(6)]
        ui.pages = [Mock(), Mock(), Mock()]
        ui.window.after.return_value = "poll"
        view = panel._project(_fixture._model(), panel._make_action(_form()))
        with patch.object(panel, "Thread") as thread:
            self.assertEqual(ui.start(), "break")
            args = thread.call_args.kwargs
            self.assertIs(args["target"], panel._worker)
            self.assertIsInstance(args["args"][0], panel._Action)
            self.assertIs(args["args"][1], ui.queue)
            self.assertTrue(args["daemon"])
            ui._lock.assert_called_once_with(True)
            self.assertEqual(ui.close(), "break")
            ui.window.destroy.assert_not_called()
            ui._poll()
            self.assertTrue(ui.cycle.busy)
            ui.queue.put(view)
            ui._poll()
            thread.assert_called_once()
        self.assertFalse(ui.cycle.busy)
        ui._fill.assert_called_with(view)
        ui._lock.assert_called_with(False)
        ui.pages[0].focus_set.assert_called_once()
        ui.book.select.assert_called_once_with(0)


class SavedReplyPanelRealTests(TestCase):
    @classmethod
    def setUpClass(cls):
        temp = TemporaryDirectory(prefix="RelayMap saved reply panel ")
        cls.addClassCleanup(temp.cleanup)
        cls.saved = Path(temp.name) / "Fictional three-profile run"
        with (patch("socket.socket", side_effect=AssertionError("no device connections")),
              patch("subprocess.Popen", side_effect=AssertionError("no external processes"))):
            snap = build_saved_command_demo(cls.saved)
        cls.pin = digest((cls.saved / "snapshot.json").read_bytes())
        cls.total = sum(len(dev["results"]) for dev in snap["devices"])
        cls.accepted = sum(r["status"] == "ok" for dev in snap["devices"] for r in dev["results"])
        cls.rows = sum(len(r["rows"]) for dev in snap["devices"] for r in dev["results"])

    def action(self, **changes):
        overrides = {"folder": str(self.saved), "expected": self.pin, "device": "floor-01"}
        overrides.update(changes)
        return panel._make_action(_form(**overrides))

    @staticmethod
    def read(action):
        queue = SimpleQueue()
        with (patch("socket.socket", side_effect=AssertionError("no device connections")),
              patch("subprocess.Popen", side_effect=AssertionError("no external processes"))):
            panel._worker(action, queue)
        return queue.get_nowait()

    def test_stock_demo_actual_three_profiles_and_15_results_35_rows(self):
        self.assertEqual((self.total, self.accepted, self.rows), (15, 15, 35))
        before = {f: digest(f.read_bytes()) for f in self.saved.rglob("*") if f.is_file()}
        for device, dataset, row, command, profile in (
            ("floor-01", "arp", "2", "show ip arp", "cisco_ios"),
            ("metro-01", "ip_interfaces", "1", "show ipv4 vrf all interface brief", "cisco_xr"),
            ("core-01", "mac", "1", "show mac address-table", "cisco_nxos"),
        ):
            with self.subTest(device=device, dataset=dataset):
                view = self.read(self.action(device=device, dataset=dataset, row=row))
                self.assertIsInstance(view, panel._View)
                self.assertIn("Recorded native receipt", view.heading)
                self.assertIn(profile, view.tabs[0])
                self.assertIn(command, view.tabs[1])
                self.assertIn(f"not a physical line): {row}", view.tabs[2])
                self.assertNotIn(device, "\n".join(view.tabs))
                self.assertNotIn(str(self.saved), "\n".join(view.tabs))
        self.assertEqual(before, {f: digest(f.read_bytes()) for f in self.saved.rglob("*") if f.is_file()})

    def test_held_and_wrong_pin_never_promote_native_data_and_changed_body_is_rejected(self):
        unchosen = self.read(self.action(dataset="modules", row="1"))
        self.assertIsInstance(unchosen, panel._View)
        self.assertIn("Held", unchosen.heading)
        self.assertIn("not selected in this saved run", unchosen.heading)
        self.assertIn("cisco_ios_show_module_online_diag.textfsm", unchosen.tabs[1])
        self.assertNotIn("show module", unchosen.tabs[1])
        self.assertNotIn("Saved native row count", unchosen.tabs[2])
        far = self.read(self.action(row="1000000"))
        self.assertIsInstance(far, panel._View)
        self.assertIn("outside this saved table", far.heading)
        self.assertIn("Saved native row count", far.tabs[2])
        self.assertNotIn("Indexed field names with", far.tabs[2])
        wrong = self.read(self.action(expected="0" * 64))
        self.assertIsInstance(wrong, panel._Failure)
        self.assertIn("Snapshot SHA-256", wrong.message)
        with patch("relaymap.saved_command_receipt_entry.read_file",
                   side_effect=lambda path, _max_bytes: path.read_bytes() + b"\n"):
            changed = self.read(self.action())
        self.assertIsInstance(changed, panel._Failure)
        self.assertIn("changed after verification", changed.message)


class SavedReplyPanelNativeOnly(TestCase):
    def test_owned_modal_reuses_existing_input_and_does_not_read_on_open(self):
        import tkinter as tk
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"No Tk display ({type(exc).__name__})")
        self.addCleanup(root.destroy)
        root.update()
        owner = tk.Toplevel(root)
        owner.grab_set()
        with patch.object(panel, "build_saved_command_receipt") as backend:
            opened = panel.open_saved_command_receipt(owner, folder="Explicit snapshot", expected="a" * 64)
            view = owner._relaymap_saved_reply_receipt
            self.assertEqual(view.fields["folder"].get(), "Explicit snapshot")
            self.assertEqual(view.fields["expected"].get(), "a" * 64)
            self.assertEqual(opened, panel.open_saved_command_receipt(owner, folder="Not substituted", expected="b" * 64))
            self.assertEqual(view.fields["folder"].get(), "Explicit snapshot")
            self.assertFalse(view.cycle.busy)
            view.close()
            self.assertFalse(opened.winfo_exists())
            self.assertFalse(hasattr(owner, "_relaymap_saved_reply_receipt"))
            self.assertIs(owner.grab_current(), owner)
            backend.assert_not_called()
