"""Native session limit editing with the windows kept hidden."""

import gc
import queue
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop
from relaymap.engine import verify
from relaymap.inventory import inventory, read_json
from relaymap.limits_dialog import Draft, choose, save_limits
from relaymap.scheduling import summary
from relaymap.workspace import verify_lab
from tests.test_scheduling import CONFIG, LAB


class LimitControls(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.fleet = inventory(read_json(LAB / "inventory.json"))
        self.data = read_json(CONFIG)
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )

    def test_draft_checks_coverage_labels_and_nonoverwriting_export(self):
        draft = Draft(self.fleet)
        draft.workers = "6"
        draft.account = "3"
        draft.assign({"core-01", "border-01", "lab-01"}, "Backbone", "1")
        with self.assertRaises(ValueError):
            draft.choice()
        draft.assign({"border-01"}, "Backbone", "2")
        for site, limit in (
            ("backbone", "1"),
            ("Center", "0"),
            ("Center", "33"),
            ("../x", "2"),
        ):
            with self.assertRaises(ValueError):
                draft.assign({"floor-01"}, site, limit)
        draft.assign({"floor-01", "floor-02", "floor-03"}, "Access", "1")
        choice = draft.choice()
        self.assertEqual(choice.workers, 6)
        self.assertEqual(choice.limits.record(), self.data)
        clone = Draft(self.fleet, choice)
        self.assertEqual(clone.choice(), choice)
        path = self.root / "policy.json"
        save_limits(path, choice)
        with self.assertRaises(FileExistsError):
            save_limits(path, choice)
        self.assertEqual(read_json(path), self.data)
        for name in ("bad:name.json", "COM1.json", "bad?.json"):
            with self.assertRaises(ValueError):
                save_limits(self.root / name, choice)
        self.assertEqual(read_json(path), self.data)
        with self.assertRaisesRegex(ValueError, "inventory changed"):
            choice.bind(
                [replace(self.fleet[0], host="203.0.113.20"), *self.fleet[1:]], {}
            )

    def test_offline_plan_and_live_review_preserve_selection(self):
        draft = Draft(self.fleet)
        draft.load(self.data)
        self.data["sites"][0]["limit"] = 20
        options = draft.choice()
        pins = self.root / "pins"
        pins.write_bytes(b"# synthetic\n")
        plan = desktop.prepare(
            desktop.LIVE, LAB / "inventory.json", pins, self.root, options=options
        )
        text = desktop.preview(plan)
        for label in (
            "Overall limit  ·  4",
            "Per account  ·  3",
            "Site Backbone  ·  2",
            "Site Access  ·  1",
        ):
            self.assertIn(label, text)
        events = queue.Queue()
        desktop.worker(
            events,
            threading.Event(),
            request=(
                desktop.RAW,
                LAB / "inventory.json",
                LAB / "before",
                self.root,
                None,
                None,
                None,
                options,
            ),
        )
        messages = list(events.queue)
        self.assertEqual(messages[-1][0], "verified")
        folder, ok, total = messages[-1][1]
        self.assertEqual((ok, total), (51, 51))
        self.assertEqual(summary(verify(folder))["peak"], 3)

    def test_native_change_lab_can_select_both_settings(self):
        events = queue.Queue()
        desktop.worker(
            events, threading.Event(), request=(desktop.LAB, True, "", self.root, True)
        )
        last = list(events.queue)[-1]
        self.assertEqual(last[0], "verified")
        path = last[1][0]
        self.assertEqual(verify_lab(path)["lineage"]["retained_verified"], 4)
        self.assertEqual(summary(verify(path / "after"))["processed"], 2)

    @unittest.skipIf(desktop.tk is None, "Tk unavailable")
    def test_hidden_selection_is_bound_to_its_mode_and_inventory(self):
        from tkinter import ttk

        tk = desktop.tk
        owner = tk.Tk()
        owner.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(owner.destroy)
        app = desktop.Desktop(owner)
        app.select(desktop.LIVE)
        app.values["inventory"].set(str(LAB / "inventory.json"))
        observed = []

        def walk(node):
            for child in node.winfo_children():
                yield child
                yield from walk(child)

        def drive():
            box = next(w for w in owner.winfo_children() if isinstance(w, tk.Toplevel))
            box.withdraw()
            widgets = list(walk(box))
            controls = {w.cget("text"): w for w in widgets if isinstance(w, ttk.Button)}
            controls["Load JSON…"].invoke()
            table = next(w for w in widgets if isinstance(w, ttk.Treeview))
            observed.append(tuple(table.item("0", "values")))
            controls["Apply limits"].invoke()

        def cancel():
            for w in owner.winfo_children():
                if isinstance(w, tk.Toplevel):
                    w.destroy()

        owner.after(10, drive)
        watchdog = owner.after(3000, cancel)
        with patch("tkinter.filedialog.askopenfilename", return_value=str(CONFIG)):
            app.choose_limits()
        owner.after_cancel(watchdog)
        self.assertEqual(observed, [("core-01", "default", "Backbone", "2")])
        selection = app.limits[desktop.LIVE]
        self.assertEqual(selection.limits.record(), self.data)
        app.select(desktop.RAW)
        self.assertNotIn(desktop.RAW, app.limits)
        app.select(desktop.LIVE)
        owner.after(10, cancel)
        self.assertIsNone(choose(owner, self.fleet, selection))
        with patch.object(app, "launch") as launch:
            app.start()
            self.assertEqual(launch.call_args.kwargs["request"][-1], selection)
        self.assertEqual(str(app.limits_button.cget("state")), "disabled")
        app.finish("Done")
        self.assertEqual(str(app.limits_button.cget("state")), "normal")
        app.select(desktop.LAB)
        self.assertFalse(app.limits_button.winfo_manager())
        self.assertTrue(app.limit_toggle.grid_info())


if __name__ == "__main__":
    unittest.main()
