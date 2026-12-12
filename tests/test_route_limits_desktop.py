"""Operator review, editing and keyboard layout for route ceilings."""

import gc
import queue
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop
from relaymap import route_limit_dialog as dialog
from relaymap.editor import edit_inventory, read_inventory
from relaymap.engine import verify
from relaymap.route_limit_view import evidence
from tests.test_route_limits_wire import ASSETS, BLUE, CONFIG, DEVICES, EDGE, RED


class LimitReview(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )

    def test_preview_discloses_every_summary_before_its_table(self):
        plan = desktop.prepare(
            desktop.RAW, str(CONFIG), str(ASSETS / "responses"), str(self.root)
        )
        review = desktop.preview(plan)
        self.assertIn("BGP ≤ 40000", review)
        self.assertIn("TOTAL ≤ 12", review)
        self.assertIn("Routes plus backups", review)
        self.assertIn("Best and backup paths", review)
        self.assertIn("Networks plus subnets", review)
        counts = 0
        for device in DEVICES:
            for rule in device.route_limits:
                self.assertIn(device.commands[rule.summary], review)
                self.assertIn(device.commands[rule.target], review)
                counts += 1
        self.assertEqual(review.count("Summary required"), counts)
        self.assertFalse(plan.output.exists())
        with self.assertRaises(ValueError):
            desktop.prepare(
                desktop.TOOLKIT, str(CONFIG), str(ASSETS / "responses"), str(self.root)
            )

    def test_worker_rechecks_the_six_decisions_offline(self):
        log = queue.Queue()
        desktop.worker(
            log,
            threading.Event(),
            request=(desktop.LIMIT_DEMO, False, "", str(self.root)),
        )
        self.assertEqual(log.get_nowait()[0], "starting")
        status, report = log.get_nowait()
        self.assertEqual(status, "verified")
        folder, have, needed = report
        self.assertEqual((have, needed), (11, 16))
        self.assertEqual(evidence(verify(folder))["withheld"], 4)
        self.assertTrue(log.empty())

    def test_editor_accepts_zero_and_refuses_noninteger_text(self):
        self.assertEqual(
            dialog.limits({BLUE: {"total": "0", "bgp": ""}}), {BLUE: {"total": 0}}
        )
        self.assertEqual(dialog.limits({BLUE: {"total": "", "bgp": ""}}), {})
        self.assertEqual(dialog.editable("cisco_xr", ["routes", RED]), ["routes"])
        self.assertFalse(dialog.editable("arista_eos", ["routes", BLUE]))
        for bad in ("-1", "1.2", "+3", "1e5", "0x10", "9" * 17):
            with self.assertRaises(ValueError):
                dialog.limits({BLUE: {"total": bad}})


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class LimitForm(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = desktop.tk.Tk()
        self.root.attributes("-alpha", 0.0)
        self.root.geometry("940x600+0+0")
        self.root.update()
        self.addCleanup(gc.collect)
        self.addCleanup(self.root.destroy)
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )

    def widgets(self, outer):
        for w in outer.winfo_children():
            yield w
            yield from self.widgets(w)

    def control(self, win, label):
        return next(
            w
            for w in self.widgets(win)
            if w.winfo_class() in ("TButton", "Button", "Label")
            and w.cget("text") == label
        )

    def test_routes_field_has_its_own_space_and_pending_edits_keep_the_exact_limits(
        self,
    ):
        path = self.base / "planned.json"

        def handle(win):
            win.attributes("-alpha", 0.0)
            win.update()
            anchor = self.control(win, "Route VRFs")
            add = self.control(win, "Add device")
            save = self.control(win, "Save new inventory")
            field = next(
                w
                for w in anchor.master.grid_slaves(row=anchor.grid_info()["row"])
                if w.winfo_class() == "TEntry"
            )
            self.assertTrue(field.winfo_ismapped())
            self.assertGreater(field.winfo_width(), 50)
            self.assertLess(
                field.winfo_rooty() + field.winfo_height(), add.winfo_rooty()
            )
            self.assertLessEqual(
                save.winfo_rooty() + save.winfo_height(),
                win.winfo_rooty() + win.winfo_height(),
            )
            self.assertNotIn(
                add, anchor.master.grid_slaves(row=anchor.grid_info()["row"])
            )
            inputs = [w for w in self.widgets(win) if w.winfo_class() == "TEntry"]
            inputs[0].insert(0, "metro")
            inputs[1].insert(0, "192.0.2.29")
            field.insert(0, "BLUE,RED")

            def set_ceilings(dlg):
                dlg.withdraw()
                tree = next(
                    w for w in self.widgets(dlg) if w.winfo_class() == "Treeview"
                )
                edits = [w for w in self.widgets(dlg) if w.winfo_class() == "TEntry"]
                for key, total, limit in ((BLUE, "2", "2"), (RED, "", "40000")):
                    tree.selection_set(key)
                    dlg.update()
                    for widget, text in zip(edits, (total, limit), strict=True):
                        widget.delete(0, "end")
                        widget.insert(0, text)
                self.control(dlg, "Apply limits").invoke()

            with patch.object(win, "wait_window", side_effect=set_ceilings):
                self.control(win, "Route limits…").invoke()
            self.control(win, "Route limits (2)…")
            save.invoke()

        with (
            patch.object(self.root, "wait_window", side_effect=handle),
            patch("tkinter.filedialog.asksaveasfilename", return_value=str(path)),
        ):
            self.assertEqual(edit_inventory(self.root), path)
        (entry,) = read_inventory(path)
        self.assertEqual(
            entry.record()["route_limits"],
            {BLUE: {"total": 2, "bgp": 2}, RED: {"bgp": 40000}},
        )
        self.assertLess(
            entry.datasets.index("vrfs"), entry.datasets.index("route_summary.BLUE")
        )
        self.assertLess(
            entry.datasets.index("route_summary.BLUE"), entry.datasets.index(BLUE)
        )

    def test_editing_an_existing_guarded_device_preserves_its_policy(self):
        path = self.base / "copy.json"

        def handle(win):
            win.withdraw()
            tree = next(w for w in self.widgets(win) if w.winfo_class() == "Treeview")
            tree.selection_set("0")
            win.update()
            self.control(win, "Route limits (3)…")
            self.control(win, "Save new inventory").invoke()

        with (
            patch.object(self.root, "wait_window", side_effect=handle),
            patch("tkinter.filedialog.asksaveasfilename", return_value=str(path)),
        ):
            self.assertEqual(edit_inventory(self.root, str(CONFIG)), path)
        self.assertEqual(read_inventory(path), DEVICES)

    def test_removed_table_requires_explicit_clear_and_cancel_changes_nothing(self):
        policy = EDGE.record()["route_limits"]

        def cancel(win):
            win.withdraw()
            self.control(win, "Cancel").invoke()

        with patch.object(self.root, "wait_window", side_effect=cancel):
            self.assertIsNone(dialog.choose(self.root, "cisco_ios", ["routes"], policy))
        self.assertEqual(policy, EDGE.record()["route_limits"])

        def remove(win):
            win.withdraw()
            self.control(win, "Apply limits").invoke()
            self.assertTrue(win.winfo_exists())
            tree = next(w for w in self.widgets(win) if w.winfo_class() == "Treeview")
            for key in policy:
                tree.selection_set(key)
                win.update()
                self.control(win, "Clear selected").invoke()
            self.control(win, "Apply limits").invoke()

        with patch.object(self.root, "wait_window", side_effect=remove):
            self.assertEqual(
                dialog.choose(self.root, "cisco_ios", ["routes"], policy), {}
            )

    def test_launcher_selects_offline_demo_and_restores_controls(self):
        app = desktop.Desktop(self.root)
        app.select(desktop.LIMIT_DEMO)
        self.assertEqual([i for i, w in enumerate(app.fields) if w[0].grid_info()], [4])
        with patch.object(app, "launch") as launch:
            app.start()
        self.assertEqual(launch.call_args.kwargs["request"][0], desktop.LIMIT_DEMO)
        self.assertTrue(app.edit.instate(["disabled"]))
        app.finish("checked")
        self.assertTrue(app.edit.instate(["!disabled"]))
        self.assertEqual(app.action.cget("text"), "Run example")
