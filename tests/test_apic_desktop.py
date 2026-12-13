"""APIC launcher selections, saved plan editing and offline worker behavior."""

import gc
import queue
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import apic_desktop as pane
from relaymap import desktop
from relaymap.engine import verify
from relaymap.inventory import read_json
from tests.apic_samples import EXAMPLE, HOME, scope, split


class APICWorker(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))

    def test_example_export_and_files_use_their_own_inputs(self):
        pages = split(self.root / "replies")
        for mode, data, expected in (
            (pane.DEMO, "", 65),
            (pane.FILE, EXAMPLE, 65),
            (pane.FILES, pages, 36),
        ):
            with self.subTest(group=mode):
                events = queue.Queue()
                request = (
                    desktop.APIC,
                    mode,
                    str(HOME / "scope.json"),
                    str(data),
                    str(self.root),
                    "",
                )
                desktop.worker(events, threading.Event(), request=request)
                rows = list(events.queue)
                self.assertEqual(rows[-1][0], "verified", rows)
                self.assertEqual(rows[-1][1][1:], (16, 16))
                self.assertNotIn("review", dict(rows))
                self.assertEqual(dict(rows)["apic_summary"][0], expected)
                self.assertEqual(
                    len(verify(rows[-1][1][0])["apic"]["objects"]), expected
                )
                self.assertEqual(
                    [k for k, _ in rows].count("apic_progress"),
                    11 if mode == pane.FILES else 1,
                )

    def test_bad_or_changed_file_and_unapproved_mode(self):
        out = self.root / "out"
        config = HOME / "scope.json"
        for mode in (pane.FILE, pane.FILES, pane.LIVE, "invalid"):
            with self.assertRaises(ValueError):
                pane.prepare(mode, out, config)
        file = self.root / "export.json"
        file.write_bytes(EXAMPLE.read_bytes())
        choice = pane.prepare(pane.FILE, out, source=file)
        file.write_bytes(EXAMPLE.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            pane.run(choice, (), threading.Event(), queue.Queue())
        self.assertFalse(out.exists())
        pick = pane.save(scope(), self.root / "plan.json")
        with self.assertRaises(FileExistsError):
            pane.save(scope(["fabricNode"]), pick)
        with self.assertRaises(ValueError):
            pane.save(scope(), self.root / "plan.csv")
        self.assertEqual(read_json(pick), scope().record())
        stop = threading.Event()
        stop.set()
        with self.assertRaises(InterruptedError):
            pane.run(choice, (), stop, queue.Queue())
        self.assertFalse(out.exists())


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class APICDesktop(unittest.TestCase):
    def setUp(self):
        self.root = desktop.tk.Tk()
        self.root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(self.root.destroy)
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.app = desktop.Desktop(self.root)

    def walk(self, node):
        for child in node.winfo_children():
            yield child
            yield from self.walk(child)

    def test_visible_selection_and_worker_use_distinct_apic_inputs(self):
        a = self.app
        a.values["out"].set(str(self.base))
        a.values["manager_file"].set("other-export")
        a.values["catalyst_scope"].set("other-scope")
        a.values["apic_scope"].set(str(HOME / "scope.json"))
        a.values["apic_file"].set(str(EXAMPLE))
        a.values["apic_folder"].set(str(self.base))
        for mode, action in (
            (pane.DEMO, "Run example"),
            (pane.FILE, "Import offline"),
            (pane.FILES, "Import offline"),
            (pane.LIVE, "Review APIC plan"),
        ):
            a.apic_kind.set(mode)
            a.select(desktop.APIC)
            self.assertTrue(a.apic_picker.grid_info())
            self.assertFalse(
                a.catalyst_picker.grid_info() or a.manager_picker.grid_info()
            )
            self.assertEqual(a.action.cget("text"), action)
            self.assertIn("Build APIC", a.edit.cget("text"))
            with patch.object(a, "launch") as worker:
                a.start()
                request = worker.call_args.kwargs["request"]
                self.assertEqual(request[:2], (desktop.APIC, mode))
                self.assertNotIn("other-scope", request)
                self.assertNotIn("other-export", request)
                if mode == pane.FILE:
                    self.assertEqual(request[3], str(EXAMPLE))
                if mode == pane.FILES:
                    self.assertEqual(request[3], str(self.base))
            self.assertTrue(a.apic_picker.instate(["disabled"]))
            a.finish("Stopped")
            self.assertTrue(a.apic_picker.instate(["readonly"]))
            self.assertEqual(a.action.cget("text"), action)
        a.select(desktop.SOURCES)
        self.assertEqual(a.use_selected.cget("text"), "Use selected APIC scope")
        a.use_selected.invoke()
        self.assertEqual(a.values["source_plan"].get(), str(HOME / "scope.json"))
        a.select(desktop.MANAGER)
        self.assertFalse(a.apic_picker.grid_info())
        self.assertTrue(a.manager_picker.grid_info())

    def test_new_plan_editor_makes_no_requests_and_reopens_in_files_mode(self):
        self.app.select(desktop.APIC)
        target = self.base / "selection.json"

        def edit(window):
            window.withdraw()
            items = list(self.walk(window))
            fields = [w for w in items if w.winfo_class() == "TEntry"]
            self.assertEqual(len(fields), 2)
            fields[0].insert(0, scope().controller)
            choices = [w for w in items if w.winfo_class() == "TCheckbutton"]
            self.assertEqual(len(choices), 11)
            self.assertTrue(choices[0].instate(["disabled", "selected"]))
            for choice in choices[1:]:
                choice.invoke()
            next(
                w
                for w in items
                if w.winfo_class() == "TButton" and w.cget("text") == "Save new plan…"
            ).invoke()

        with (
            patch.object(self.root, "wait_window", side_effect=edit),
            patch("tkinter.filedialog.asksaveasfilename", return_value=str(target)),
        ):
            self.app.edit_devices()
        self.assertEqual(read_json(target), scope().record())
        self.assertEqual(self.app.apic_kind.get(), pane.FILES)
        self.assertEqual(self.app.values["apic_scope"].get(), str(target))

    def test_existing_selection_order_survives_save_and_cancel_keeps_file(self):
        before = self.base / "before.json"
        after = self.base / "copy.json"
        earlier = scope(["fabricNode", "fvTenant", "topSystem"])
        pane.save(earlier, before)

        def click(win):
            win.withdraw()
            controls = list(self.walk(win))
            next(
                w
                for w in controls
                if w.winfo_class() == "TButton" and w.cget("text") == "Save new plan…"
            ).invoke()

        with (
            patch.object(self.root, "wait_window", side_effect=click),
            patch("tkinter.filedialog.asksaveasfilename", return_value=str(after)),
        ):
            self.assertEqual(pane.edit(self.root, before), after)
        self.assertEqual(read_json(after), earlier.record())
        with patch.object(self.root, "wait_window", side_effect=lambda w: w.destroy()):
            self.assertIsNone(pane.edit(self.root, before))
        self.assertEqual(before.read_bytes(), after.read_bytes())

    def test_action_remains_visible_at_small_window_size(self):
        self.root.attributes("-alpha", 0.0)
        self.root.geometry("860x480+0+0")
        self.root.deiconify()
        for mode in pane.KINDS:
            self.app.apic_kind.set(mode)
            self.app.select(desktop.APIC)
            self.root.update()
            button = self.app.action
            self.assertLessEqual(
                button.winfo_rooty() + button.winfo_height(),
                self.root.winfo_rooty() + self.root.winfo_height(),
                mode,
            )
            self.assertGreater(button.winfo_height(), 1)
