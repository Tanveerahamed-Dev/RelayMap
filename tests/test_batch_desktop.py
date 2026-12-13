"""Headless Tk workflows and worker cancellation for mixed collections."""

import gc
import json
import queue
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import batch, batch_plan, desktop
from relaymap import batch_desktop as bd
from relaymap.accounts import Login
from tests.test_batch import cloud, manager, source


class Worker(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.events = queue.Queue()
        self.stop = threading.Event()
        self.file = self.base / "job.batch.json"
        self.file.write_text(
            json.dumps({"jobs": [source(), cloud(), manager()], "parallel": 2}),
            encoding="utf8",
        )
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        self.task = (bd.NAME, bd.RUN, str(self.file), "", "", "", str(self.base))
        self.assertEqual(desktop.BATCH, bd.NAME)

    def test_plan_review_has_no_output_or_connection_then_uses_in_memory_answers(self):
        desktop.worker(self.events, self.stop, request=self.task)
        event, (plan, folder) = self.events.get_nowait()
        self.assertEqual(event, "batch_review")
        self.assertFalse(folder.exists())
        self.assertTrue(self.events.empty())
        desktop.worker(
            self.events,
            self.stop,
            request=(bd.NAME, bd.PROCEED, plan, folder),
            credentials={},
        )
        first = set()
        snapshots = []
        while not self.events.empty():
            kind, data = self.events.get_nowait()
            if kind == "batch_progress":
                if data[1] == "started":
                    first.add(data[0])
                if data[1] == "returned":
                    snapshots.append(data[-1])
        self.assertEqual(kind, "batch_done")
        self.assertEqual(first, {1, 2, 3})
        self.assertEqual(len(snapshots), 3)
        self.assertEqual({s.phase for s in snapshots}, {"sealed"})
        self.assertFalse(any("192.0.2." in repr(s) for s in snapshots))
        out, summary, proof, _ = data
        self.assertEqual(summary["reports"], 3)
        self.assertEqual(batch.verify_batch(folder)["sha256"], proof)
        self.assertEqual(out, folder)

    def test_changed_inputs_do_not_survive_review(self):
        desktop.worker(self.events, self.stop, request=self.task)
        _, (plan, folder) = self.events.get_nowait()
        self.file.write_text("{}", encoding="utf8")
        desktop.worker(
            self.events,
            self.stop,
            request=(bd.NAME, bd.PROCEED, plan, folder),
            credentials={},
        )
        self.assertEqual(self.events.get_nowait()[0], "error")
        self.assertFalse(folder.exists())

    def test_cancelled_and_invalid_credentials_are_disposed_without_use(self):
        plan = batch_plan.load(self.file)
        for stopped in (False, True):
            token = Login("example", "loopback-only")
            answers = {"unexpected": {"default": token}, "another": "private-text"}
            if stopped:
                self.stop.set()
            desktop.worker(
                self.events,
                self.stop,
                request=(bd.NAME, bd.PROCEED, plan, self.base / "unused"),
                credentials=answers,
            )
            event = self.events.get_nowait()
            self.assertEqual(event[0], "error")
            self.assertNotIn("private", event[1])
            self.assertIsNone(token._secret)
            self.assertFalse(answers)
            self.assertFalse((self.base / "unused").exists())


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class WindowBase(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = desktop.tk.Tk()
        self.root.attributes("-alpha", 0.0)
        self.root.geometry("875x502+0+0")
        self.addCleanup(gc.collect)
        self.addCleanup(self.root.destroy)
        self.app = desktop.Desktop(self.root)
        self.app.values["out"].set(str(self.home))
        self.open = self.enterContext(
            patch("webbrowser.open_new_tab", return_value=True)
        )
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        self.app.select(desktop.BATCH)
        self.root.update()

    def finish(self):
        end = time.monotonic() + 45
        while self.app.busy and time.monotonic() < end:
            self.root.update()
            time.sleep(0.012)
        self.root.update()
        self.assertFalse(self.app.busy)


class Window(WindowBase):
    def test_modes_and_trusted_digests_have_different_fields(self):
        app = self.app
        self.assertIn(bd.NAME, app.tabs)
        app.values["batch_digest"].set("a" * 64)
        app.values["batch_approval"].set("b" * 64)
        for option, indices in (
            (bd.DEMO, [4]),
            (bd.REPEAT_DEMO, [4]),
            (bd.SELECT, [1, 2, 3, 4]),
            (bd.VERIFY_PAIR, [1, 2, 3]),
            (bd.RUN, [1, 4]),
            (bd.VERIFY, [1, 3]),
            (bd.RECOVER, [1, 3, 4]),
            (bd.CHECK_COPY, [1, 2, 3]),
        ):
            app.batch_kind.set(option)
            app.select(bd.NAME)
            self.root.update()
            self.assertEqual(app.action.cget("text"), bd.ACTION[option])
            self.assertEqual(
                [i for i, row in enumerate(app.fields) if row[0].grid_info()], indices
            )
            if 3 in indices:
                self.assertEqual(
                    app.fields[3][1].get(), ("b" if option == bd.RECOVER else "a") * 64
                )
            self.assertTrue(app.batch_picker.winfo_ismapped())
            self.assertLessEqual(
                app.action.winfo_rooty() + app.action.winfo_height(),
                self.root.winfo_rooty() + self.root.winfo_height(),
            )
        app.select(desktop.DEMO)
        self.assertFalse(app.batch_picker.grid_info())

    def test_demo_follow_all_sources_and_recheck_without_duplicate_collection(self):
        app = self.app
        app.start()
        self.finish()
        self.assertIn("4/4 sources", app.status.cget("text"))
        self.assertEqual(set(app.batch_frames), {1, 2, 3, 4})
        self.assertTrue(app.batch_position.winfo_ismapped())
        self.assertTrue(app.activity_button.winfo_ismapped())
        top = desktop.tk.Toplevel

        def hidden(parent):
            child = top(parent)
            child.attributes("-alpha", 0.0)
            return child

        with patch.object(desktop.tk, "Toplevel", side_effect=hidden):
            for i, key in enumerate(app.batch_frames):
                app.batch_position.current(i)
                app.show_activity()
                self.root.update_idletasks()
                self.assertIs(app.activity_popup.board, app.batch_frames[key])
                self.assertEqual(app.activity_popup.view.phase, "sealed")
            app.activity_popup.close()
        folder = Path(app.values["batch_folder"].get())
        self.open.assert_called_once_with((folder / "report.html").as_uri())
        app.batch_kind.set(bd.VERIFY)
        app.select(bd.NAME)
        app.start()
        self.finish()
        self.assertEqual(self.open.call_count, 2)
        self.assertEqual(list(self.home.iterdir()), [folder])
        app.values["batch_digest"].set("f" * 64)
        app.start()
        self.finish()
        self.assertEqual(self.open.call_count, 2)
        self.assertIn("could not verify", app.status.cget("text"))

    def test_declining_offline_review_starts_no_worker_jobs(self):
        file = self.home / "input.json"
        file.write_text(json.dumps({"parallel": 1, "jobs": [source()]}), "utf8")
        app = self.app
        app.batch_kind.set(bd.RUN)
        app.values["batch_plan"].set(str(file))
        app.select(bd.NAME)
        with patch.object(bd, "approve", return_value=None) as ask:
            app.start()
            self.finish()
        self.assertEqual(ask.call_count, 1)
        self.assertEqual(list(self.home.iterdir()), [file])
        self.assertIn("Cancelled", app.status.cget("text"))
        self.open.assert_not_called()

    def test_builder_saves_only_selected_inputs_and_runs_no_operations(self):
        path = self.home / "draft.batch.json"

        def mock(dialog, parent, title):
            desktop.tk.Toplevel.__init__(dialog, parent)
            dialog.withdraw()
            frame = desktop.ttk.Frame(dialog)
            frame.pack()
            dialog.body(frame)
            dialog.buttonbox()
            self.assertFalse(dialog.network.get())
            dialog.name.set("Demo")
            choice = source()
            with (
                patch.object(
                    dialog, "pick", side_effect=[choice["plan"], choice["files"]]
                ),
                patch("tkinter.messagebox.askyesno", return_value=False),
            ):
                dialog.add()
            self.assertEqual(dialog.list.size(), 1)
            self.assertFalse(dialog.network.get())
            with patch.object(
                desktop.filedialog, "asksaveasfilename", return_value=str(path)
            ):
                self.assertTrue(dialog.validate())
            dialog.destroy()

        with patch.object(desktop.simpledialog.Dialog, "__init__", mock):
            self.app.edit.invoke()
        self.assertEqual(self.app.batch_kind.get(), bd.RUN)
        self.assertEqual(self.app.values["batch_plan"].get(), str(path))
        self.assertEqual(list(self.home.iterdir()), [path])
        self.assertFalse(batch_plan.load(path).live)
        self.open.assert_not_called()
