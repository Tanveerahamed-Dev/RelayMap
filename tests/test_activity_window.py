"""Non-modal activity window, layout, pause, bounded pages and launcher integration."""

import gc
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import activity, desktop
from relaymap import activity_window as ui
from relaymap.meraki_contract import DEVICES
from relaymap.workspace import build_limit_demo
from tests.test_site_jobs import FLEET


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class Window(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("no network"))
        )
        root = self.root = desktop.tk.Tk()
        root.attributes("-alpha", 0.0)
        root.geometry("940x610+0+0")
        root.update()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        top = desktop.tk.Toplevel

        def hidden(parent):
            popup = top(parent)
            popup.attributes("-alpha", 0.0)
            popup.geometry("+0+0")
            return popup

        self.enterContext(patch.object(desktop.tk, "Toplevel", side_effect=hidden))
        self.board = activity.Board()

    def show(self):
        popup = ui.Window(self.root, self.board)
        self.root.update()
        self.addCleanup(lambda: popup.close() if popup.window.winfo_exists() else None)
        return popup

    def test_queued_device_stage_age_paused_view_and_completion(self):
        self.board.devices(FLEET, "ssh", {}, set())
        self.board.ready(0, 0)
        self.board.phase_at(0, "command_pending", 1, "version")
        view = self.show()
        view.mode.set(ui.ACTIVE)
        view.changed()
        self.assertEqual(len(view.by_id), 1)
        self.assertIn("Delivery unconfirmed", view.detail.cget("text"))
        self.assertIn("Command pending", ui.status(view.view))
        self.assertEqual(view.view.totals()["pending"], 1)
        view.pause.invoke()
        self.assertTrue(view.paused)
        self.board.end("stopped")
        view.draw()
        self.assertEqual(view.view.phase, "collecting")
        self.assertIn("paused", view.note.cget("text"))
        view.pause.invoke()
        self.assertEqual(view.view.phase, "stopped")
        self.assertEqual(view.view.rows[0].uncertain, 1)
        self.assertEqual(len(view.by_id), 0)
        view.mode.set(ui.ISSUES)
        view.query.set("1")
        self.assertEqual(len(view.by_id), 1)
        self.assertIn("uncertain", view.detail.cget("text"))
        view.query.set("²")
        self.assertFalse(view.by_id)
        view.close()
        self.assertFalse(view.window.winfo_exists())

    def test_page_limits_filters_selection_and_new_run(self):
        self.board.controller("meraki", "meraki_https")
        for i in range(1, 1101):
            self.board.request(i, DEVICES)
            self.board.receipt(i, None, True)
        view = self.show()
        view.mode.set(ui.RECENT)
        view.changed()
        self.root.update_idletasks()
        self.assertEqual(len(view.by_id), 100)
        self.assertIn("older updates omitted", view.note.cget("text"))
        self.assertIn(DEVICES, view.detail.cget("text"))
        view.next.invoke()
        self.assertEqual(view.page, 1)
        self.assertTrue(view.found.cget("text").startswith("101"))
        view.prev.invoke()
        self.assertEqual(view.page, 0)
        view.query.set("nothing-here")
        self.assertEqual(view.tree.get_children(), ())
        view.pause.invoke()
        other = activity.Board()
        activity.run_with(other, build_limit_demo, self.path / "example")
        view.use(other)
        self.assertFalse(view.paused)
        self.assertEqual(len(view.by_id), 3)
        self.assertEqual(view.mode.get(), ui.CURRENT)
        self.assertFalse(view.query.get())
        self.assertEqual(str(view.stats[2][1].cget("text")), "11")
        view.mode.set(ui.ISSUES)
        view.query.set("withheld")
        self.assertEqual(len(view.by_id), 5)

    def test_live_update_refreshes_selected_device_and_closing_is_independent(self):
        self.board.devices(FLEET, "files", {}, set())
        view = self.show()
        order = view.tree.get_children()
        view.tree.selection_set(order[1])
        self.board.ready(1, 0)
        self.board.phase_at(1, "reading", 1, "version")
        view.draw()
        self.assertEqual(view.tree.selection(), (order[1],))
        self.assertIn("version", view.detail.cget("text"))
        self.assertEqual(view.tree.get_children(), order)
        view.close()
        self.assertEqual(self.board.frame().phase, "collecting")

    def test_real_launcher_worker_and_report_open_are_separate(self):
        app = desktop.Desktop(self.root)
        app.values["out"].set(str(self.path))
        app.select(desktop.LIMIT_DEMO)
        self.assertFalse(app.activity_button.grid_info())
        with patch.object(
            desktop.webbrowser, "open_new_tab", return_value=True
        ) as opened:
            app.start()
            end = time.monotonic() + 22
            while app.busy and time.monotonic() < end:
                self.root.update()
                time.sleep(0.015)
            self.assertFalse(app.busy)
            opened.assert_called_once()
            self.assertIsNone(app.activity_board)
            self.assertEqual(app.last_board.frame().phase, "sealed")
            self.assertEqual(app.last_board.frame().totals()["skipped"], 5)
            self.assertTrue(app.activity_button.grid_info())
            app.activity_button.invoke()
            popup = app.activity_popup
            self.root.update_idletasks()
            self.assertEqual(len(popup.by_id), 3)
            app.show_activity()
            self.assertIs(app.activity_popup, popup)
            popup.close()
            opened.assert_called_once()
        self.assertIsNone(activity.current())
        self.assertIsNone(app.activity_board)

    def test_export_holds_the_visible_frame_and_refuses_existing_files(self):
        from tests.test_activity_export import read

        self.board.controller("catalyst_center", "catalyst_https")
        self.board.request(1, "device_count")
        popup = self.show()
        popup.pause.invoke()
        self.board.receipt(1, None, True)
        self.board.end("sealed")
        dest = self.path / "progress.html"
        with (
            patch.object(
                desktop.filedialog, "asksaveasfilename", return_value=str(dest)
            ),
            patch("tkinter.messagebox.showinfo") as saved,
            patch("tkinter.messagebox.showerror") as error,
        ):
            popup.export.invoke()
            saved.assert_called_once()
            self.assertEqual(read(dest)["totals"]["pending"], 1)
            popup.pause.invoke()
            popup.export.invoke()
            error.assert_called_once()
            self.assertEqual(read(dest)["phase"], "collecting")
            self.assertEqual(popup.view.phase, "sealed")

    def test_minimum_windows_keep_progress_and_pause_controls_separate(self):
        app = desktop.Desktop(self.root)
        app.activity_board = self.board
        app.stop = threading.Event()
        self.board.controller("catalyst_center", "catalyst_files")
        self.board.request(1, "topology")
        app.activity_tick()
        popup = self.show()

        def bounds(w):
            return (
                w.winfo_rootx(),
                w.winfo_rooty(),
                w.winfo_rootx() + w.winfo_width(),
                w.winfo_rooty() + w.winfo_height(),
            )

        for width, height in ((940, 610), (840, 466), (900, 500), (940, 590)):
            self.root.geometry(f"{width}x{height}+0+0")
            for mode in (
                desktop.LIVE,
                desktop.SOURCES,
                desktop.LIMIT_DEMO,
                desktop.MANAGER,
                desktop.CATALYST,
            ):
                app.select(mode)
                self.root.update()
                for control in (app.tip, app.activity_button, app.gauge, app.action):
                    self.assertTrue(
                        control.winfo_ismapped(), (mode, width, height, control)
                    )
                    self.assertGreaterEqual(
                        control.winfo_height(),
                        control.winfo_reqheight(),
                        (mode, width, height, control),
                    )
                self.assertLessEqual(bounds(app.tip)[2], bounds(app.activity_button)[0])
                self.assertLessEqual(
                    bounds(app.activity_button)[3], bounds(app.gauge)[1]
                )
                self.assertLessEqual(bounds(app.action)[3], bounds(self.root)[3])
        for width, height in ((1110, 605), (745, 465)):
            popup.window.geometry(f"{width}x{height}+0+0")
            self.root.update()
            self.assertLessEqual(bounds(popup.heading)[2], bounds(popup.clock)[0])
            self.assertLessEqual(bounds(popup.clock)[2], bounds(popup.export)[0])
            self.assertLessEqual(bounds(popup.export)[2], bounds(popup.pause)[0])
            self.assertGreaterEqual(
                popup.export.winfo_width(), popup.export.winfo_reqwidth()
            )
            self.assertLessEqual(bounds(popup.choice)[2], bounds(popup.search)[0])
            self.assertLessEqual(bounds(popup.tree)[3], bounds(popup.detail)[1])
            self.assertLessEqual(bounds(popup.note)[3], bounds(popup.window)[3])
            self.assertGreater(popup.tree.winfo_height(), 90)
