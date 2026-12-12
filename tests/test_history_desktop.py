"""Native history catalog and source-bound selection without visible windows."""

import gc
import queue
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop, history, history_dialog
from relaymap.engine import Files, run
from relaymap.inventory import Device, read_json
from tests.test_catalog import NX


class HistoryDesktopTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / "sources"
        responses = self.base / "samples"
        (responses / "demo").mkdir(parents=True)
        capture = responses / "demo" / "version.txt"
        self.enterContext(patch("socket.socket", side_effect=AssertionError("network")))
        self.browser = self.enterContext(
            patch.object(desktop.webbrowser, "open_new_tab", return_value=True)
        )
        device = Device("demo", "192.0.2.1", "cisco_nxos", ("version",))
        capture.write_bytes(NX)
        run([device], Files(responses), self.root / "one")
        capture.write_bytes(NX.replace(b"core01", b"campus"))
        run([device], Files(responses), self.root / "two")

    def worker(self, **job):
        channel = queue.Queue()
        desktop.worker(channel, threading.Event(), **job)
        return list(channel.queue)

    def book(self):
        events = self.worker(request=(desktop.HISTORY, self.root, False, self.base))
        self.assertEqual(events[-1][0], "history_ready")
        return events[-1][1]

    def hidden_root(self):
        root = desktop.tk.Tk()
        root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        return root

    def test_worker_opens_only_a_verified_original_and_compares_the_pair(self):
        book = self.book()
        self.assertEqual(len(book.records), 2)
        self.assertNotIn("devices", book.records[0])
        first = self.worker(
            request=(desktop.HISTORY_PICK, book, book.source, (0,), self.base)
        )
        self.assertEqual(first[-1], ("verified", (self.root / "one", 1, 1)))
        comparison = self.worker(
            request=(desktop.HISTORY_PICK, book, book.source, (0, 1), self.base)
        )
        self.assertEqual(comparison[-1][0], "verified")
        self.assertEqual(
            read_json(comparison[-1][1][0] / "changes.json")["summary"],
            {"rows_changed": 1},
        )
        self.browser.assert_not_called()

    def test_worker_checks_original_folder_and_does_not_follow_changed_entries(self):
        book = self.book()
        other = self.base / "other"
        other.mkdir()
        for path, indices in (
            (other, (0,)),
            (self.root, (1, 0)),
            (self.root, (0, 0)),
            (self.root, (True,)),
            (self.root, (-1,)),
            (self.root, (2,)),
        ):
            result = self.worker(
                request=(desktop.HISTORY_PICK, book, path, indices, self.base)
            )
            self.assertEqual(result[-1][0], "error")
        (self.root / "one" / "report.html").write_bytes(b"changed")
        result = self.worker(
            request=(desktop.HISTORY_PICK, book, self.root, (0,), self.base)
        )
        self.assertEqual(result[-1][0], "error")
        restored = self.worker(existing=book.folder)[-1][1]
        self.assertIsNone(restored.source)
        result = self.worker(
            request=(desktop.HISTORY_PICK, restored, self.root, (1,), self.base)
        )
        self.assertEqual(result[-1][0], "error")
        self.browser.assert_not_called()

    def test_tampered_local_catalog_does_not_open(self):
        book = self.book()
        (book.folder / "report.html").write_bytes(b"replaced")
        self.assertEqual(self.worker(existing=book.folder)[-1][0], "error")
        self.browser.assert_not_called()

    @unittest.skipUnless(desktop.tk, "Tk unavailable")
    def test_dialog_selection_sorts_by_snapshot_time_and_rejects_empty_selection(self):
        root = self.hidden_root()
        book = self.book()

        def hidden(d, parent, title):
            desktop.tk.Toplevel.__init__(d, parent)
            d.withdraw()
            widgets = desktop.ttk.Frame(d)
            widgets.pack()
            d.body(widgets)
            d.buttonbox()
            self.assertFalse(d.validate())
            d.view.selection_set(("1", "0"))
            d.changed()
            self.assertEqual(d.go.cget("text"), "Compare snapshots")
            self.assertTrue(d.validate())
            d.apply()
            d.destroy()

        with patch("tkinter.simpledialog.Dialog.__init__", hidden):
            self.assertEqual(history_dialog.choose(root, book), (0, 1))

    @unittest.skipUnless(desktop.tk, "Tk unavailable")
    def test_history_native_flow_preserves_sources_and_opens_a_verified_original(self):
        root = self.hidden_root()
        app = desktop.Desktop(root)
        app.values["out"].set(str(self.base))
        app.history_example.set(False)
        app.values[desktop.HISTORY].set(str(self.root))
        app.select(desktop.HISTORY)

        def wait():
            deadline = time.monotonic() + 35
            while app.busy and time.monotonic() < deadline:
                root.update()
                time.sleep(0.01)
            self.assertFalse(app.busy)
            self.assertEqual(root.state(), "withdrawn")

        app.start()
        wait()
        self.assertEqual((app.book.issues, len(app.book.records)), (0, 2))
        self.assertTrue(app.history_button.winfo_manager())
        self.assertEqual(
            self.browser.call_args.args[0], (app.book.folder / "report.html").as_uri()
        )
        with patch.object(history_dialog, "choose", return_value=(1,)):
            app.choose_history()
            wait()
        self.assertEqual(
            self.browser.call_args.args[0], (self.root / "two" / "report.html").as_uri()
        )
        with patch.object(history_dialog, "choose", return_value=(0, 1)):
            app.choose_history()
            wait()
        self.assertEqual(self.browser.call_count, 3)
        self.assertEqual(len(list(self.base.glob("*/changes.json"))), 1)
        self.assertEqual(
            len(history.verify_history(app.book.folder, source=self.root)["runs"]), 2
        )
