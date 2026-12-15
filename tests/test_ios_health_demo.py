"""Local-only demo, independent of the user's last connection settings."""

import queue
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop
from relaymap.engine import verify
from tests.test_batch_desktop import WindowBase


class Example(unittest.TestCase):
    def test_cancelled_and_successful_demo_require_no_network(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("secrets"))
        )
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for cancelled in (True, False):
            messages = queue.Queue()
            stop = threading.Event()
            if cancelled:
                stop.set()
            desktop.worker(
                messages, stop, request=(desktop.HEALTH_DEMO, False, "", str(home))
            )
            output = []
            while not messages.empty():
                output.append(messages.get_nowait())
            if cancelled:
                self.assertEqual(output[-1][0], "error")
                self.assertFalse(list(home.iterdir()))
                continue
            self.assertEqual(output[-1][0], "verified")
            path, accepted, total = output[-1][1]
            self.assertEqual((accepted, total), (3, 3))
            snapshot = verify(path)
            self.assertEqual(snapshot["source"], "files")
            tables = snapshot["devices"][0]["results"]
            self.assertEqual([t["dataset"] for t in tables], ["memory", "clock", "ntp"])
            self.assertEqual([len(t["rows"]) for t in tables], [3, 1, 2])
            self.assertEqual(tables[2]["health_context"][1]["state"], "reach_zero")


class HealthWindow(WindowBase):
    def test_health_panel_has_no_live_controls(self):
        self.app.select(desktop.LIVE)
        self.app.select(desktop.HEALTH_DEMO)
        self.root.update()
        self.assertEqual(self.app.action.cget("text"), "Run example")
        self.assertEqual(
            [i for i, w in enumerate(self.app.fields) if w[0].grid_info()], [4]
        )
        self.assertLessEqual(
            self.app.action.winfo_rooty() + self.app.action.winfo_height(),
            self.root.winfo_rooty() + self.root.winfo_height(),
        )
        self.app.start()
        self.finish()
        self.assertIn("3/3", self.app.status.cget("text"))
        (folder,) = list(self.home.iterdir())
        self.open.assert_called_once_with((folder / "report.html").as_uri())
        self.assertEqual(verify(folder)["source"], "files")
