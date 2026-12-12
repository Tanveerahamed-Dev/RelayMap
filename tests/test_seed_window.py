"""Hidden Tk review and the worker queue for explicit historical starts."""

import gc
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop, seed_dialog, seed_history
from relaymap.engine import Files, run, verify
from tests.test_seed_history import BEFORE, BORDER, CONFIG, FLEET, FLOOR


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class SeedWindow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.prior = Path(temp.name) / "before"
        with patch("socket.socket", side_effect=AssertionError("no connections")):
            run(FLEET, Files(BEFORE), cls.prior)
            cls.review = seed_history.inspect(FLEET, cls.prior, days=7)

    def setUp(self):
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("no connections"))
        )
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = desktop.tk.Tk()
        self.root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(self.root.destroy)
        self.app = desktop.Desktop(self.root)
        self.app.values["inventory"].set(str(CONFIG))
        self.app.values["out"].set(str(self.folder))
        self.app.values[desktop.RAW].set(str(BEFORE))
        self.app.select(desktop.RAW)

    def test_exclusive_review_rejects_unavailable_rows_and_saves_in_inventory_order(
        self,
    ):
        def interact(picker, *_args):
            picker.withdraw()
            self.assertFalse(picker.validate())
            for key in ("0", "2"):
                picker.table.focus(key)
                picker.toggle()
                self.assertFalse(picker.validate())
            for index in ("4", "1"):
                picker.table.focus(index)
                picker.toggle()
                self.assertEqual(picker.table.set(index, "start"), "Yes")
            picker.ok()

        with (
            patch.object(
                desktop.simpledialog.Dialog, "wait_visibility", lambda *_: None
            ),
            patch.object(desktop.simpledialog.Dialog, "grab_set", lambda *_: None),
            patch.object(desktop.simpledialog.Dialog, "wait_window", interact),
        ):
            actual = seed_dialog.choose(self.root, self.prior, self.review)
        self.assertEqual(
            actual, seed_history.choose(self.prior, self.review, [BORDER, FLOOR])
        )

    def test_picker_dates_and_cancellation(self):
        for text, expected in [
            (" 7 ", (7, None)),
            ("2025-05-10", (None, "2025-05-10")),
            (None, None),
        ]:
            with patch.object(desktop.simpledialog, "askstring", return_value=text):
                self.assertEqual(seed_dialog.window(self.root), expected)

    def test_review_action_file_import_and_clear(self):
        app = self.app
        self.assertTrue(app.seed_button.grid_info())
        with (
            patch.object(app, "launch") as start,
            patch.object(
                desktop.filedialog, "askdirectory", return_value=str(self.prior)
            ),
            patch("relaymap.seed_dialog.window", return_value=(7, None)),
        ):
            app.choose_seeds()
        self.assertEqual(start.call_args.kwargs["request"][0], desktop.REVIEW_SEEDS)
        self.assertTrue(app.seed_button.instate(["disabled"]))
        desktop.worker(app.events, app.stop, **start.call_args.kwargs)
        selected = seed_history.choose(self.prior, self.review, [BORDER])
        with patch("relaymap.seed_dialog.choose", return_value=selected):
            app.poll()
        self.assertEqual(app.seeds, {desktop.RAW: selected})
        self.assertIn("No connection", app.status.cget("text"))
        app.select(desktop.LIVE)
        self.assertEqual(app.seed_button.cget("text"), "History seeds…")
        app.select(desktop.TOOLKIT)
        self.assertFalse(app.seed_button.grid_info())
        app.select(desktop.RAW)
        self.assertEqual(app.seed_button.cget("text"), "Clear seeds")
        with patch.object(app, "launch") as start:
            app.start()
        request = start.call_args.kwargs["request"]
        self.assertEqual(request[-1], selected)
        proposal = desktop.prepare(*request)
        preview = desktop.preview(proposal)
        self.assertIn(selected.expected, preview)
        self.assertIn("Only after identity confirmation", preview)
        self.assertIn("SIMEDGE0021", preview)
        desktop.worker(app.events, app.stop, **start.call_args.kwargs)
        with patch.object(
            desktop.webbrowser, "open_new_tab", return_value=True
        ) as show:
            app.poll()
        show.assert_called_once()
        (folder,) = self.folder.iterdir()
        self.assertEqual(verify(folder)["discovery"][1]["reason"], "history_seed")
        app.choose_seeds()
        self.assertEqual(app.seeds, {})

    def test_example_will_open_only_an_offline_verified_result(self):
        app = self.app
        app.select(desktop.HISTORY)
        self.assertTrue(app.seed_example.grid_info())
        with patch.object(app, "launch") as start:
            app.seed_example.invoke()
        self.assertEqual(start.call_args.kwargs["request"][0], desktop.SEED_DEMO)
        desktop.worker(app.events, app.stop, **start.call_args.kwargs)
        with patch.object(
            desktop.webbrowser, "open_new_tab", return_value=True
        ) as show:
            app.poll()
        self.assertTrue(show.call_args.args[0].endswith("/after/report.html"))
        self.assertIn("18/51", app.status.cget("text"))
