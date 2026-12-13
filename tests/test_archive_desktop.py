"""Exercise every local archive action through real Tk widgets."""

from pathlib import Path
from unittest.mock import patch

from relaymap import archive_desktop as ui
from relaymap import desktop
from relaymap.archive_reader import decode, sha
from tests.test_batch_desktop import WindowBase


class ArchiveWindow(WindowBase):
    def choose(self, kind):
        self.app.archive_kind.set(kind)
        self.app.select(desktop.ARCHIVES)
        self.root.update()
        self.assertEqual(self.app.action.cget("text"), ui.ACTIONS[kind])

    def launch(self, kind):
        self.choose(kind)
        self.app.start()
        self.finish()

    def value(self, key):
        return self.app.values["archive_" + key].get()

    def test_each_mode_reveals_only_its_local_controls(self):
        self.assertIn(ui.NAME, self.app.tabs)
        for kind, fields in (
            (ui.ONE, [1, 4]),
            (ui.PAIR, [1, 2, 4]),
            (ui.DEMO, [4]),
            (ui.CHECK, [1, 2, 3, 4]),
            (ui.TABLE, [1, 2, 3, 4]),
            (ui.RESTORE, [1, 2, 3, 4]),
            (ui.PLAN, [1, 2, 3, 4]),
        ):
            with self.subTest(kind=kind):
                self.choose(kind)
                self.assertEqual(
                    [
                        i
                        for i, row in enumerate(self.app.fields)
                        if row[0].winfo_ismapped()
                    ],
                    fields,
                )
                self.assertTrue(self.app.archive_picker.winfo_ismapped())
                self.assertEqual(
                    bool(self.app.archive_toggle.winfo_ismapped()),
                    kind in (ui.PAIR, ui.ONE),
                )
                for row in self.app.fields:
                    for child in row:
                        if child.winfo_ismapped():
                            self.assertLessEqual(
                                child.winfo_rooty() + child.winfo_height(),
                                self.app.action.winfo_rooty(),
                            )
        self.app.select(desktop.LIVE)
        self.root.update()
        self.assertFalse(self.app.archive_toggle.winfo_ismapped())
        self.assertFalse(self.app.archive_picker.winfo_ismapped())

    def test_moved_archive_actions_and_workflow_boundaries(self):
        self.launch(ui.DEMO)
        folder = Path(self.value("review"))
        self.open.assert_called_once_with((folder / "report.html").as_uri())
        self.assertEqual(
            self.value("digest"), sha((folder / "archive-receipt.json").read_bytes())
        )
        self.assertTrue(self.value("before"))
        self.launch(ui.CHECK)
        self.assertTrue(self.app.status.cget("text").startswith("Verified"))
        self.open.reset_mock()
        with patch("tkinter.simpledialog.askstring", return_value="current 1 1"):
            self.launch(ui.TABLE)
        self.assertIn("table.json", self.app.status.cget("text"))
        self.assertEqual(len(list(self.home.glob("*/table.json"))), 1)
        with patch(
            "tkinter.filedialog.askopenfilename",
            return_value=str(folder.parent / "campus.json"),
        ):
            self.launch(ui.PLAN)
            self.assertIn("3 selections", self.app.status.cget("text"))
            self.launch(ui.RESTORE)
            self.assertIn("17 selections", self.app.status.cget("text"))
        self.assertEqual(len(list(self.home.glob("*/archive.site.json"))), 2)
        self.open.assert_not_called()
        self.launch(ui.PAIR)
        saved = Path(self.value("review"))
        self.assertNotEqual(saved, folder)
        self.assertFalse(decode((saved / "archive.json").read_bytes())["identified"])
        self.assertEqual(
            self.value("digest"), sha((saved / "archive-receipt.json").read_bytes())
        )
        self.launch(ui.ONE)
        self.assertFalse(self.value("before"))
        single = Path(self.value("review"))
        self.assertIsNone(decode((single / "archive.json").read_bytes())["comparison"])
        self.app.edit_devices()
        self.assertFalse(
            any(self.value(k) for k in ("before", "source", "review", "digest"))
        )

    def test_cancel_or_bad_digest_never_opens_an_unverified_page(self):
        self.choose(ui.PAIR)
        self.app.start()
        self.assertFalse(self.app.busy)
        self.assertIn("required", self.app.status.cget("text"))
        self.launch(ui.DEMO)
        self.open.assert_called_once()
        self.assertTrue(self.value("source"))
        self.assertTrue(self.value("before"))
        self.open.reset_mock()
        self.app.values["archive_digest"].set("f" * 64)
        self.launch(ui.CHECK)
        self.open.assert_not_called()
        self.choose(ui.PLAN)
        with patch("tkinter.filedialog.askopenfilename", return_value=""):
            self.app.start()
        self.assertFalse(self.app.busy)
        self.assertIn("Cancelled", self.app.status.cget("text"))
        self.choose(ui.PAIR)
        self.app.start()
        self.app.cancel()
        self.finish()
        self.assertIn("Stopped", self.app.status.cget("text"))
        self.open.assert_not_called()
        with patch(
            "tkinter.filedialog.askopenfilename", return_value=self.value("source")
        ):
            self.app.pick("archive_source")
        self.assertFalse(self.value("digest"))
