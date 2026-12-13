"""End-to-end offline launcher checks for table-specific follow-up jobs."""

from pathlib import Path
from unittest.mock import patch

from relaymap import desktop, gap_review, site_jobs
from relaymap import gap_desktop as ui
from relaymap.engine import verify
from relaymap.inventory import read_json
from tests.test_batch_desktop import WindowBase
from tests.test_gap_plan import pin


class JobWindow(WindowBase):
    def select(self, mode):
        self.app.gap_kind.set(mode)
        self.app.select(desktop.GAPS)
        self.root.update()
        self.assertEqual(self.app.action.cget("text"), ui.ACTION[mode])

    def run_mode(self, mode):
        self.select(mode)
        self.app.start()
        self.finish()

    def read(self, key):
        return self.app.values[key].get()

    def test_whole_example_and_selected_table_verified_in_two_views(self):
        self.run_mode(ui.DEMO)
        prior = Path(self.read("gap_prior"))
        self.assertEqual(len(verify(prior)["devices"]), 6)
        self.assertEqual(pin(prior), self.read("gap_original"))
        self.open.assert_called_once_with(
            (prior.parent / "compared" / "report.html").as_uri()
        )
        self.run_mode(ui.CHECK)
        self.run_mode(ui.CHECK_PAIR)
        self.assertEqual(self.open.call_count, 3)
        with patch.object(ui, "choose", return_value=("floor-03/arp",)) as options:
            self.run_mode(ui.BUILD)
        self.assertEqual(len(options.call_args.args[1]), 2)
        self.assertEqual(self.open.call_count, 4)
        review = Path(self.read("gap_plan"))
        checked = gap_review.verify(review, prior, expected=self.read("gap_receipt"))
        self.assertEqual(checked["summary"]["planned_tables"], 2)
        self.assertEqual(checked["summary"]["outside_selection"], 1)
        self.assertFalse(self.read("gap_current"))
        self.app.values[desktop.RAW].set("previous-folder")
        self.run_mode(ui.LOAD)
        self.assertEqual(self.app.mode, desktop.RAW)
        self.assertFalse(self.read(desktop.RAW))
        self.assertEqual(self.open.call_count, 4)
        input_path = Path(self.read("inventory"))
        self.assertEqual(input_path, review / gap_review.JOB)
        site = site_jobs.read_job(input_path)
        self.assertEqual(site.digest, checked["job_sha256"])
        self.assertEqual([d.name for d in site.devices], ["core-01", "floor-03"])
        new = self.home / site.site
        self.assertFalse(new.exists())
        self.app.values[desktop.RAW].set(str(prior.parent / "updated"))
        self.app.start()
        self.finish()
        self.assertEqual(self.open.call_count, 5)
        self.assertEqual(verify(new)["site_job"], site.receipt())
        self.app.values["gap_new"].set(str(new))
        with patch(
            "tkinter.simpledialog.askstring", side_effect=[checked["sha256"], pin(new)]
        ) as asked:
            self.run_mode(ui.COMPARE)
        self.assertEqual(asked.call_count, 2)
        self.assertIn("1 of 1", self.app.status.cget("text"))
        self.run_mode(ui.CHECK_PAIR)
        self.assertEqual(self.open.call_count, 7)
        doc = read_json(Path(self.read("gap_view")) / "results.json")
        self.assertEqual(doc["summary"]["now_accepted"], 1)
        self.assertEqual(doc["summary"]["accepted_support"], 1)

    def test_cancel_and_changed_digest_never_open_a_collector(self):
        self.run_mode(ui.DEMO)
        initial = sorted(self.home.iterdir())
        self.app.values["inventory"].set("unrelated")
        with patch.object(ui, "choose", return_value=None):
            self.run_mode(ui.BUILD)
        self.assertIn("Cancelled", self.app.status.cget("text"))
        with patch("tkinter.simpledialog.askstring", return_value=""):
            self.run_mode(ui.COMPARE)
        self.assertIn("Cancelled", self.app.status.cget("text"))
        self.app.values["gap_receipt"].set("b" * 64)
        self.run_mode(ui.LOAD)
        self.assertEqual(self.app.mode, desktop.GAPS)
        self.assertEqual(self.read("inventory"), "unrelated")
        self.assertEqual(initial, sorted(self.home.iterdir()))
        self.assertEqual(self.open.call_count, 1)

    def test_all_fields_and_controls_fit_the_launcher(self):
        self.assertIn(desktop.GAPS, self.app.tabs)
        for item in ui.OPTIONS:
            self.select(item)
            shown = [w[0].cget("text") for w in self.app.fields if w[0].grid_info()]
            self.assertEqual(shown, [v[1] for v in ui.ENTRIES[item]])
            self.assertTrue(self.app.gap_picker.winfo_ismapped())
            self.assertLessEqual(
                self.app.action.winfo_rooty() + self.app.action.winfo_height(),
                self.root.winfo_rooty() + self.root.winfo_height(),
            )
        for key, value in ui.CLEARS.items():
            self.app.values[value].set("9" * 64)
            with patch.object(
                desktop.filedialog, "askdirectory", return_value=str(self.home)
            ):
                self.app.pick(key)
            self.assertEqual(self.read(value), "")
        self.app.select(desktop.DEMO)
        self.assertFalse(self.app.gap_picker.grid_info())

    def test_selector_starts_empty_and_preserves_only_the_selected_pairs(self):
        rows = [
            {
                "name": "Left",
                "dataset": "vlans",
                "role": "gap",
                "prior_error": "missing_capture",
                "prior_status": "failed",
            },
            {
                "name": "Right",
                "dataset": "arp",
                "role": "gap",
                "prior_error": "missing_capture",
                "prior_status": "failed",
            },
            {
                "name": "Last",
                "dataset": "arp",
                "role": "held",
                "prior_error": "not_observed",
                "prior_status": "skipped",
                "reasons": ["not_observed"],
            },
        ]

        def mock(dialog, parent, title):
            desktop.tk.Toplevel.__init__(dialog, parent)
            dialog.withdraw()
            frame = desktop.ttk.Frame(dialog)
            frame.pack()
            dialog.body(frame)
            dialog.buttonbox()
            self.assertFalse(dialog.validate())
            self.assertIn("Held", str(dialog.tree.item("2", "values")))
            dialog.tree.selection_set("0", "1")
            self.assertTrue(dialog.validate())
            dialog.apply()
            dialog.destroy()

        with patch.object(desktop.simpledialog.Dialog, "__init__", mock):
            self.assertEqual(ui.choose(self.root, rows), ("Left/vlans", "Right/arp"))
        self.open.assert_not_called()
