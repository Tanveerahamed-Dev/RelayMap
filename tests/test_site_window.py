"""Exercise the native site wizard, independent approval and verified report launch."""

import gc
import queue
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop, site_dialog, site_jobs, sites
from relaymap.engine import verify
from tests.test_site_jobs import DEVICE, LAB, LIMITS, Offline


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class SiteWindow(Offline):
    def setUp(self):
        super().setUp()
        self.window = desktop.tk.Tk()
        self.window.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(self.window.destroy)
        self.app = desktop.Desktop(self.window)
        self.app.values["out"].set(str(self.root))
        self.app.values["inventory"].set(str(DEVICE))

    def select(self, view):
        self.app.comparison_kind.set(view)
        self.app.select(desktop.ANALYZE)
        self.assertEqual(self.app.action.cget("text"), desktop.SITE_ACTION[view])

    def start(self):
        with patch.object(self.app, "launch") as launch:
            self.app.start()
        self.assertTrue(self.app.comparison_picker.instate(["disabled"]))
        desktop.worker(self.app.events, self.app.stop, **launch.call_args.kwargs)
        return launch.call_args.kwargs["request"]

    def choose(self, named, interact):
        with (
            patch.object(
                desktop.simpledialog.Dialog, "wait_visibility", lambda *_: None
            ),
            patch.object(desktop.simpledialog.Dialog, "grab_set", lambda *_: None),
            patch.object(desktop.simpledialog.Dialog, "wait_window", interact),
        ):
            return site_dialog.choose(self.window, named=named)

    def test_site_rows_and_accounts_are_independent(self):
        def act(dialog, *_):
            dialog.withdraw()
            self.assertFalse(dialog.validate())
            dialog.name.set("../unsafe")
            dialog.source.set(str(DEVICE))
            self.assertFalse(dialog.add())
            dialog.name.set("Coast")
            dialog.limits.set(str(LIMITS))
            self.assertTrue(dialog.add())
            dialog.name.set("coast")
            dialog.source.set(str(DEVICE))
            self.assertFalse(dialog.add())
            dialog.name.set("South")
            dialog.mode.set("live")
            self.assertTrue(dialog.add())
            self.assertEqual(len(dialog.table.get_children()), 2)
            dialog.table.selection_set("1")
            dialog.remove()
            self.assertEqual(len(dialog.items), 1)
            dialog.workers.set("33")
            self.assertFalse(dialog.validate())
            dialog.workers.set("3")
            dialog.ok()

        settings = self.choose(False, act)
        self.assertEqual(
            settings,
            {
                "sites": (("Coast", "files", str(DEVICE)),),
                "limits": (("Coast", str(LIMITS)),),
                "workers": 3,
            },
        )

    def test_pending_named_snapshot_is_included_and_cancellation_is_safe(self):
        def act(dialog, *_):
            dialog.withdraw()
            dialog.name.set("Local")
            dialog.source.set(str(self.root))
            dialog.ok()

        self.assertEqual(
            self.choose(True, act), {"named": (("Local", str(self.root)),)}
        )
        self.select(desktop.SITES_NAMED)
        with (
            patch.object(site_dialog, "choose", return_value=None),
            patch.object(self.app, "launch") as launch,
        ):
            self.app.start()
        launch.assert_not_called()
        self.assertFalse(self.app.busy)

    def test_prepare_and_collect_in_a_new_site_folder_then_build_and_verify(self):
        app = self.app
        self.select(desktop.SITES_PLAN)
        config = {
            "sites": [("Coast", "files", str(DEVICE))],
            "limits": [("Coast", str(LIMITS))],
            "workers": 3,
        }
        with patch.object(site_dialog, "choose", return_value=config):
            req = self.start()
        self.assertEqual(req[0], desktop.SITES_PLAN)
        with (
            patch.object(site_dialog, "receipts") as show,
            patch.object(desktop.webbrowser, "open_new_tab") as browse,
        ):
            app.poll()
        browse.assert_not_called()
        report = show.call_args.args[2]
        directory = Path(app.values["site_plan"].get())
        self.assertTrue(directory.is_dir())
        displayed = site_dialog.receipts(self.window, directory, report)
        displayed.withdraw()
        self.assertTrue(displayed.winfo_exists())
        displayed.destroy()
        job = directory / "jobs/Coast.site.json"
        output = self.root / "return"
        output.mkdir()
        app.values["inventory"].set(str(job))
        app.values[desktop.RAW].set(str(LAB / "before"))
        app.values["out"].set(str(output))
        app.select(desktop.RAW)
        self.start()
        with patch.object(
            desktop.webbrowser, "open_new_tab", return_value=True
        ) as open_page:
            app.poll()
        self.assertTrue(open_page.call_args.args[0].endswith("/Coast/report.html"))
        original = verify(output / "Coast")
        self.assertEqual(original["site_job"]["sha256"], report["jobs"][0]["sha256"])
        self.assertEqual(original["settings"]["workers"], 3)
        with self.assertRaises(FileExistsError):
            desktop.prepare(desktop.RAW, job, LAB / "before", output)
        self.select(desktop.SITES_BUILD)
        app.values["out"].set(str(self.root))
        app.values["site_returns"].set(str(output))
        self.start()
        with patch.object(
            desktop.webbrowser, "open_new_tab", return_value=True
        ) as open_page:
            app.poll()
        open_page.assert_called_once()
        self.assertIn("1/1 site reports", app.status.cget("text"))
        self.select(desktop.SITES_NAMED)
        with patch.object(
            site_dialog, "choose", return_value={"named": [("Coast", output / "Coast")]}
        ):
            self.start()
        with patch.object(
            desktop.webbrowser, "open_new_tab", return_value=True
        ) as opened:
            app.poll()
        opened.assert_called_once()
        self.assertIn("1/1 site reports", app.status.cget("text"))

    def test_demo_and_modified_report_reopen(self):
        app = self.app
        self.select(desktop.SITES_DEMO)
        self.start()
        with patch.object(
            desktop.webbrowser, "open_new_tab", return_value=True
        ) as show:
            app.poll()
        show.assert_called_once()
        self.assertIn("2/3 site reports", app.status.cget("text"))
        (folder,) = self.root.iterdir()
        self.assertEqual(sites.verify_sites(folder)["summary"]["addresses"], 1)
        events = queue.Queue()
        desktop.worker(events, threading.Event(), existing=folder)
        self.assertEqual(events.get_nowait()[0], "site_ready")
        (folder / "reports" / "2.html").write_bytes(b"modified")
        desktop.worker(events, threading.Event(), existing=folder)
        self.assertEqual(events.get_nowait()[0], "error")

    def test_missing_or_wrong_manifest_hash_never_opens_credentials(self):
        site_jobs.prepare(self.root / "plan", [("West", "live", DEVICE)])
        job = self.root / "plan/jobs/West.site.json"
        pins = self.root / "pins"
        pins.write_text("# No actual connections", encoding="ascii")
        plan = desktop.prepare(desktop.LIVE, job, pins, self.root)
        self.assertIn(plan.job.digest, desktop.preview(plan))
        with self.assertRaisesRegex(ValueError, "source method"):
            desktop.prepare(desktop.RAW, job, LAB / "before", self.root)
        for value in [None, "0" * 64]:
            with (
                patch.object(desktop.simpledialog, "askstring", return_value=value),
                patch.object(
                    desktop.simpledialog.Dialog,
                    "__init__",
                    side_effect=AssertionError("no password dialog"),
                ),
            ):
                self.assertIsNone(desktop.approve(self.window, plan))
