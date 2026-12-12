"""Exercise the operator workflow with no visible windows, network or browser."""

import base64
import gc
import hashlib
import os
import queue
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from relaymap import desktop

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples" / "demo"


class OperatorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        self.pins = self.out / "known_hosts"
        self.pins.write_text("# simulated file\n", encoding="utf-8")
        self.live = (desktop.LIVE, DEMO / "inventory.json", self.pins, self.out)
        self.demo = (desktop.DEMO, "", "", self.out)
        self.stop = threading.Event()
        self.enterContext(patch("socket.socket", side_effect=AssertionError("network")))
        self.browser = self.enterContext(patch.object(desktop.webbrowser, "open_new_tab", return_value=True))

    def events(self, **job):
        events = queue.Queue()
        desktop.worker(events, self.stop, **job)
        result = []
        while not events.empty():
            result.append(events.get_nowait())
        self.assertTrue(result)
        return result

    def test_demo_explicit_files_and_verified_report(self):
        with patch.object(sys, "_MEIPASS", str(ROOT), create=True):
            demo = self.events(request=self.demo)
        self.assertEqual([v for k, v in demo if k == "progress"], [(n, 4) for n in range(1, 5)])
        self.assertEqual(demo[-1][0], "verified")
        folder, parsed, total = demo[-1][1]
        self.assertEqual((parsed, total), (19, 20))
        self.assertEqual(folder.parent, self.out)
        self.assertEqual(self.events(existing=folder)[-1], demo[-1])
        raw = self.events(request=(desktop.RAW, DEMO / "inventory.json", DEMO / "responses", self.out))
        self.assertNotEqual(raw[-1][1][0], folder)
        self.assertEqual(raw[-1][1][1:], (19, 20))
        (folder / "report.html").write_text("modified", encoding="utf-8")
        self.assertEqual(self.events(existing=folder)[-1][0], "error")
        self.browser.assert_not_called()

    def test_wireless_demo_uses_the_normal_verifier(self):
        run=self.events(request=(desktop.WIRELESS_DEMO, True, "", self.out))
        self.assertEqual(run[-1][0],"verified")
        folder,parsed,total=run[-1][1]
        self.assertEqual((parsed,total),(24,24))
        self.assertEqual(self.events(existing=folder)[-1],run[-1])
        self.browser.assert_not_called()

    @unittest.skipIf(desktop.tk is None, "optional desktop requires Tk")
    def test_wireless_variant_is_offline_and_exclusive(self):
        root = desktop.tk.Tk()
        root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        app=desktop.Desktop(root)
        app.values["out"].set(str(self.out))
        self.assertFalse(app.wireless_example.get())
        app.wireless_toggle.invoke()
        self.assertEqual(app.headline.cget("text"),desktop.WIRELESS_DEMO)
        app.select(desktop.LIVE)
        self.assertFalse(app.wireless_toggle.grid_info())
        app.select(desktop.DEMO)
        with patch.object(app,"launch") as launch:
            app.start()
            self.assertEqual(launch.call_args.kwargs["request"],(desktop.WIRELESS_DEMO,True,"",str(self.out)))
        self.assertEqual(app.wireless_toggle.cget("state"),"disabled")
        self.browser.assert_not_called()

    def test_wheel_demo_validates_installer_hardlinks_and_rejects_changed_bytes(self):
        # Simulate an installed wheel. The fixture bytes can be shared with the
        # installer cache, but files passed to the ordinary importer cannot be.
        entries = []
        for source in DEMO.rglob("*"):
            if source.suffix not in {".json", ".txt"}:
                continue
            name = "relaymap_examples/" + source.relative_to(DEMO).as_posix()
            dest = self.out / name
            dest.parent.mkdir(exist_ok=True, parents=True)
            dest.write_bytes(source.read_bytes())
            os.link(dest, dest.with_suffix(".cached"))
            checksum = base64.urlsafe_b64encode(hashlib.sha256(dest.read_bytes()).digest()).decode().rstrip("=")
            entries.append(SimpleNamespace(size=dest.stat().st_size, locate=lambda f=dest: f,
                                           as_posix=lambda n=name: n,
                                           hash=SimpleNamespace(mode="sha256", value=checksum)))
        with (
            patch.object(desktop, "_source_demo", return_value=self.out / "absent"),
            patch.object(desktop, "files", return_value=entries),
        ):
            demo = self.events(request=self.demo)
            self.assertEqual(demo[-1][0], "verified")
            self.assertEqual(demo[-1][1][1:], (19, 20))
            entries[-1].hash.value = "changed"
            self.assertEqual(self.events(request=self.demo)[-1][0], "error")

    def test_ssh_never_starts_from_initial_request_or_missing_approval(self):
        with patch.object(desktop, "SSH") as ssh, patch.object(desktop, "run") as run:
            event, plan = self.events(request=self.live)[-1]
            self.assertEqual(event, "review")
            preview = desktop.preview(plan)
            for device in plan.devices:
                self.assertIn(device.host, preview)
                self.assertIn(device.platform, preview)
                self.assertIn(f"port {device.port}", preview)
                for command in device.commands.values():
                    self.assertIn(command, preview)
            self.assertFalse(plan.output.exists())
            self.assertEqual(self.events(plan=plan)[-1][0], "error")
            self.pins.write_text("# changed\n", encoding="utf-8")
            self.assertEqual(self.events(plan=plan, credentials=("sim", "private"))[-1][0], "error")
            ssh.assert_not_called()
            run.assert_not_called()

    def test_only_reviewed_devices_used_and_no_auth_in_events_or_output(self):
        config = self.out / "inventory.json"
        config.write_bytes((DEMO / "inventory.json").read_bytes())
        plan = desktop.prepare(desktop.LIVE, config, self.pins, self.out)
        config.write_text("{}", encoding="utf-8")
        credentials = ("simulator", "simulation-password-only")
        with patch.object(desktop, "SSH", return_value=desktop.Files(DEMO / "responses")) as ssh:
            events = self.events(plan=plan, credentials=credentials)
            self.assertEqual(plan.ssh_policy.record(),{"total_ms":20000,"quiet_ms":500,"idle_ms":None})
            ssh.assert_called_once_with(*credentials, self.pins, 20,ssh_policy=plan.ssh_policy)
        self.assertEqual(events[-1][0], "verified")
        self.assertNotIn(credentials[1], repr(events))
        for file in plan.output.rglob("*"):
            if file.is_file():
                self.assertNotIn(credentials[1].encode(), file.read_bytes())

    def test_toolkit_mode_preserved_and_errors_safe(self):
        request = (desktop.TOOLKIT, DEMO / "inventory.json", DEMO / "responses", self.out)
        with patch.object(desktop, "run", side_effect=ValueError("private error")) as run:
            events = self.events(request=request)
            self.assertTrue(run.call_args.args[1].toolkit)
            self.assertIs(run.call_args.kwargs["stop"], self.stop)
            self.assertEqual(events[-1][0], "error")
            self.assertNotIn("private", repr(events))
        self.stop.set()
        with patch.object(desktop, "run") as run:
            self.assertEqual(self.events(request=self.demo)[-1][0], "error")
            run.assert_not_called()
        with self.assertRaises(ValueError):
            desktop.prepare(desktop.RAW, "", "", self.out)

    @unittest.skipIf(desktop.tk is None, "optional desktop requires Tk")
    def test_withdrawn_ssh_dialog_masks_and_clears_password(self):
        root = desktop.tk.Tk()
        root.withdraw()
        # Collect cycles from this temporary Tk interpreter on the creating thread.
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        plan = desktop.prepare(*self.live)

        def hidden(dialog, parent, title):
            desktop.tk.Toplevel.__init__(dialog, parent)
            dialog.withdraw()
            body = desktop.ttk.Frame(dialog)
            body.pack()
            dialog.body(body)
            dialog.buttonbox()
            self.assertEqual(dialog.state(), "withdrawn")
            self.assertFalse(dialog.validate())
            self.assertEqual(dialog.secret.cget("show"), "*")
            dialog.user.insert(0, "synthetic")
            dialog.secret.insert(0, "simulation-only")
            self.assertTrue(dialog.validate())
            dialog.apply()
            self.assertEqual(dialog.secret.get(), "")
            dialog.destroy()

        with patch.object(desktop.simpledialog.Dialog, "__init__", hidden):
            self.assertEqual(desktop.approve(root, plan), ("synthetic", "simulation-only"))
        self.browser.assert_not_called()

    @unittest.skipIf(desktop.tk is None, "optional desktop requires Tk")
    def test_withdrawn_window_async_approval_and_report_gate(self):
        root = desktop.tk.Tk()
        root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        app = desktop.Desktop(root)

        def finish():
            deadline = time.monotonic() + 12
            while app.busy and time.monotonic() < deadline:
                root.update()
                time.sleep(0.01)
            self.assertFalse(app.busy)
            self.assertEqual(root.state(), "withdrawn")

        self.assertEqual(app.mode, desktop.DEMO)
        app.values["out"].set(str(self.out))
        self.browser.assert_not_called()
        app.start()
        finish()
        report = next(self.out.glob("RelayMap-*/report.html"))
        self.browser.assert_called_once_with(report.as_uri())
        self.assertIn("19/20", app.status.cget("text"))
        self.browser.reset_mock()
        report.write_bytes(b"changed")
        app.start(existing=report.parent)
        finish()
        self.browser.assert_not_called()
        app.select(desktop.LIVE)
        app.values["inventory"].set(str(self.live[1]))
        app.values[desktop.LIVE].set(str(self.pins))
        with patch.object(desktop, "approve", return_value=None) as review, patch.object(desktop, "SSH") as ssh:
            app.start()
            finish()
            review.assert_called_once()
            ssh.assert_not_called()
        self.browser.assert_not_called()
