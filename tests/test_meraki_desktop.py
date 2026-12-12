"""Exercise the actual launcher worker and a withdrawn token dialog without network I/O."""

import gc
import json
import queue
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop
from relaymap.engine import verify
from relaymap.meraki_contract import DEVICES, HOST, PATHS, PORTS, STACKS
from relaymap.meraki_editor import draft, edit_scope, save_scope
from relaymap.meraki_input import Responses
from relaymap.meraki_network import STACK_ROUTES
from tests.test_meraki_contract import DEMO


class DashboardDesktopTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.scope = self.folder / "scope.json"
        self.spec = json.loads((DEMO / "scope.json").read_bytes())
        self.spec["organizationId"] = "LOCAL-SIMULATION"
        self.scope.write_text(json.dumps(self.spec), encoding="utf8")
        self.live = (desktop.MERAKI_LIVE, self.scope, "", self.folder)
        self.demo = (desktop.MERAKI_DEMO, "", "", self.folder)
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("no remote access"))
        )
        self.browser = self.enterContext(
            patch.object(desktop.webbrowser, "open_new_tab", return_value=True)
        )

    def events(self, **job):
        channel = queue.Queue()
        desktop.worker(channel, threading.Event(), **job)
        results = []
        while not channel.empty():
            results.append(channel.get_nowait())
        self.assertTrue(results)
        return results

    def test_offline_demo_and_import_and_existing_snapshot(self):
        demo = self.events(request=self.demo)
        self.assertEqual(demo[-1][0], "verified")
        self.assertEqual(demo[-2], ("dashboard_summary", (18, 3, None, True)))
        self.assertEqual(demo[-1][1][1:], (20, 22))
        folder = demo[-1][1][0]
        self.assertEqual(self.events(existing=folder)[-2:], demo[-2:])
        imported = self.events(
            request=(desktop.MERAKI_FILES, self.scope, DEMO / "responses", self.folder)
        )
        self.assertEqual(imported[-1][0], "verified")
        self.assertEqual(imported[-2], demo[-2])
        self.assertNotEqual(imported[-1][1][0], folder)
        self.assertEqual(
            [v[0] for k, v in imported if k == "dashboard_progress"], list(range(1, 19))
        )
        self.browser.assert_not_called()

    def test_network_variant_and_extension_plan_are_explicit(self):
        messages = self.events(request=(*self.demo, True))
        event, (folder, ok, requested) = messages[-1]
        self.assertEqual((event, ok, requested), ("verified", 33, 33))
        self.assertEqual(messages[-2], ("dashboard_summary", (28, 0, None, False)))
        self.assertEqual(len(verify(folder)["controller"]["shared"]), 6)
        self.assertEqual(self.events(existing=folder)[-1], messages[-1])
        self.browser.assert_not_called()

    def test_live_plan_is_frozen_reviewed_only_and_demo_scope_blocked_before_prompt(
        self,
    ):
        with patch.object(
            desktop, "Dashboard", return_value=Responses(DEMO / "responses")
        ) as source:
            self.assertEqual(
                self.events(
                    request=(desktop.MERAKI_LIVE, DEMO / "scope.json", "", self.folder)
                )[-1][0],
                "error",
            )
            event, plan = self.events(request=self.live)[-1]
            self.assertEqual(event, "review")
            self.assertFalse(plan.output.exists())
            review = desktop.preview(plan)
            self.assertIn(HOST, review)
            for value in [
                self.spec["organizationId"],
                *self.spec["networkIds"],
                *self.spec["operations"],
            ]:
                self.assertIn(value, review)
            for omitted in set(PATHS) - set(self.spec["operations"]):
                self.assertNotIn(omitted, review)
            self.scope.write_text(
                json.dumps({**self.spec, "operations": list(PATHS)}), encoding="utf-8"
            )
            _, full = self.events(request=self.live)[-1]
            complete = desktop.preview(full)
            for value in PATHS:
                self.assertIn(value, complete)
            self.assertEqual(desktop.preview(plan), review)
            source.assert_not_called()
            self.scope.write_bytes(b"{}")
            self.assertEqual(self.events(plan=plan)[-1][0], "error")
            source.assert_not_called()
            creds = ("example-only-non-secret",)
            events = self.events(plan=plan, credentials=creds)
            source.assert_called_once_with(*creds)
            self.assertEqual(events[-1][0], "verified")
            self.assertNotIn(creds[0], repr(events))
            self.assertEqual(verify(plan.output)["scope"], self.spec)
            self.browser.assert_not_called()

    def test_scope_draft_round_trip_and_no_overwrite(self):
        original = self.scope.read_bytes()
        spec = draft(" ORG ", "NETWORK-A\nNETWORK-B, NETWORK-C", [PORTS, DEVICES])
        self.assertEqual(spec.networks, ("NETWORK-A", "NETWORK-B", "NETWORK-C"))
        self.assertEqual(spec.operations, (DEVICES, PORTS))
        self.assertEqual(
            spec,
            desktop.prepare_controller(
                desktop.MERAKI_LIVE,
                save_scope(spec, self.folder / "new.json"),
                "",
                self.folder,
            ).scope,
        )
        with self.assertRaises(FileExistsError):
            save_scope(spec, self.scope)
        self.assertEqual(original, self.scope.read_bytes())
        for invalid in ("", "A,A", "A,a", "../A", "N*"):
            with self.assertRaises(ValueError):
                draft("ORG", invalid, [DEVICES])

    @unittest.skipUnless(desktop.tk, "Tk unavailable")
    def test_hidden_scope_dialog_starts_with_only_inventory_and_saves_explicit_choices(
        self,
    ):
        root = desktop.tk.Tk()
        root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        path = self.folder / "approval.json"

        def hidden(dialog, parent, title):
            desktop.tk.Toplevel.__init__(dialog, parent)
            dialog.withdraw()
            widgets = desktop.ttk.Frame(dialog)
            widgets.pack()
            dialog.body(widgets)
            dialog.buttonbox()
            self.assertEqual(
                [n for n, v in dialog.chosen.items() if v.get()], [DEVICES]
            )
            self.assertFalse(dialog.validate())
            dialog.organization.insert(0, "ORG")
            dialog.networks.insert("1.0", "NETWORK-A\nNETWORK-B")
            dialog.chosen[STACK_ROUTES].set(True)
            self.assertFalse(dialog.validate())
            self.assertFalse(dialog.chosen[STACKS].get())
            self.assertIn("Switch stacks", dialog.error.cget("text"))
            dialog.chosen[STACK_ROUTES].set(False)
            dialog.chosen[PORTS].set(True)
            self.assertTrue(dialog.validate())
            dialog.apply()
            dialog.destroy()

        with (
            patch.object(desktop.simpledialog.Dialog, "__init__", hidden),
            patch.object(
                desktop.filedialog, "asksaveasfilename", return_value=str(path)
            ),
        ):
            self.assertEqual(edit_scope(root), path)
        saved = json.loads(path.read_bytes())
        self.assertEqual(
            saved,
            {
                "networkIds": ["NETWORK-A", "NETWORK-B"],
                "operations": [DEVICES, PORTS],
                "organizationId": "ORG",
            },
        )
        self.browser.assert_not_called()

    @unittest.skipUnless(desktop.tk, "Tk unavailable")
    def test_hidden_review_has_single_masked_credential_field(self):
        root = desktop.tk.Tk()
        root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        plan = desktop.prepare_controller(*self.live)

        def hidden(dialog, parent, title):
            desktop.tk.Toplevel.__init__(dialog, parent)
            dialog.withdraw()
            widgets = desktop.ttk.Frame(dialog)
            widgets.pack()
            self.assertIs(dialog.body(widgets), dialog.secret)
            dialog.buttonbox()
            self.assertFalse(dialog.validate())
            self.assertEqual(dialog.secret.cget("show"), "*")
            self.assertIsNone(dialog.user)
            dialog.secret.insert(0, "example-only")
            self.assertTrue(dialog.validate())
            dialog.apply()
            self.assertEqual(dialog.secret.get(), "")
            dialog.destroy()

        with patch.object(desktop.simpledialog.Dialog, "__init__", hidden):
            self.assertEqual(desktop.approve(root, plan), ("example-only",))

    @unittest.skipUnless(desktop.tk, "Tk unavailable")
    def test_launcher_selects_separate_dashboard_inputs_and_runs_offline_demo(self):
        root = desktop.tk.Tk()
        root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        app = desktop.Desktop(root)
        app.values["out"].set(str(self.folder))
        for mode, visible in (
            (desktop.MERAKI_LIVE, 2),
            (desktop.MERAKI_FILES, 3),
            (desktop.MERAKI_DEMO, 1),
        ):
            app.select(mode)
            self.assertEqual(sum(bool(w[0].grid_info()) for w in app.fields), visible)
        app.start()
        deadline = time.monotonic() + 30
        while app.busy and time.monotonic() < deadline:
            root.update()
            time.sleep(0.01)
        self.assertFalse(app.busy)
        self.assertEqual(root.state(), "withdrawn")
        self.assertIn("18 requests", app.status.cget("text"))
        self.assertIn("3 review items", app.status.cget("text"))
        self.assertIn("Partial coverage", app.status.cget("text"))
        self.browser.assert_called_once()
