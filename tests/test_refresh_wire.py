"""Two-run selective refresh over local encrypted sessions, plus the native chooser."""

import gc
import io
import json
import queue
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop
from relaymap.accounts import Login
from relaymap.cli import main
from relaymap.connections import connections
from relaymap.editor import save_inventory
from relaymap.engine import BoundNetwork, Files, run, verify
from relaymap.inventory import Device
from relaymap.refresh import assert_lineage
from relaymap.refresh_dialog import choose_devices, review
from relaymap.workspace import verify_lab
from tests.test_account_wire import CMD, HOST1, HOST2, SECRET, USER1, USER2
from tests.test_catalog import NX
from tests.test_transport import LocalShell
from tests.test_vendor_api import PASSWORD, USER, encoded, loopback, make_cert, nx_reply


class RepeatShell(LocalShell):
    def _serve(self):
        super()._serve()
        if not self.error and not self.done.is_set():
            self.shell.clear()
            super()._serve()


class RefreshWireTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.base = self.root / "base"
        self.out = self.root / "out"
        self.pins = self.root / "pins"
        self.spec = self.root / "devices.json"

    def test_cli_contacts_only_the_selected_ssh_device_and_prompts_for_one_group(self):
        first = LocalShell({CMD: NX})
        first.username = USER1
        first.listener.settimeout(20)
        first.write_pins(self.pins)
        shared = self.pins.read_bytes()
        with patch("tests.test_transport.LOCAL", HOST2):
            second = RepeatShell({CMD: NX})
            second.listener.settimeout(20)
            second.username = USER2
            second.password = SECRET
            second.write_pins(self.root / "selected.pins")
        self.pins.write_bytes(shared + (self.root / "selected.pins").read_bytes())
        devices = [
            Device(
                "one", HOST1, "cisco_nxos", ("version",), first.port, account="Campus"
            ),
            Device(
                "two", HOST2, "cisco_nxos", ("version",), second.port, account="Branch"
            ),
        ]
        save_inventory([d.record() for d in devices], self.spec)
        with first, second:
            logins = {
                "Campus": Login(USER1, first.password),
                "Branch": Login(USER2, SECRET),
            }
            baseline = run(
                devices, BoundNetwork(devices, logins, self.pins, 6), self.base
            )
            args = [
                str(self.spec),
                "--refresh-from",
                str(self.base),
                "--select",
                "two",
                "--known-hosts",
                str(self.root / "selected.pins"),
            ]
            with redirect_stdout(io.StringIO()) as stream:
                self.assertEqual(main(["preflight", *args]), 0)
            state = json.loads(stream.getvalue())
            self.assertEqual(
                [r["local_trust"] for r in state["devices"]],
                ["retained", "trust_entry_present"],
            )
            self.assertEqual(
                state["accounts"],
                [{"account": "Branch", "auth_method": "password", "targets": 1}],
            )
            with (
                patch("builtins.input", side_effect=[USER2]) as names,
                patch("getpass.getpass", side_effect=[SECRET]) as passwords,
                redirect_stdout(io.StringIO()) as stream,
                redirect_stderr(io.StringIO()) as prompts,
            ):
                result = main(["collect", *args, "--out", str(self.out)])
            self.assertEqual(result, 2, prompts.getvalue())
            names.assert_called_once()
            passwords.assert_called_once()
            self.assertNotIn("Campus", prompts.getvalue())
            self.assertEqual(first.commands, [CMD])
            self.assertEqual(first.auth_attempts, ["password"])
            self.assertEqual(second.commands, [CMD, CMD])
            self.assertEqual(second.auth_attempts, ["password", "password"])
        output = verify(self.out)
        self.assertEqual(assert_lineage(baseline, output)["retained_verified"], 1)
        connections_ = connections(output)
        self.assertEqual(
            (connections_["attempted"], connections_["authenticated"]), (1, 1)
        )
        self.assertEqual(connections_["accounts"][0]["retained"], 1)
        self.assertEqual(connections_["accounts"][0]["attempted"], 0)
        self.assertIn("mixed_times", json.loads(stream.getvalue()))

    def test_failed_live_https_refresh_drops_previous_success_for_selected_device(self):
        tls, ca = make_cert(self.root)
        calls = []

        def respond(packet):
            calls.append(packet)
            if len(calls) > 1:
                return 403, "text/json", b"access denied simulation"
            return 200, "text/json", encoded(nx_reply(NX.decode(), CMD))

        with patch("tests.test_transport.LOCAL", HOST2):
            shell = LocalShell({CMD: NX})
            shell.listener.settimeout(20)
            shell.write_pins(self.pins)
        with shell, loopback(tls, respond) as (port, requests):
            devices = [
                Device(
                    "local",
                    HOST2,
                    "cisco_nxos",
                    ("version",),
                    shell.port,
                    account="CLI",
                ),
                Device(
                    "service",
                    HOST1,
                    "cisco_nxos",
                    ("version",),
                    port,
                    transport="nxapi",
                    account="API",
                ),
            ]
            save_inventory([d.record() for d in devices], self.spec)
            logins = {
                "CLI": Login(shell.username, shell.password),
                "API": Login(USER, PASSWORD),
            }
            baseline = run(
                devices,
                BoundNetwork(devices, logins, self.pins, 6, ca_file=ca),
                self.base,
            )
            self.assertEqual(baseline["devices"][1]["status"], "complete")
            selected = review(self.base, devices, "network").choose(["service"])
            # SSH is wholly retained. Neither a fresh SSH credential nor its old
            # trust file should be required for this active HTTPS-only selection.
            plan = desktop.prepare(
                desktop.LIVE, self.spec, "", self.root, ca_file=ca, selection=selected
            )
            self.assertIsNone(plan.source)
            self.assertEqual(plan.retained, (0,))
            events = queue.Queue()
            desktop.worker(
                events,
                threading.Event(),
                plan=plan,
                credentials={"API": Login(USER, PASSWORD)},
            )
            self.assertEqual(list(events.queue)[-1][0], "verified")
            self.assertEqual(list(events.queue)[-2], ("refresh_summary", (1, 1, 1)))
            self.assertEqual(shell.commands, [CMD])
            self.assertEqual(len(requests), 2)
        snap = verify(plan.output)
        self.assertEqual(snap["devices"][0], baseline["devices"][0])
        result = snap["devices"][1]["results"][0]
        self.assertEqual(
            (result["error"], result["rows"], result["sha256"]),
            ("api_access_denied", [], None),
        )
        self.assertFalse((plan.output / "raw" / "1-version.bin").exists())
        self.assertFalse((plan.output / "raw" / "1-version.json").exists())
        self.assertEqual(assert_lineage(baseline, snap)["retained_verified"], 1)


class RefreshPickerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.spec = (
            Path(__file__).resolve().parents[1] / "examples" / "lab" / "inventory.json"
        )
        self.responses = self.spec.parent / "after"
        self.devices = desktop.read_inventory(self.spec)
        self.base = self.root / "baseline"
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("must remain offline"))
        )
        run(self.devices, Files(self.spec.parent / "before"), self.base)
        self.details = review(self.base, self.devices, "files")

    def hidden_root(self):
        root = desktop.tk.Tk()
        root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        return root

    def test_review_has_validated_summary_only_and_detects_parent_drift(self):
        channel = queue.Queue()
        desktop.worker(
            channel,
            threading.Event(),
            request=(desktop.REVIEW_REFRESH, desktop.RAW, self.spec, self.base),
        )
        self.assertEqual(list(channel.queue), [("refresh_review", self.details)])
        self.assertNotIn("rows", repr(self.details))
        selection = self.details.choose(["core-01", "border-01"])
        request = (
            desktop.RAW,
            self.spec,
            self.responses,
            self.root,
            None,
            None,
            selection,
        )
        plan = desktop.prepare(*request)
        self.assertEqual(plan.retained, (2, 3, 4, 5))
        self.assertIn("2 selected", desktop.preview(plan))
        self.assertIn("Retain previous transaction", desktop.preview(plan))
        with self.assertRaises(ValueError):
            desktop.prepare(*request[:5], self.base, selection)
        (self.base / "report.html").write_text("modified")
        with self.assertRaisesRegex(ValueError, "report differs"):
            desktop.prepare(*request)
        self.assertFalse(plan.output.exists())

    @unittest.skipUnless(desktop.tk, "Tk unavailable")
    def test_native_picker_rejects_non_seed_only_without_permission(self):
        root = self.hidden_root()

        def hidden(dialog, parent, title):
            desktop.tk.Toplevel.__init__(dialog, parent)
            dialog.withdraw()
            frame = desktop.ttk.Frame(dialog)
            frame.pack()
            dialog.body(frame)
            dialog.buttonbox()
            self.assertFalse(dialog.validate())
            dialog.search.insert(0, "border")
            dialog.matching()
            self.assertEqual(dialog.table.selection(), ("1",))
            self.assertFalse(dialog.validate())
            dialog.allow.set(True)
            self.assertTrue(dialog.validate())
            dialog.apply()
            dialog.destroy()

        with patch("tkinter.simpledialog.Dialog.__init__", hidden):
            selected = choose_devices(root, self.details)
        self.assertEqual(selected.names, ("border-01",))
        self.assertTrue(selected.allow_retained)
        self.assertEqual(selected.expected, self.details.expected)

    @unittest.skipUnless(desktop.tk, "Tk unavailable")
    def test_operator_selects_then_imports_and_opens_only_after_verification(self):
        root = self.hidden_root()
        app = desktop.Desktop(root)
        app.select(desktop.RAW)
        app.values["inventory"].set(str(self.spec))
        app.values[desktop.RAW].set(str(self.responses))
        app.values["out"].set(str(self.root))

        def wait():
            end = time.monotonic() + 40
            while app.busy and time.monotonic() < end:
                root.update()
                time.sleep(0.01)
            self.assertFalse(app.busy)
            self.assertEqual(root.state(), "withdrawn")

        with (
            patch.object(
                desktop.filedialog, "askdirectory", return_value=str(self.base)
            ),
            patch.object(
                desktop,
                "choose_devices",
                return_value=self.details.choose(["core-01", "border-01"]),
            ),
            patch.object(
                desktop.webbrowser, "open_new_tab", return_value=True
            ) as browser,
        ):
            app.choose_refresh()
            wait()
            browser.assert_not_called()
            self.assertIn("2 of 6", app.tip.cget("text"))
            app.start()
            wait()
            self.assertIn("2 selected", app.status.cget("text"))
            self.assertEqual(
                verify(app.running_path)["refresh"]["selected"],
                ["core-01", "border-01"],
            )
            browser.assert_called_once()
            app.choose_refresh()
            self.assertNotIn(desktop.RAW, app.selections)
            app.select(desktop.LAB)
            app.partial_lab.set(True)
            app.start()
            wait()
            self.assertEqual(browser.call_count, 2)
            labs = [p.parent for p in self.root.glob("*/workspace.json")]
            self.assertEqual(len(labs), 1)
            self.assertEqual(verify_lab(labs[0])["lineage"]["retained_verified"], 4)
