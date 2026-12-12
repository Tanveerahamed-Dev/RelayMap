"""Pinned XR simulator, explicit command order and desktop selection."""

import gc
import queue
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop
from relaymap.catalog import COMMANDS, command_for
from relaymap.engine import SSH, run, verify
from relaymap.inventory import Device, inventory
from relaymap.xr import observations
from tests.test_transport import LOCAL, LocalShell
from tests.test_xr import ASSETS, BLUE, FLEET, GOLD, HUB, PROFILE, RED, result, text

# Cisco's published XR ARP examples include this isolated prompt (docs/ios-xr.md).
PROMPT = b"RP/0/RP0/CPU0:router#"


class XRWire(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("tests.test_transport.PROMPT", PROMPT))
        self.out = self.base / "trial"

    def execute(self, device, replies):
        with LocalShell(replies) as server:
            path = self.base / "pins"
            server.write_pins(path)
            approved = replace(device, host=LOCAL, port=server.port)
            state = run(
                [approved], SSH(server.username, server.password, path, 7), self.out
            )
            self.assertEqual(server.auth_attempts, ["password"])
            self.assertEqual(server.commands, list(replies))
        with patch("socket.socket", side_effect=AssertionError("offline replay")):
            self.assertEqual(verify(self.out), state)
        return state

    def test_one_session_eight_reviewed_commands_two_named_tables_and_no_gold(self):
        device = FLEET[0]
        commands = {
            command_for(PROFILE, k): text(k) for k in device.datasets if k != GOLD
        }
        self.assertEqual(len(commands), 8)
        value = self.execute(device, commands)
        self.assertEqual(result(value, GOLD)["error"], "vrf_not_observed")
        self.assertEqual(result(value, RED)["backup_rows"], [2])
        self.assertEqual(result(value, BLUE)["backup_rows"], [])
        for item in value["devices"][0]["results"]:
            key = item["dataset"]
            if key != GOLD:
                self.assertEqual(item["status"], "ok")
                self.assertEqual(item["delivery"], "sent")
                self.assertEqual(
                    (self.out / "raw" / f"0-{key}.bin").read_bytes(), text(key)
                )
        self.assertEqual(observations(value)["counts"]["neighbors"], 8)

    def test_observed_name_alone_never_grants_another_command(self):
        for i, body in enumerate(
            (b"", text("vrfs") * 2, text("vrfs").replace(b"VRF red;", b"VRF RED;"))
        ):
            with self.subTest(case=i):
                self.base = self.base / f"case{i}"
                self.base.mkdir()
                self.out = self.base / "trial"
                planned = Device("loop", LOCAL, PROFILE, ("vrfs", RED))
                state = self.execute(planned, {COMMANDS[PROFILE]["vrfs"]: body})
                self.assertIn(
                    result(state, RED)["error"],
                    {
                        "vrf_inventory_unavailable",
                        "vrf_ambiguous",
                        "vrf_spelling_mismatch",
                    },
                )
                self.assertEqual(result(state, RED)["delivery"], "not_sent")

    def test_wrong_scope_stays_in_raw_only(self):
        dev = Device("test", LOCAL, PROFILE, ("vrfs", RED))
        saved = self.execute(
            dev,
            {
                command_for(PROFILE, "vrfs"): text("vrfs"),
                command_for(PROFILE, RED): text(BLUE),
            },
        )
        self.assertEqual(result(saved)["error"], "routing_scope_mismatch")
        self.assertEqual(result(saved)["rows"], [])
        self.assertNotIn("backup_rows", result(saved))
        self.assertEqual((self.out / "raw/0-routes.red.bin").read_bytes(), text(BLUE))

    def test_explicit_version_branch_uses_only_selected_fixed_tables(self):
        selected = ["ip_interfaces", "bgp_vrf_summary"]
        spec = {
            "name": "auto-xr",
            "platform": "auto",
            "host": LOCAL,
            "branches": {"cisco_ios": ["interfaces"], PROFILE: selected},
        }
        (device,) = inventory({"devices": [spec]})
        version = (
            ASSETS.parent / "identification/responses/metro-01/version.txt"
        ).read_bytes()
        replies = {
            COMMANDS[PROFILE]["version"]: version,
            **{command_for(PROFILE, k): text(k) for k in selected},
        }
        state = self.execute(device, replies)
        self.assertEqual(state["devices"][0]["platform"], PROFILE)
        self.assertEqual(state["devices"][0]["datasets"], ["version", *selected])
        self.assertTrue(
            all(r["status"] == "ok" for r in state["devices"][0]["results"])
        )
        with self.assertRaises(ValueError):
            inventory({"devices": [{**spec, "branches": {PROFILE: ["vrfs", RED]}}]})


class XRWorker(unittest.TestCase):
    def test_offline_worker_requires_no_review_or_socket(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        messages = queue.Queue()
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            desktop.worker(
                messages,
                threading.Event(),
                request=(desktop.XR_DEMO, False, "", str(base)),
            )
            self.assertEqual(messages.get_nowait()[0], "starting")
            key, (folder, parsed, requested) = messages.get_nowait()
            self.assertEqual((key, parsed, requested), ("verified", 15, 17))
            self.assertEqual(verify(folder)["devices"][0]["name"], HUB)
            self.assertTrue(messages.empty())

    @unittest.skipUnless(desktop.tk, "Tk unavailable")
    def test_routing_example_and_busy_state(self):
        root = desktop.tk.Tk()
        root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        app = desktop.Desktop(root)
        app.select(desktop.ROUTING_DEMO)
        self.assertTrue(app.xr_toggle.grid_info())
        app.xr_toggle.invoke()
        self.assertFalse(
            any(
                item.grid_info()
                for item in (app.routeros_toggle, app.vedge_toggle, app.account_toggle)
            )
        )
        self.assertEqual(app.action.cget("text"), "Run IOS XR demo")
        with patch.object(app, "launch") as invoke:
            app.start()
        self.assertEqual(invoke.call_args.kwargs["request"][0], desktop.XR_DEMO)
        self.assertEqual(app.xr_toggle.cget("state"), "disabled")
        app.finish("checked")
        self.assertEqual(app.xr_toggle.cget("state"), "normal")
        self.assertEqual(app.action.cget("text"), "Run IOS XR demo")
        app.xr_toggle.invoke()
        self.assertTrue(app.routeros_toggle.grid_info())
        self.assertTrue(app.vedge_toggle.grid_info())
        app.select(desktop.LIVE)
        self.assertFalse(app.xr_toggle.grid_info())
