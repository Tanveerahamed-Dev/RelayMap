"""Approved device selections only, using temporary SSH and HTTPS loopback peers."""

import gc
import queue
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import activity, desktop, forwarding
from relaymap import forwarding_tables as fw
from relaymap.catalog import COMMANDS
from relaymap.engine import SSH, Network, run, verify
from relaymap.inventory import inventory
from relaymap.transport import TransportError
from relaymap.vendor_api import request_body
from tests.test_campus_access import EDGE as IOS_PEER
from tests.test_campus_access import raw as old_input
from tests.test_forwarding import BRANCH, DIFFERENT, DISCARD, EDGE, NEXUS, TARGET, raw
from tests.test_route_limits_wire import nx_answer
from tests.test_transport import LOCAL, LocalShell
from tests.test_vendor_api import PASSWORD, USER, loopback, make_cert


class ForwardingWire(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def capture(self, device, bodies, label):
        folder = self.root / label
        board = activity.Board()
        with LocalShell(bodies) as shell:
            pins = self.root / (label + ".pins")
            shell.write_pins(pins)
            chosen = replace(device, host=LOCAL, port=shell.port)
            snap = activity.run_with(
                board,
                run,
                [chosen],
                SSH(shell.username, shell.password, pins, 9),
                folder,
            )
            self.assertEqual(shell.commands, list(bodies))
            self.assertEqual(shell.auth_attempts, ["password"])
        self.assertFalse(board.degraded)
        self.assertEqual(snap, verify(folder))
        outputs = snap["devices"][0]["results"]
        self.assertEqual(
            [r["command"] for r in outputs if r["delivery"] == "sent"], list(bodies)
        )
        for r in outputs:
            if r["sha256"]:
                self.assertEqual(
                    (folder / "raw" / ("0-" + r["dataset"] + ".bin"))
                    .read_bytes()
                    .rstrip(b"\r\n"),
                    bodies[r["command"]].rstrip(b"\r\n"),
                )
        return snap

    def test_select_routing_and_forwarding_in_one_declared_session(self):
        for device in (NEXUS, EDGE):
            with self.subTest(profile=device.platform):
                bodies = {v: raw(device, k) for k, v in device.commands.items()}
                snap = self.capture(device, bodies, device.name)
                self.assertFalse(forwarding.summary(snap)["incomplete"])
                chosen = forwarding.lookup(snap, device.name, DISCARD, fw.FIB)
                self.assertEqual(
                    chosen["comparison"],
                    "different_prefixes" if device == NEXUS else "interface_unknown",
                )
                self.assertFalse(snap["links"])

    def test_refused_count_never_reissues_a_command_or_alters_the_rest_of_the_plan(
        self,
    ):
        device = replace(EDGE, datasets=(fw.DETAIL, fw.FIB))
        snap = self.capture(
            device,
            {
                device.commands[fw.DETAIL]: raw(BRANCH, fw.DETAIL),
                device.commands[fw.FIB]: raw(EDGE, fw.FIB),
            },
            "partial",
        )
        first, second = snap["devices"][0]["results"]
        self.assertEqual(first["error"], "incomplete_output")
        self.assertEqual(first["forwarding_proof"]["declared"], 4)
        self.assertEqual(first["forwarding_proof"]["prefix_lines"], 3)
        self.assertEqual(second["status"], "ok")
        self.assertEqual(
            forwarding.lookup(snap, device.name, TARGET, fw.DETAIL)["forwarding"][
                "state"
            ],
            "unavailable",
        )

    def test_same_local_table_key_uses_only_selected_platform_command(self):
        (candidate,) = inventory(
            {
                "devices": [
                    {
                        "name": "Choice",
                        "platform": "auto",
                        "host": "192.0.2.20",
                        "branches": {fw.IOS: [fw.FIB], fw.NX: [fw.FIB]},
                    }
                ]
            }
        )
        data = self.capture(
            candidate,
            {
                COMMANDS[fw.IOS]["version"]: old_input(IOS_PEER, "version"),
                COMMANDS[fw.IOS][fw.FIB]: raw(EDGE, fw.FIB),
            },
            "auto",
        )
        device = data["devices"][0]
        self.assertEqual((device["platform"], device["status"]), (fw.IOS, "complete"))
        self.assertEqual(
            device["results"][-1]["forwarding_proof"]["scope"], "unlabelled"
        )

    def test_no_extra_display_in_a_frozen_selection(self):
        planned = COMMANDS[fw.IOS][fw.FIB]
        with LocalShell({planned: raw(EDGE, fw.FIB)}) as server:
            pins = self.root / "pins"
            server.write_pins(pins)
            device = replace(EDGE, datasets=(fw.FIB,), host=LOCAL, port=server.port)
            with SSH(server.username, server.password, pins, 6).session(
                device, 1 << 20
            ) as link:
                for command in (
                    COMMANDS[fw.IOS][fw.DETAIL],
                    COMMANDS[fw.NX][fw.FIB],
                    COMMANDS[fw.NX][fw.ADJ],
                ):
                    with self.assertRaises(TransportError) as failure:
                        link.run(command)
                    self.assertEqual(failure.exception.code, "invalid_command")
                self.assertEqual(server.commands, [])
                self.assertEqual(link.run(planned).rstrip(), raw(EDGE, fw.FIB).rstrip())
            self.assertEqual(server.commands, [planned])

    def test_nx_ascii_adapter_keeps_the_pinned_request_shape(self):
        ctx, ca = make_cert(self.root)
        device = replace(NEXUS, transport="nxapi")
        folder = self.root / "nexus"
        bodies = {v: raw(device, k) for k, v in device.commands.items()}
        with loopback(ctx, nx_answer(bodies)) as (port, calls):
            selected = replace(device, port=port, host=LOCAL)
            snapshot = run(
                [selected], Network(USER, PASSWORD, None, 10, ca_file=ca), folder
            )
        self.assertEqual(
            [call[3] for call in calls],
            [request_body("nxapi", key) for key in device.datasets],
        )
        self.assertEqual(verify(folder), snapshot)
        self.assertEqual(
            forwarding.lookup(snapshot, NEXUS.name, TARGET)["comparison"],
            "same_observations",
        )
        self.assertEqual(
            forwarding.lookup(snapshot, NEXUS.name, DIFFERENT)["adjacency"][
                "observations"
            ][0]["state"],
            "different_rewrites",
        )
        for key in (fw.FIB, fw.ADJ):
            self.assertEqual(
                (folder / f"raw/0-{key}.bin").read_bytes(), raw(device, key)
            )
            self.assertTrue((folder / f"raw/0-{key}.json").is_file())


class ForwardingWindow(unittest.TestCase):
    def test_demo_worker_never_opens_a_connection(self):
        with (
            tempfile.TemporaryDirectory() as dest,
            patch("socket.socket", side_effect=AssertionError("offline")),
        ):
            events = queue.Queue()
            desktop.worker(
                events,
                threading.Event(),
                request=(desktop.FORWARDING_DEMO, False, "", dest),
            )
            records = list(events.queue)
            self.assertEqual(records[-1][0], "verified", records)
            self.assertEqual(records[-1][1][1:], (6, 7))
            result = verify(records[-1][1][0])
            self.assertEqual(forwarding.summary(result)["requested"], 5)
            self.assertNotIn("review", dict(records))

    @unittest.skipUnless(desktop.tk, "Tk unavailable")
    def test_demo_request_stays_offline_in_a_short_window(self):
        with tempfile.TemporaryDirectory() as dest:
            window = desktop.tk.Tk()
            window.withdraw()
            self.addCleanup(gc.collect)
            self.addCleanup(window.destroy)
            app = desktop.Desktop(window)
            app.select(desktop.FORWARDING_DEMO)
            app.values["out"].set(dest)
            window.attributes("-alpha", 0.0)
            window.geometry("860x480+0+0")
            window.deiconify()
            window.update()
            self.assertLessEqual(
                app.action.winfo_rooty() + app.action.winfo_height(),
                window.winfo_rooty() + window.winfo_height(),
            )
            self.assertEqual(sum(bool(p[1].grid_info()) for p in app.fields), 1)
            with patch.object(app, "launch") as call:
                app.start()
                self.assertEqual(
                    call.call_args.kwargs["request"],
                    (desktop.FORWARDING_DEMO, False, "", dest),
                )
