"""Bounded loopback only. No hardware, production credentials or real networks."""

import gc
import queue
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import activity, desktop, junos_chassis
from relaymap import junos_tables as vc
from relaymap.engine import SSH, run, verify
from relaymap.transport import TransportError
from tests.test_junos_chassis import DEVICES, EDGE, PAIR, make, raw
from tests.test_transport import LOCAL, LocalShell


class JunosWire(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def run_device(self, device, commands, label):
        target = self.root / label
        board = activity.Board()
        with LocalShell(commands) as peer:
            pins = self.root / (label + ".pins")
            peer.write_pins(pins)
            bound = replace(device, host=LOCAL, port=peer.port)
            snapshot = activity.run_with(
                board, run, [bound], SSH(peer.username, peer.password, pins, 8), target
            )
            self.assertEqual(peer.commands, list(commands))
            self.assertEqual(peer.auth_attempts, ["password"])
        self.assertEqual(snapshot, verify(target))
        self.assertFalse(board.degraded)
        self.assertEqual(snapshot["devices"][0]["host"], LOCAL)
        self.assertEqual(len(snapshot["devices"]), 1)
        self.assertFalse(snapshot["links"])
        self.assertEqual(
            [
                r["command"]
                for r in snapshot["devices"][0]["results"]
                if r["delivery"] == "sent"
            ],
            list(commands),
        )
        for result in snapshot["devices"][0]["results"]:
            if result["sha256"]:
                path = target / "raw" / ("0-" + result["dataset"] + ".bin")
                self.assertEqual(
                    path.read_bytes().rstrip(b"\r\n"),
                    commands[result["command"]].rstrip(b"\r\n"),
                )
        return snapshot, board.frame()

    def test_ordered_requests_have_independent_responses_and_activity(self):
        snapshot, frame = self.run_device(
            EDGE,
            {
                "show virtual-chassis": raw(vc.MEMBERS),
                "show virtual-chassis vc-port all-members": raw(vc.PORTS),
                "show virtual-chassis device-topology": raw(vc.TOPOLOGY),
            },
            "stack",
        )
        self.assertEqual(
            [e.operation for e in frame.recent if e.stage == "command_pending"],
            list(EDGE.datasets),
        )
        view = junos_chassis.observations(snapshot)
        self.assertEqual(view["counts"]["pairs"], 2)
        self.assertEqual([r["reason"] for r in view["review"]], ["peer_port_not_up"])

    def test_version_sections_need_only_one_request_and_one_login(self):
        snapshot, _ = self.run_device(
            PAIR, {"show version": raw(vc.VERSIONS)}, "versions"
        )
        view = junos_chassis.observations(snapshot)
        self.assertEqual([v["section"] for v in view["versions"]], ["fpc0", "fpc1"])
        self.assertFalse(view["review_needed"])

    def test_one_rejected_table_never_becomes_a_second_command_or_a_pair(self):
        commands = {v: raw(k) for k, v in EDGE.commands.items()}
        commands[vc.COMMANDS[vc.PORTS]] = make(vc.PORTS, [(b"Up", b"Down")])
        snap, _ = self.run_device(EDGE, commands, "damaged")
        results = snap["devices"][0]["results"]
        self.assertEqual([r["status"] for r in results], ["ok", "failed", "ok"])
        self.assertEqual(results[1]["error"], "incomplete_output")
        view = junos_chassis.observations(snap)
        self.assertTrue(view["incomplete"])
        self.assertEqual(view["pairs"], [])

    def test_unselected_literal_and_suffix_never_reach_peer(self):
        selected = vc.COMMANDS[vc.MEMBERS]
        with LocalShell({selected: raw(vc.MEMBERS)}) as peer:
            pins = self.root / "identity"
            peer.write_pins(pins)
            device = replace(EDGE, host=LOCAL, port=peer.port, datasets=(vc.MEMBERS,))
            source = SSH(peer.username, peer.password, pins, 5)
            with source.session(device, 4 << 20) as session:
                for operation in (
                    vc.COMMANDS[vc.PORTS],
                    vc.COMMANDS[vc.TOPOLOGY],
                    vc.COMMANDS[vc.VERSIONS],
                    selected + " ",
                    selected + "\n",
                ):
                    with self.assertRaises(TransportError) as caught:
                        session.run(operation)
                    self.assertEqual(caught.exception.code, "invalid_command")
                    self.assertFalse(peer.commands)
                self.assertEqual(
                    session.run(selected).rstrip(), raw(vc.MEMBERS).rstrip()
                )
            self.assertEqual(peer.commands, [selected])

    def test_multi_section_version_cannot_confirm_the_single_version_profile(self):
        device = replace(EDGE, datasets=("version", vc.MEMBERS), confirm_platform=True)
        saved, _ = self.run_device(
            device, {"show version": raw(vc.VERSIONS)}, "confirmation"
        )
        results = saved["devices"][0]["results"]
        self.assertEqual([r["status"] for r in results], ["failed", "skipped"])
        self.assertEqual(results[1]["delivery"], "not_sent")
        self.assertFalse(junos_chassis.observations(saved)["pairs"])


class JunosWorker(unittest.TestCase):
    def test_demo_requires_no_socket_and_no_credentials(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("socket.socket", side_effect=AssertionError("offline only")),
        ):
            events = queue.Queue()
            desktop.worker(
                events,
                threading.Event(),
                request=(desktop.CHASSIS_DEMO, False, "", tmp),
            )
            results = list(events.queue)
            self.assertEqual(results[-1][0], "verified")
            self.assertEqual(results[-1][1][1:], (4, 4))
            self.assertNotIn("review", dict(results))
            current = verify(results[-1][1][0])
            self.assertEqual(
                [d["name"] for d in current["devices"]], [d.name for d in DEVICES]
            )
            self.assertEqual(len(junos_chassis.observations(current)["review"]), 1)


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class JunosWindow(unittest.TestCase):
    def setUp(self):
        self.root = desktop.tk.Tk()
        self.root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(self.root.destroy)
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )

    def test_new_demo_is_an_offline_action_and_does_not_use_chosen_inventory(self):
        app = desktop.Desktop(self.root)
        app.values["inventory"].set("unrelated-input")
        app.values["out"].set(str(self.base))
        app.select(desktop.CHASSIS_DEMO)
        self.assertEqual(app.action.cget("text"), "Run example")
        self.assertEqual(sum(bool(row[1].grid_info()) for row in app.fields), 1)
        self.root.geometry("860x480+0+0")
        self.root.attributes("-alpha", 0.0)
        self.root.deiconify()
        self.root.update()
        self.assertLessEqual(
            app.action.winfo_rooty() + app.action.winfo_height(),
            self.root.winfo_rooty() + self.root.winfo_height(),
        )
        with patch.object(app, "launch") as worker:
            app.start()
            self.assertEqual(
                worker.call_args.kwargs["request"],
                (desktop.CHASSIS_DEMO, False, "", str(self.base)),
            )
        app.finish("Stopped")
        self.assertEqual(app.values["inventory"].get(), "unrelated-input")
