"""Exercise all supported named-route transports against local simulations only."""

import json
import tempfile
import unittest
from pathlib import Path

from relaymap.catalog import parse
from relaymap.engine import SSH, Network, run, verify
from relaymap.inventory import Device
from relaymap.transport import SSHSession, TransportError
from relaymap.vendor_api import request_body
from tests.test_transport import LocalShell
from tests.test_vendor_api import (
    PASSWORD,
    USER,
    encoded,
    eos_reply,
    loopback,
    make_cert,
    nx_reply,
    target,
)

ASSETS = Path(__file__).resolve().parents[1] / "examples" / "routing"
HOLD = "routes.AMBER"
ACTIVE = "routes.BLUE"
PLATFORMS = {"cisco_ios": "edge", "cisco_nxos": "blue-gw", "arista_eos": "branch"}


def raw(platform, key):
    return (ASSETS / "responses" / PLATFORMS[platform] / f"{key}.txt").read_bytes()


class ScopedWireTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)

    def test_inventory_first_then_only_reviewed_and_observed_per_vrf_over_ssh(self):
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                keys = ("vrfs", HOLD, ACTIVE)
                commands = [
                    "show vrf detail" if platform == "cisco_ios" else "show vrf",
                    "show ip route vrf BLUE",
                ]
                replies = {
                    commands[0]: raw(platform, "vrfs"),
                    commands[1]: raw(platform, ACTIVE),
                }
                with LocalShell(replies) as server:
                    folder = self.base / platform
                    pins = self.base / f"{platform}.pins"
                    server.write_pins(pins)
                    device = Device(
                        "simulation", "127.0.0.1", platform, keys, server.port
                    )
                    captured = run(
                        [device], SSH(server.username, server.password, pins, 6), folder
                    )
                    self.assertEqual(server.auth_attempts, ["password"])
                    self.assertEqual(server.commands, commands)
                data = verify(folder)
                self.assertEqual(data, captured)
                inventory, skipped, accepted = data["devices"][0]["results"]
                self.assertEqual(inventory["status"], "ok")
                self.assertEqual(skipped["error"], "vrf_not_observed")
                self.assertEqual(skipped["delivery"], "not_sent")
                self.assertIsNone(skipped["sha256"])
                self.assertEqual(accepted["delivery"], "sent")
                self.assertEqual(
                    accepted["rows"], parse(platform, "routes", raw(platform, ACTIVE))
                )
                self.assertFalse((folder / "raw" / f"0-{HOLD}.bin").exists())

    def test_https_bodies_are_bound_to_the_named_request_and_skip_unseen_vrf(self):
        tls, ca = make_cert(self.base)
        for platform, transport in (("cisco_nxos", "nxapi"), ("arista_eos", "eapi")):
            with self.subTest(transport=transport):
                commands = ["show vrf", "show ip route vrf BLUE"]
                bodies = {
                    commands[0]: raw(platform, "vrfs").decode(),
                    commands[1]: raw(platform, ACTIVE).decode(),
                }

                def respond(packet, protocol=transport, answers=bodies):
                    if protocol == "nxapi":
                        cmd = packet["ins_api"]["input"]
                        return 200, "text/json", encoded(nx_reply(answers[cmd], cmd))
                    (cmd,) = packet["params"]["cmds"]
                    return (
                        200,
                        "application/json",
                        encoded(eos_reply(answers[cmd], packet["id"])),
                    )

                folder = self.base / platform
                with loopback(tls, respond) as (port, requests):
                    device = target(port, platform, transport, ("vrfs", HOLD, ACTIVE))
                    snap = run(
                        [device], Network(USER, PASSWORD, None, 6, ca_file=ca), folder
                    )
                self.assertEqual(snap, verify(folder))
                self.assertEqual(len(requests), 2)
                self.assertTrue(all(r[1] for r in requests))
                results = snap["devices"][0]["results"]
                self.assertEqual(
                    [r["status"] for r in results], ["ok", "skipped", "ok"]
                )
                self.assertEqual([r["command"] for r in results if r["api"]], commands)
                self.assertIsNone(results[1]["api"])
                self.assertIsNone(results[1]["http_status"])
                for key, packet, cmd in zip(
                    ("vrfs", ACTIVE), requests, commands, strict=True
                ):
                    body = json.loads(packet[3])
                    self.assertEqual(
                        packet[3], request_body(transport, key, body.get("id"))
                    )
                    sent = (
                        body["ins_api"]["input"]
                        if transport == "nxapi"
                        else body["params"]["cmds"][0]
                    )
                    self.assertEqual(sent, cmd)
                self.assertEqual(
                    results[2]["rows"], parse(platform, ACTIVE, raw(platform, ACTIVE))
                )
                for file in folder.rglob("*"):
                    if file.is_file():
                        self.assertNotIn(PASSWORD.encode(), file.read_bytes())

    def test_plain_session_rejects_a_scoped_command_without_device_selection(self):
        with LocalShell({}) as server:
            pins = self.base / "pins"
            server.write_pins(pins)
            with SSHSession(
                "127.0.0.1",
                server.port,
                server.username,
                server.password,
                pins,
                6,
                1 << 20,
            ) as session:
                with self.assertRaisesRegex(TransportError, "invalid_command"):
                    session.run("show ip route vrf BLUE")
                self.assertEqual(session.sent, "not_sent")
            self.assertEqual(server.commands, [])

    def test_unavailable_or_ambiguous_inventory_cannot_drive_followups(self):
        platform = "cisco_nxos"
        valid = raw(platform, "vrfs")
        for i, (sample, reason) in enumerate(
            (
                (b"", "vrf_inventory_unavailable"),
                (valid.replace(b"BLUE", b"blue"), "vrf_spelling_mismatch"),
                (valid + valid.splitlines()[-1] + b"\n", "vrf_ambiguous"),
                (valid.replace(b" Up ", b" Down "), "vrf_state_unconfirmed"),
            )
        ):
            with self.subTest(reason=reason):
                folder = self.base / str(i)
                with LocalShell({"show vrf": sample}) as server:
                    pins = self.base / f"{i}.pins"
                    server.write_pins(pins)
                    device = Device(
                        "simulation",
                        "127.0.0.1",
                        platform,
                        ("vrfs", ACTIVE),
                        server.port,
                    )
                    snap = run(
                        [device], SSH(server.username, server.password, pins, 6), folder
                    )
                    self.assertEqual(server.commands, ["show vrf"])
                self.assertEqual(verify(folder), snap)
                excluded = snap["devices"][0]["results"][-1]
                self.assertEqual(excluded["error"], reason)
                self.assertEqual(excluded["delivery"], "not_sent")

    def test_wrong_table_heading_never_becomes_discovery_evidence(self):
        platform = "cisco_ios"
        replies = {
            "show vrf detail": raw(platform, "vrfs"),
            "show ip route vrf BLUE": raw(platform, "routes.RED"),
        }
        with LocalShell(replies) as server:
            folder = self.base / "wrong"
            pins = self.base / "pins"
            server.write_pins(pins)
            device = Device(
                "simulation", "127.0.0.1", platform, ("vrfs", ACTIVE), server.port
            )
            snap = run([device], SSH(server.username, server.password, pins, 6), folder)
            self.assertEqual(server.commands, list(replies))
        self.assertEqual(verify(folder), snap)
        refused = snap["devices"][0]["results"][-1]
        self.assertEqual(
            (refused["phase"], refused["error"]), ("parse", "routing_scope_mismatch")
        )
        self.assertEqual(refused["rows"], [])
        self.assertTrue(refused["sha256"])
        self.assertEqual(
            (folder / "raw" / "0-routes.BLUE.bin").read_bytes(),
            replies["show ip route vrf BLUE"],
        )
