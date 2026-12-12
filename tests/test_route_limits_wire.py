"""Real protocol sessions against ephemeral loopback simulators. Only public test layouts."""

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from relaymap.engine import SSH, Network, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.route_limit_view import evidence
from relaymap.transport import SSHSession, TransportError
from relaymap.vendor_api import APISession, request_body, tls_context
from tests.test_transport import LOCAL, LocalShell
from tests.test_vendor_api import PASSWORD, USER, encoded, loopback, make_cert, nx_reply

ASSETS = Path(__file__).resolve().parents[1] / "examples" / "route-limits"
CONFIG = ASSETS / "inventory.json"
DEVICES = inventory(read_json(CONFIG))
EDGE, SPINE, TRANSIT = DEVICES
BLUE = "routes.BLUE"
RED = "routes.RED"
AMBER = "routes.AMBER"
BLUE_REVIEW = "route_summary.BLUE"
RED_REVIEW = "route_summary.RED"


def source(device, key):
    return (ASSETS / "responses" / device.name / (key + ".txt")).read_bytes()


def replies(device):
    return {
        literal: source(device, key)
        for key, literal in device.commands.items()
        if (ASSETS / "responses" / device.name / (key + ".txt")).is_file()
    }


def nx_answer(data):
    def answer(request):
        cmd = request["ins_api"]["input"]
        return 200, "text/json", encoded(nx_reply(data[cmd].decode("utf8"), cmd))

    return answer


class RouteLimitWire(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def capture_ssh(self, device, values, folder):
        with LocalShell(values) as simulator:
            pins = self.base / (folder.name + ".pins")
            simulator.write_pins(pins)
            selected = replace(device, host=LOCAL, port=simulator.port)
            snap = run(
                [selected], SSH(simulator.username, simulator.password, pins, 8), folder
            )
            self.assertEqual(simulator.commands, list(values))
            self.assertEqual(simulator.auth_attempts, ["password"])
        self.assertEqual(verify(folder), snap)
        for f in folder.rglob("*"):
            if f.is_file():
                self.assertNotIn(simulator.password.encode(), f.read_bytes())
        return snap

    def test_ssh_summary_order_skips_large_unknown_and_missing_then_continues(self):
        for d, n, gaps in ((EDGE, 4, 2), (SPINE, 5, 1), (TRANSIT, 2, 1)):
            with self.subTest(platform=d.platform):
                inputs = replies(d)
                self.assertEqual(len(inputs), n)
                root = self.base / d.name
                snap = self.capture_ssh(d, inputs, root)
                report = evidence(snap)
                self.assertEqual(report["withheld"], gaps)
                for decision in report["tables"]:
                    if decision["decision"] == "withheld":
                        self.assertEqual(decision["delivery"], "not_sent")
                        self.assertIsNone(decision["sha256"])
                        self.assertFalse(
                            (
                                root / "raw" / ("0-" + decision["target"] + ".bin")
                            ).exists()
                        )
                if d in (SPINE, TRANSIT):
                    final = snap["devices"][0]["results"][-1]
                    self.assertEqual(
                        (final["dataset"], final["status"]), ("ip_interfaces", "ok")
                    )

    def test_transport_gates_are_one_use_and_bind_the_scope_of_each_summary(self):
        received = replies(EDGE)
        with LocalShell(received) as simulator:
            pins = self.base / "keys"
            simulator.write_pins(pins)
            d = replace(EDGE, host=LOCAL, port=simulator.port)
            with SSHSession(
                d.host,
                d.port,
                simulator.username,
                simulator.password,
                pins,
                8,
                1 << 20,
                routing_profile=d.platform,
                route_keys=tuple(c.target for c in d.route_limits),
                reviewed=d,
            ) as client:

                def denied(key):
                    with self.assertRaisesRegex(TransportError, "invalid_command"):
                        client.run(d.commands[key])

                denied(BLUE)
                denied(BLUE_REVIEW)
                self.assertFalse(simulator.commands)
                client.run(d.commands["vrfs"])
                denied(BLUE)
                denied("route_summary.AMBER")
                client.run(d.commands[BLUE_REVIEW])
                denied(RED)
                client.run(d.commands[BLUE])
                denied(BLUE)
                denied(BLUE_REVIEW)
                client.run(d.commands[RED_REVIEW])
                denied(RED)
                denied(RED_REVIEW)
            self.assertEqual(simulator.commands, list(received))

    def test_wrong_named_summary_or_malformed_source_is_retained_without_the_full_request(
        self,
    ):
        for i, (data, reason) in enumerate(
            (
                (source(EDGE, RED_REVIEW), "summary_scope_unconfirmed"),
                (b"unrecognized sample\n", "summary_unavailable"),
            )
        ):
            with self.subTest(reason=reason):
                received = replies(EDGE)
                del received[EDGE.commands[BLUE]]
                received[EDGE.commands[BLUE_REVIEW]] = data
                folder = self.base / f"bad{i}"
                state = self.capture_ssh(EDGE, received, folder)
                (first, *_) = evidence(state)["tables"]
                self.assertEqual(
                    (first["decision"], first["reason"]), ("withheld", reason)
                )
                self.assertEqual(
                    (folder / "raw/0-route_summary.BLUE.bin").read_bytes(), data
                )
                self.assertFalse((folder / "raw/0-routes.BLUE.bin").exists())

    def test_nxapi_posts_only_the_five_preselected_operations(self):
        context, ca = make_cert(self.base)
        data = replies(SPINE)
        folder = self.base / "api"
        with loopback(context, nx_answer(data)) as (port, calls):
            device = replace(SPINE, host=LOCAL, port=port, transport="nxapi")
            state = run([device], Network(USER, PASSWORD, None, 8, ca_file=ca), folder)
        self.assertEqual(verify(folder), state)
        self.assertEqual(
            [json.loads(p[3])["ins_api"]["input"] for p in calls], list(data)
        )
        expected_keys = [k for k, cmd in device.commands.items() if cmd in data]
        self.assertEqual(len(calls), 5)
        for packet, key in zip(calls, expected_keys, strict=True):
            self.assertEqual(packet[3], request_body("nxapi", key))
        records = state["devices"][0]["results"]
        held = next(r for r in records if r["dataset"] == "routes")
        self.assertEqual(
            (held["delivery"], held["error"], held["api"]),
            ("not_sent", "bgp_count_unknown", None),
        )
        self.assertIsNone(held["http_status"])
        for f in folder.rglob("*"):
            if f.is_file():
                self.assertNotIn(PASSWORD.encode(), f.read_bytes())

    def test_direct_nxapi_before_list_before_counts_and_after_use_are_all_withheld(
        self,
    ):
        context, ca = make_cert(self.base)
        data = replies(SPINE)
        with loopback(context, nx_answer(data)) as (port, calls):
            d = replace(SPINE, host=LOCAL, port=port, transport="nxapi")
            with APISession(
                d, USER, PASSWORD, tls_context(ca.read_bytes()), 6, 1 << 20
            ) as session:

                def denied(key):
                    with self.assertRaisesRegex(TransportError, "invalid_command"):
                        session.run(key)

                denied("routes")
                denied(BLUE_REVIEW)
                denied(BLUE)
                self.assertFalse(calls)
                session.run("vrfs")
                session.run("route_summary")
                denied("routes")
                denied(BLUE)
                session.run(BLUE_REVIEW)
                session.run(BLUE)
                denied(BLUE)
                denied(BLUE_REVIEW)
                session.run("ip_interfaces")
        self.assertEqual(
            [json.loads(p[3])["ins_api"]["input"] for p in calls], list(data)
        )
