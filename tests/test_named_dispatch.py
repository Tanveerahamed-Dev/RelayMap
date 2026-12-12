"""A planned route is still conditional on this session's own inventory response."""

import json
import tempfile
import unittest
from pathlib import Path

from relaymap.catalog import COMMANDS
from relaymap.inventory import Device
from relaymap.scopes import RouteGate, route_command
from relaymap.transport import SSHSession, TransportError
from relaymap.vendor_api import APISession, tls_context
from tests.test_scope_wire import ACTIVE, HOLD, PLATFORMS, raw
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

XR = Path(__file__).resolve().parents[1] / "examples" / "xr" / "responses" / "metro-01"


def inputs(platform):
    chosen, missing = (
        ("routes.red", "routes.gold") if platform == "cisco_xr" else (ACTIVE, HOLD)
    )
    probe = COMMANDS[platform]["vrfs"]

    def source(key):
        return (
            (XR / (key + ".txt")).read_bytes()
            if platform == "cisco_xr"
            else raw(platform, key)
        )

    return (
        chosen,
        missing,
        {probe: source("vrfs"), route_command(platform, chosen): source(chosen)},
    )


class NamedDispatch(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_direct_ssh_before_inventory_missing_or_twice_never_dispatches(self):
        for platform in (*PLATFORMS, "cisco_xr"):
            chosen, missing, replies = inputs(platform)
            probe, allowed = replies
            unknown = route_command(platform, missing)
            with self.subTest(platform=platform), LocalShell(replies) as srv:
                pins = self.root / platform
                srv.write_pins(pins)
                device = Device(
                    "unit", "127.0.0.1", platform, ("vrfs", missing, chosen), srv.port
                )
                with SSHSession(
                    device.host,
                    device.port,
                    srv.username,
                    srv.password,
                    pins,
                    6,
                    1 << 20,
                    routing_profile=platform,
                    route_keys=(missing, chosen),
                    reviewed=device,
                ) as session:
                    for line in (allowed, unknown):
                        with self.assertRaisesRegex(TransportError, "invalid_command"):
                            session.run(line)
                    self.assertEqual(srv.commands, [])
                    session.run(probe)
                    for line in (unknown, probe):
                        with self.assertRaisesRegex(TransportError, "invalid_command"):
                            session.run(line)
                    body = session.run(allowed)
                    self.assertEqual(
                        body.rstrip().replace(b"\r", b""),
                        replies[allowed].rstrip().replace(b"\r", b""),
                    )
                    for line in (allowed, probe, unknown):
                        with self.assertRaisesRegex(TransportError, "invalid_command"):
                            session.run(line)
                self.assertEqual(srv.commands, [probe, allowed])
                self.assertEqual(srv.auth_attempts, ["password"])

    def test_api_session_requires_own_inventory_and_consumes_each_approval_once(self):
        tls, ca = make_cert(self.root)
        for profile, protocol in (("cisco_nxos", "nxapi"), ("arista_eos", "eapi")):
            chosen, missing, replies = inputs(profile)

            def answer(packet, mode=protocol, values=replies):
                if mode == "nxapi":
                    line = packet["ins_api"]["input"]
                    return (
                        200,
                        "text/json",
                        encoded(nx_reply(values[line].decode(), line)),
                    )
                (line,) = packet["params"]["cmds"]
                return (
                    200,
                    "application/json",
                    encoded(eos_reply(values[line].decode(), packet["id"])),
                )

            with (
                self.subTest(transport=protocol),
                loopback(tls, answer) as (port, calls),
            ):
                device = target(port, profile, protocol, ("vrfs", missing, chosen))
                context = tls_context(ca.read_bytes())
                with APISession(device, USER, PASSWORD, context, 6, 1 << 20) as session:
                    for key in (chosen, missing):
                        with self.assertRaisesRegex(TransportError, "invalid_command"):
                            session.run(key)
                    self.assertEqual(calls, [])
                    session.run("vrfs")
                    with self.assertRaisesRegex(TransportError, "invalid_command"):
                        session.run(missing)
                    result = session.run(chosen)
                    self.assertEqual(
                        result.body, replies[route_command(profile, chosen)]
                    )
                    for key in ("vrfs", chosen):
                        with self.assertRaisesRegex(TransportError, "invalid_command"):
                            session.run(key)
                with (
                    APISession(device, USER, PASSWORD, context, 6, 1 << 20) as other,
                    self.assertRaisesRegex(TransportError, "invalid_command"),
                ):
                    other.run(chosen)
                requests = [json.loads(packet[3]) for packet in calls]
                sent = [
                    p["ins_api"]["input"]
                    if protocol == "nxapi"
                    else p["params"]["cmds"][0]
                    for p in requests
                ]
                self.assertEqual(sent, list(replies))

    def test_malformed_inventory_or_ambiguous_scope_never_unlocks_another_read(self):
        platform = "cisco_xr"
        chosen, _, replies = inputs(platform)
        probe, query = replies
        good = replies[probe]
        for bad in (
            b"",
            b"% Invalid input detected",
            good.replace(b"VRF red;", b"VRF RED;"),
            good + good,
            good.replace(b"VRF red;", b"VRF other;"),
        ):
            with self.subTest(length=len(bad)):
                gate = RouteGate(platform, (chosen,))
                gate.observe(probe, good)
                self.assertFalse(gate.admit(query))
                self.assertTrue(gate.admit(probe))
                gate.observe(probe, bad)
                self.assertFalse(gate.admit(query))
                gate.observe(probe, good)
                self.assertFalse(gate.admit(query))
                self.assertFalse(gate.admit(probe))
                gate.close()
                self.assertFalse(gate.admit(query))

    def test_invalid_or_duplicate_selections_fail_before_any_session(self):
        for names in (
            ("routes.all",),
            (ACTIVE, ACTIVE),
            (ACTIVE, "routes.blue"),
            ("routes.X Y",),
            ("arp",),
        ):
            with self.subTest(names=names), self.assertRaises(ValueError):
                RouteGate("cisco_xr", names)
        for p in ("juniper_junos", None):
            with self.assertRaises(ValueError):
                RouteGate(p, (ACTIVE,))
