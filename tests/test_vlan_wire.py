"""Reviewed VLAN queries against ephemeral loopback SSH and TLS simulators only."""

import json
import tempfile
import unittest
from pathlib import Path

from relaymap.catalog import command_for, parse
from relaymap.engine import SSH, Network, digest, run, verify
from relaymap.inventory import Device
from relaymap.transport import SSHSession, TransportError
from relaymap.vendor_api import APISession, request_body, tls_context
from tests.test_transport import LOCAL, LocalShell
from tests.test_vendor_api import (
    PASSWORD,
    USER,
    encoded,
    loopback,
    make_cert,
    nx_reply,
    target,
)

ROOT = Path(__file__).resolve().parents[1] / "examples" / "switching" / "per-vlan"
PLATFORMS = {"cisco_ios": "core-01", "cisco_nxos": "leaf-02"}
NX = "cisco_nxos"
FIRST = "stp.10"
SECOND = "stp.20"
ABSENT = "stp.30"
ACTIVE = ("vlans", FIRST, SECOND)
KEYS = ("vlans", FIRST, ABSENT, SECOND)
NX_KEYS = ("vlans", FIRST, ABSENT, SECOND, "stp.1002")


def raw(platform, key):
    return (ROOT / "responses" / PLATFORMS[platform] / f"{key}.txt").read_bytes()


def answers(platform):
    return {command_for(platform, key): raw(platform, key) for key in ACTIVE}


def serve(replies):
    def respond(packet):
        # The existing tested ASCII envelope. See docs/vendor-api.md.
        literal = packet["ins_api"]["input"]
        return 200, "text/json", encoded(nx_reply(replies[literal].decode(), literal))

    return respond


class VlanTransports(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def assert_receipts(self, root, data, platform):
        self.assertEqual(verify(root), data)
        results = data["devices"][0]["results"]
        self.assertEqual(
            [r["dataset"] for r in results if r["delivery"] == "sent"], list(ACTIVE)
        )
        for response in results:
            key = response["dataset"]
            if key in ACTIVE:
                self.assertEqual(response["status"], "ok")
                self.assertEqual(
                    response["rows"], parse(platform, key, raw(platform, key))
                )
            else:
                self.assertEqual(
                    (response["phase"], response["delivery"]),
                    ("dependency", "not_sent"),
                )
                self.assertIsNone(response["elapsed_ms"])
                for k in ("sha256", "captured", "api", "http_status"):
                    self.assertIsNone(response[k])
                for extension in ("bin", "json"):
                    self.assertFalse((root / "raw" / f"0-{key}.{extension}").exists())
        self.assertEqual(
            [r["vlan"] for r in data["tree_headers"]["simulation"]["observed"]],
            ["10", "20"],
        )

    def test_two_real_shells_skip_unseen_entries_and_continue_in_order(self):
        for p in PLATFORMS:
            with self.subTest(p=p), LocalShell(answers(p)) as server:
                root = self.base / p
                pins = self.base / f"{p}.pins"
                server.write_pins(pins)
                device = Device("simulation", LOCAL, p, NX_KEYS, server.port)
                data = run(
                    [device], SSH(server.username, server.password, pins, 7), root
                )
                self.assertEqual(server.auth_attempts, ["password"])
                self.assertEqual(server.commands, list(answers(p)))
                self.assert_receipts(root, data, p)
                skipped = data["devices"][0]["results"][-1]
                self.assertEqual(
                    skipped["error"],
                    "vlan_state_unconfirmed"
                    if p == "cisco_ios"
                    else "vlan_not_observed",
                )

    def test_shipped_nxapi_ascii_envelope_binds_each_accepted_request(self):
        certificate, ca = make_cert(self.base)
        replies = answers(NX)
        root = self.base / "tls"
        with loopback(certificate, serve(replies)) as (port, requests):
            device = Device("simulation", LOCAL, NX, NX_KEYS, port, transport="nxapi")
            snap = run([device], Network(USER, PASSWORD, None, 7, ca_file=ca), root)
        self.assert_receipts(root, snap, NX)
        self.assertEqual(len(requests), 3)
        for key, request, cmd in zip(ACTIVE, requests, replies, strict=True):
            self.assertEqual(request[3], request_body("nxapi", key))
            packet = json.loads(request[3])["ins_api"]
            self.assertEqual((packet["type"], packet["input"]), ("cli_show_ascii", cmd))
            row = next(r for r in snap["devices"][0]["results"] if r["dataset"] == key)
            self.assertEqual(row["api"]["request_sha256"], digest(request[3]))
        for path in root.rglob("*"):
            if path.is_file():
                self.assertNotIn(PASSWORD.encode(), path.read_bytes())

    def attempts(self, session, request):
        def reject(key):
            with self.assertRaises(TransportError) as caught:
                session.run(request(key))
            self.assertEqual(
                (caught.exception.code, session.sent), ("invalid_command", "not_sent")
            )

        reject(FIRST)
        session.run(request("vlans"))
        reject("vlans")
        reject(ABSENT)
        reject(SECOND)
        session.run(request(FIRST))
        reject(FIRST)

    def test_transport_rechecks_exact_selection_and_activates_once_in_ssh(self):
        replies = answers(NX)
        with LocalShell(replies) as server:
            pins = self.base / "pins"
            server.write_pins(pins)
            with SSHSession(
                LOCAL,
                server.port,
                server.username,
                server.password,
                pins,
                7,
                65536,
                routing_profile=NX,
                vlan_keys=(FIRST, ABSENT),
            ) as client:
                self.attempts(client, lambda k: command_for(NX, k))
            self.assertEqual(server.commands, list(replies)[:2])

    def test_transport_rechecks_exact_selection_and_activates_once_in_https(self):
        certificate, ca = make_cert(self.base)
        context = tls_context(ca)
        replies = answers(NX)
        with loopback(certificate, serve(replies)) as (port, requests):
            device = target(port, NX, "nxapi", ("vlans", FIRST, ABSENT))
            with APISession(device, USER, PASSWORD, context, 7, 65536) as client:
                self.attempts(client, lambda k: k)
        self.assertEqual(
            [json.loads(r[3])["ins_api"]["input"] for r in requests], list(replies)[:2]
        )

    def test_incomplete_prerequisite_and_wrong_vlan_are_distinct_failures(self):
        for outcome in ("failed_list", "wrong_section", "duplicate"):
            replies = answers(NX)
            list_cmd = command_for(NX, "vlans")
            if outcome == "failed_list":
                replies[list_cmd] = b""
            elif outcome == "wrong_section":
                replies[command_for(NX, FIRST)] = raw(NX, SECOND)
            else:
                lines = raw(NX, "vlans").splitlines()
                replies[list_cmd] += (
                    next(line for line in lines if line.startswith(b"10 ")) + b"\n"
                )
            with self.subTest(outcome=outcome), LocalShell(replies) as server:
                pins = self.base / f"key-{outcome}"
                server.write_pins(pins)
                device = Device("simulation", LOCAL, NX, KEYS, server.port)
                folder = self.base / outcome
                snap = run(
                    [device], SSH(server.username, server.password, pins, 7), folder
                )
                self.assertEqual(verify(folder), snap)
                records = snap["devices"][0]["results"]
                if outcome == "failed_list":
                    self.assertEqual(server.commands, [list_cmd])
                    self.assertTrue(
                        all(
                            row["error"] == "vlan_inventory_unavailable"
                            for row in records[1:]
                        )
                    )
                elif outcome == "wrong_section":
                    self.assertEqual(server.commands, list(replies))
                    self.assertEqual(records[1]["error"], "vlan_scope_mismatch")
                    self.assertEqual(records[1]["sha256"], digest(raw(NX, SECOND)))
                    self.assertFalse(records[1]["rows"])
                    self.assertEqual(records[-1]["status"], "ok")
                else:
                    self.assertEqual(
                        server.commands, [list_cmd, command_for(NX, SECOND)]
                    )
                    self.assertEqual(records[1]["error"], "vlan_ambiguous")
                    self.assertEqual(records[-1]["status"], "ok")


if __name__ == "__main__":
    unittest.main()
