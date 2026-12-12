"""The actual loopback servers must never see removed commands or identities."""

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap.accounts import Login
from relaymap.catalog import COMMANDS
from relaymap.collection_scope import prepare, save
from relaymap.engine import SSH, BoundNetwork, Network, run, verify
from relaymap.inventory import PAGING, Device
from relaymap.transport import TransportError
from relaymap.vendor_api import APISession, tls_context
from tests.test_scheduling import LAB, cli
from tests.test_transport import LOCAL, LocalShell
from tests.test_vendor_api import PASSWORD, USER, encoded, loopback, make_cert, nx_reply

PROFILE = "cisco_nxos"
COMMAND = COMMANDS[PROFILE]
VERSION = COMMAND["version"]
PORTS = COMMAND["ports"]
ANSWER = (LAB / "before" / "core-01" / "version.txt").read_bytes()
FILTER = {
    "exclude": ["127.0.0.2"],
    "rules": [{"name": "Identity only", "omit": ["ports"]}],
}


def scope(port, transport="ssh", accounts=False):
    active = Device(
        "permitted", LOCAL, PROFILE, ("version", "ports"), port, transport=transport
    )
    inactive = Device("offline", "127.0.0.2", PROFILE, ("version",), port)
    if accounts:
        active = replace(active, account="Visible")
        inactive = replace(inactive, account="Excluded")
    return prepare([active, inactive], FILTER)


class ScopedSessions(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pins = self.base / "pins"
        self.out = self.base / "run"

    def test_restricted_ssh_session_has_only_the_kept_command(self):
        with LocalShell({VERSION: ANSWER}) as server:
            server.write_pins(self.pins)
            selected = scope(server.port)
            source = SSH(server.username, server.password, self.pins, 7)
            self.assertEqual(len(selected), 1)
            with source.session(selected[0], 65536) as ssh:
                self.assertEqual(ssh._approved, {VERSION})
                for omitted in (PORTS, PAGING[PROFILE], COMMAND["lldp"]):
                    with self.assertRaises(TransportError) as error:
                        ssh.run(omitted)
                    self.assertEqual(
                        (error.exception.code, ssh.sent),
                        ("invalid_command", "not_sent"),
                    )
                self.assertEqual(ssh.run(VERSION), ANSWER)
            self.assertEqual(server.commands, [VERSION])
            self.assertEqual(server.auth_attempts, ["password"])

    def test_only_the_in_scope_account_is_required_before_dispatch(self):
        with LocalShell({VERSION: ANSWER}) as server:
            server.write_pins(self.pins)
            selected = scope(server.port, accounts=True)
            path = self.base / "selection.json"
            save(selected, path)
            status, review = cli(
                "preflight",
                path,
                "--known-hosts",
                self.pins,
                "--scope-sha256",
                selected.receipt()["sha256"],
            )
            self.assertEqual(status, 0)
            self.assertEqual(
                [item["device"] for item in review["devices"]], ["permitted"]
            )
            self.assertEqual(server.commands, [])
            credentials = {"Visible": Login(server.username, server.password)}
            client = BoundNetwork(selected, credentials, self.pins, 7)
            actual = run(selected, client, self.out, limits={"per_account": 1})
            self.assertEqual(verify(self.out), actual)
            self.assertEqual(server.commands, [VERSION])
            self.assertEqual(server.auth_attempts, ["password"])
        self.assertEqual(len(actual["inventory"]), 1)
        self.assertEqual(len(actual["schedule"]), 2)
        self.assertEqual([d["account"] for d in actual["inventory"]], ["Visible"])
        for f in self.out.rglob("*"):
            if f.is_file():
                self.assertNotIn(server.password.encode(), f.read_bytes())

    def test_unapproved_scope_change_stops_before_logins_or_output(self):
        first = scope(60000, accounts=True)
        # Identical retained devices do not authorize different filters.
        other = prepare(
            [replace(first[0], datasets=("version", "ports"))],
            {"rules": [{"name": "Similar", "omit": ["ports"]}]},
        )
        self.assertEqual(tuple(first), tuple(other))
        with patch("socket.socket", side_effect=AssertionError("no sessions")):
            credentials = {"Visible": Login("simulation", "unit-test-only")}
            client = BoundNetwork(first, credentials, self.pins, 7)
            with self.assertRaisesRegex(ValueError, "account selection"):
                run(other, client, self.out)
            self.assertFalse(self.out.exists())

    def test_projected_nxapi_session_refuses_removed_key(self):
        server, ca = make_cert(self.base)

        def responder(payload):
            literal = payload["ins_api"]["input"]
            self.assertEqual(literal, VERSION)
            return 200, "text/json", encoded(nx_reply(ANSWER.decode(), literal))

        with loopback(server, responder) as (port, requests):
            selected = scope(port, "nxapi")
            with APISession(
                selected[0], USER, PASSWORD, tls_context(ca), 7, 65536
            ) as api:
                with self.assertRaises(TransportError):
                    api.run("ports")
                self.assertEqual(api.sent, "not_sent")
                self.assertEqual(requests, [])
            data = run(selected, Network(USER, PASSWORD, None, 7, ca_file=ca), self.out)
            self.assertEqual(verify(self.out), data)
            self.assertEqual(len(requests), 1)
            self.assertEqual(json.loads(requests[0][3])["ins_api"]["input"], VERSION)
            self.assertEqual(data["devices"][0]["results"][0]["status"], "ok")

    def test_an_excluded_branch_is_not_unlocked_by_identification(self):
        with LocalShell({VERSION: ANSWER}) as server:
            server.write_pins(self.pins)
            d = Device(
                "sim",
                LOCAL,
                "auto",
                ("version",),
                server.port,
                branches=((PROFILE, ("ports",)),),
            )
            masked = prepare([d], {"rules": [{"name": "No ports", "omit": ["ports"]}]})
            self.assertEqual(masked[0].branches, ((PROFILE, ()),))
            result = run(
                masked, SSH(server.username, server.password, self.pins, 7), self.out
            )
            self.assertEqual(verify(self.out), result)
            self.assertEqual(result["devices"][0]["platform"], PROFILE)
            self.assertEqual(server.commands, [VERSION])
            self.assertEqual(len(result["devices"][0]["results"]), 1)


if __name__ == "__main__":
    unittest.main()
