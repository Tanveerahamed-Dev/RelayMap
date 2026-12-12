"""Use two successive collections on loopback only. No deployed devices."""

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import seed_history
from relaymap.catalog import command_for
from relaymap.engine import SSH, Network, run, verify
from relaymap.inventory import Device
from relaymap.vendor_api import request_body
from tests.test_seed_history import call
from tests.test_transport import LOCAL, LocalShell
from tests.test_vendor_api import PASSWORD, USER, loopback, make_cert
from tests.test_vlan_wire import serve

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab" / "before"
KEYS = ("version", "arp")


def responses(profile, owner):
    return {
        command_for(profile, key): (LAB / owner / f"{key}.txt").read_bytes()
        for key in KEYS
    }


class TwoSessions(LocalShell):
    def _serve(self):
        self.listener.settimeout(12)
        for _ in range(2):
            self.shell.clear()
            super()._serve()


class ReviewedStarts(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pins = self.root / "known_hosts"
        self.pins.write_text(
            "# The independent local seed is deliberately unpinned.\n", encoding="ascii"
        )

    def exercise(self, device, source, change):
        # A separately reviewed original seed is local and has no host key.
        # Host-key preflight stops it before a connection. The chosen device
        # has an independently verified baseline, collected on this listener.
        waiting = replace(device, seed=False)
        fleet = [Device("initial", "127.0.0.2", "cisco_ios", ("version",)), waiting]
        old = self.root / "initial"
        issued = run([device], source(), old)
        self.assertEqual(issued["devices"][0]["status"], "complete")
        review = seed_history.inspect(fleet, old, days=2)
        choice = seed_history.choose(old, review, [device.name])
        change()
        current = self.root / "later"
        snap = run(fleet, source(), current, seed_choice=choice)
        self.assertFalse(snap["devices"][0]["session"]["attempted"])
        self.assertEqual(snap["discovery"][1]["reason"], "history_seed")
        self.assertEqual(verify(current), snap)
        evidence = seed_history.evidence(snap, old)
        self.assertTrue(evidence["basis_replayed"])
        self.assertEqual(evidence["sha256"], choice.expected)
        return snap["devices"][1], evidence["decisions"][0]

    def test_ssh_same_serial_runs_followups(self):
        profile = "cisco_ios"
        replies = responses(profile, "floor-01")
        with TwoSessions(replies) as server:
            server.write_pins(self.pins)
            item = Device("floor-01", LOCAL, profile, KEYS, server.port)
            row, evidence = self.exercise(
                item,
                lambda: SSH(server.username, server.password, self.pins, 9),
                lambda: None,
            )
            self.assertEqual(row["status"], "complete")
            self.assertTrue(evidence["confirmed"])
            self.assertEqual(server.commands, list(replies) * 2)
            self.assertEqual(server.auth_attempts, ["password", "password"])

    def test_cli_requires_full_current_selection_before_prompt_and_replays_trusted_basis(
        self,
    ):
        profile = "cisco_ios"
        replies = responses(profile, "floor-01")
        with TwoSessions(replies) as server:
            server.write_pins(self.pins)
            item = Device("floor-01", LOCAL, profile, KEYS, server.port)
            old = self.root / "observed"
            run([item], SSH(server.username, server.password, self.pins, 9), old)
            inventory = self.root / "fleet.json"
            fleet = [
                Device("initial", "127.0.0.2", profile, ("version",)),
                replace(item, seed=False),
            ]
            inventory.write_text(
                json.dumps({"devices": [d.record() for d in fleet]}), encoding="utf8"
            )
            args = [
                inventory,
                "--seed-from",
                old,
                "--seed-days",
                "3",
                "--seed-device",
                item.name,
            ]
            plan = call("plan", *args)
            selection = plan["seed_history"]["sha256"]
            self.assertEqual(list(plan["devices"][1]["commands"]), ["version"])
            self.assertEqual(
                list(plan["devices"][1]["after_identity_confirmation"]), ["arp"]
            )
            out = self.root / "approved"
            cmd = [
                "collect",
                *args,
                "--known-hosts",
                self.pins,
                "--username",
                server.username,
                "--out",
                out,
            ]
            with patch(
                "relaymap.cli.getpass.getpass",
                side_effect=AssertionError("no prompt before approval"),
            ):
                self.assertIn("--seed-sha256", call(*cmd, code=1))
                self.assertIn(
                    "digest mismatch", call(*cmd, "--seed-sha256", "0" * 64, code=1)
                )
            self.assertEqual(server.commands, list(replies))
            self.assertFalse(out.exists())
            with patch("relaymap.cli.getpass.getpass", return_value=server.password):
                summary = call(*cmd, "--seed-sha256", selection, code=2)
            self.assertEqual(summary["seed_sha256"], selection)
            self.assertEqual(summary["identity_confirmed"], 1)
            self.assertEqual(server.commands, list(replies) * 2)
            self.assertEqual(verify(out)["seed_history"]["sha256"], selection)

    def test_ssh_changed_serial_stops_before_second_command(self):
        profile = "cisco_ios"
        replies = responses(profile, "floor-01")
        with TwoSessions(replies) as server:
            server.write_pins(self.pins)
            item = Device("floor-01", LOCAL, profile, KEYS, server.port)
            row, evidence = self.exercise(
                item,
                lambda: SSH(server.username, server.password, self.pins, 9),
                lambda: replies.update(responses(profile, "floor-02")),
            )
            self.assertEqual(
                server.commands, [*replies, command_for(profile, "version")]
            )
            self.assertEqual(
                [r["delivery"] for r in row["results"]], ["sent", "not_sent"]
            )
            self.assertEqual(evidence["error"], "history_serial_changed")
            self.assertEqual(evidence["after_version"], 0)
            self.assertFalse((self.root / "later" / "raw" / "1-arp.bin").exists())

    def test_tls_nxapi_with_changed_serial_sends_only_version(self):
        profile = "cisco_nxos"
        replies = responses(profile, "core-01")
        version = command_for(profile, "version")
        context, ca = make_cert(self.root)

        def change():
            assert b"SIMCORE0001" in replies[version]
            replies[version] = replies[version].replace(b"SIMCORE0001", b"SIMCORE0002")

        with loopback(context, serve(replies)) as (port, requests):
            item = Device("core-01", LOCAL, profile, KEYS, port, transport="nxapi")
            row, evidence = self.exercise(
                item, lambda: Network(USER, PASSWORD, self.pins, 9, ca_file=ca), change
            )
        self.assertEqual(
            [p[3] for p in requests],
            [request_body("nxapi", key) for key in (*KEYS, "version")],
        )
        self.assertEqual(
            [json.loads(p[3])["ins_api"]["input"] for p in requests],
            [*replies, version],
        )
        self.assertEqual([r["delivery"] for r in row["results"]], ["sent", "not_sent"])
        self.assertEqual(evidence["error"], "history_serial_changed")
        self.assertFalse((self.root / "later" / "raw" / "1-arp.json").exists())
