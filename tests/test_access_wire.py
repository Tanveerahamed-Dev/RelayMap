"""Only pinned, ephemeral loopback peers. Compare the recorded request sequence and bytes."""

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from relaymap import activity
from relaymap.catalog import COMMANDS
from relaymap.engine import SSH, Network, run, verify
from relaymap.inventory import inventory
from relaymap.vendor_api import request_body
from tests.test_campus_access import AIR, APS, CDP, CORE, EDGE, LEASE, OFF, compact, raw
from tests.test_route_limits_wire import nx_answer
from tests.test_transport import LOCAL, LocalShell
from tests.test_vendor_api import PASSWORD, USER, loopback, make_cert


class Wire(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def ssh(self, d, inputs, label):
        folder = self.home / label
        board = activity.Board()
        with LocalShell(inputs) as server:
            pins = self.home / (label + ".pins")
            server.write_pins(pins)
            target = replace(d, host=LOCAL, port=server.port)
            result = activity.run_with(
                board,
                run,
                [target],
                SSH(server.username, server.password, pins, 10),
                folder,
            )
            self.assertEqual(server.commands, list(inputs))
            self.assertEqual(server.auth_attempts, ["password"])
        self.assertEqual(verify(folder), result)
        self.assertEqual(
            [r["command"] for r in result["devices"][0]["results"]], list(inputs)
        )
        self.assertEqual(
            [e.slot for e in board.frame().recent if e.stage == "command_pending"],
            list(range(1, len(inputs) + 1)),
        )
        for r in result["devices"][0]["results"]:
            body = inputs[r["command"]].rstrip(b"\n")
            self.assertEqual(
                (folder / "raw" / ("0-" + r["dataset"] + ".bin"))
                .read_bytes()
                .rstrip(b"\n"),
                body,
            )
        return result["devices"][0]

    def test_five_selections_in_three_sourced_profiles(self):
        for d in (
            AIR,
            replace(EDGE, datasets=(LEASE, OFF)),
            replace(CORE, datasets=(OFF,)),
        ):
            inputs = {command: raw(d, key) for key, command in d.commands.items()}
            data = self.ssh(d, inputs, d.name)
            self.assertEqual(data["status"], "complete")
            self.assertEqual(len(data["results"]), len(inputs))

    def test_compact_summary_over_ssh_does_not_acquire_a_nonexistent_address(self):
        candidate = replace(AIR, datasets=(APS,))
        data = self.ssh(candidate, {candidate.commands[APS]: compact()}, "compact")
        self.assertNotIn("ip_address", data["results"][0]["rows"][0])
        self.assertNotIn(
            "synthetic-hidden-label",
            (self.home / "compact" / "report.html").read_text("utf8"),
        )

    def test_held_display_does_not_prevent_remaining_requests_or_create_commands(self):
        value = raw(AIR, APS).replace(b"APs: 5", b"APs: 7")
        data = self.ssh(
            AIR, {AIR.commands[APS]: value, AIR.commands[CDP]: raw(AIR, CDP)}, "partial"
        )
        summary, cdp = data["results"]
        self.assertEqual(summary["status"], "failed")
        self.assertEqual(summary["error"], "incomplete_output")
        self.assertTrue(summary["sha256"])
        self.assertEqual(cdp["status"], "ok")
        self.assertEqual(data["status"], "partial")

    def test_reviewed_catalyst_branch_cannot_request_the_other_spelling(self):
        (d,) = inventory(
            {
                "devices": [
                    {
                        "name": "branch",
                        "platform": "auto",
                        "host": "192.0.2.10",
                        "branches": {"cisco_ios": [OFF], "cisco_nxos": [OFF]},
                    }
                ]
            }
        )
        data = self.ssh(
            d,
            {
                COMMANDS["cisco_ios"]["version"]: raw(EDGE, "version"),
                EDGE.commands[OFF]: raw(EDGE, OFF),
            },
            "branch",
        )
        self.assertEqual(data["platform"], EDGE.platform)
        self.assertEqual(data["status"], "complete")
        self.assertNotIn(CORE.commands[OFF], [s["command"] for s in data["results"]])

    def test_nexus_text_path_uses_the_existing_post_writer(self):
        context, ca = make_cert(self.home)
        content = raw(CORE, OFF)
        candidate = replace(CORE, datasets=(OFF,), transport="nxapi")
        dest = self.home / "nx"
        with loopback(context, nx_answer({candidate.commands[OFF]: content})) as (
            port,
            calls,
        ):
            target = replace(candidate, host=LOCAL, port=port)
            data = run([target], Network(USER, PASSWORD, None, 10, ca_file=ca), dest)
        self.assertEqual(verify(dest), data)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][3], request_body("nxapi", OFF))
        self.assertEqual(
            json.loads(calls[0][3])["ins_api"]["input"], CORE.commands[OFF]
        )
        self.assertEqual((dest / "raw" / "0-disabled_ports.bin").read_bytes(), content)
        self.assertEqual(data["devices"][0]["status"], "complete")
