"""Public index contracts, SSH framing, and multi-line LLDP observations."""

import unittest
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from textfsm import clitable

from relaymap.catalog import COMMANDS, parse, template_files
from relaymap.checks import columns
from relaymap.expanded import COMMANDS as EXTRA
from relaymap.facts import IDENTITY_INPUTS
from relaymap.inventory import DETECTABLE, PAGING, SHARED
from relaymap.topology import circuits, links
from relaymap.transport import SSHSession, TransportError, _matches_prompt
from tests.test_transport import LOCAL, LocalShell


class ContractTests(unittest.TestCase):
    def test_s300_vlans_require_full_cells_and_valid_continuations(self):
        # The 17-character Name and 27-character Ports columns are from the
        # pinned five-column public fixture. Values here are synthetic.
        heading = (
            "Vlan       Name                   Ports                Type     Authorization\n"
            "---- ----------------- --------------------------- ------------ -------------\n"
        )
        name = "Campus-Wireless-A"
        line = f" 171 {name} {'fa1-2,fa4,':27} {'static':^12}   Required\n"
        more = f"     {'trium':18}gi1-2\n"
        self.assertEqual(len(name), 17)
        body = (heading + line + more).encode()
        (record,) = parse("cisco_s300", "vlans", body)
        self.assertEqual(
            record,
            {
                "vlan_id": "171",
                "vlan_name": "Campus-Wireless-Atrium",
                "interfaces": "fa1-2,fa4,gi1-2",
                "type": "static",
                "authorization": "Required",
                "created_by": "",
            },
        )
        # No stale column inference, silent loss or dangling comma.
        for invalid in (
            heading + line,
            heading + more + line,
            heading + line + more[1:],
            heading + line + more + more,
            heading + line + more.replace("gi1-2", "??"),
            heading + line + more.replace("trium", "t\triu"),
            heading + line.replace(name, "Campus".ljust(17)) + more,
            heading + line.replace("fa4,", "fa4 ") + more,
        ):
            with (
                self.subTest(text=invalid),
                self.assertRaisesRegex(ValueError, "^ambiguous_vlan_columns$"),
            ):
                parse("cisco_s300", "vlans", invalid.encode())

    def test_exact_index_mappings(self):
        table = clitable.CliTable("index", str(files("ntc_templates") / "templates"))
        self.assertEqual((len(EXTRA), sum(map(len, EXTRA.values()))), (10, 69))
        for platform, ops in EXTRA.items():
            for key, literal in ops.items():
                with self.subTest(platform=platform, dataset=key):
                    labels = {"Platform": platform, "Command": literal}
                    match = table.index.GetRowMatch(labels)
                    self.assertTrue(match)
                    for field, value in labels.items():
                        self.assertIsNotNone(
                            table.index.compiled[match][field].fullmatch(value)
                        )
                    self.assertEqual(
                        list(template_files(platform, key)),
                        [table.index.index[match]["Template"]],
                    )
        for (platform, key), fields in IDENTITY_INPUTS.items():
            self.assertLessEqual(set(filter(None, fields)), set(columns(platform, key)))

    def test_scoped_commands(self):
        for platform, ops in EXTRA.items():
            client = SSHSession(
                LOCAL, 22, "lab", "test", None, 1, 1024, routing_profile=platform
            )
            expected = set(ops.values())
            if platform == "cisco_s300":
                # Cisco 300 Series CLI guide p.556 and the pinned NTC index.
                self.assertEqual(len(expected), 8)
                expected.add("show interfaces switchport")
                self.assertEqual(len(expected), 9)
            self.assertEqual(client._approved, expected)
            self.assertNotIn(platform, PAGING)
            self.assertNotIn(platform, DETECTABLE)
        client = SSHSession(
            LOCAL, 22, "lab", "test", None, 1, 1024, routing_profile="auto"
        )
        self.assertEqual(
            client._approved, {COMMANDS[p][k] for p in DETECTABLE for k in SHARED}
        )

    def test_prompt_variants_are_scoped(self):
        for profile, prompt in (
            ("aruba_os", b"(host) [mynode] #"),
            ("cisco_wlc_ssh", b"(Cisco Controller) >"),
            ("extreme_exos", b"* example.1 #"),
        ):
            self.assertTrue(_matches_prompt(prompt, None, profile))
            self.assertFalse(_matches_prompt(prompt, None, "cisco_ios"))
        self.assertFalse(
            _matches_prompt(b"(other) >", b"(Cisco Controller) >", "cisco_wlc_ssh")
        )
        self.assertFalse(
            _matches_prompt(b"(host) [different] #", b"(host) [mynode] #", "aruba_os")
        )
        previous = b"* leaf.9 >"
        for bad in (
            previous,
            b"* leaf.11 >",
            b"leaf.10 >",
            b"* leaf.10 #",
            b"* peer.10 >",
            b"* leaf.010 >",
            b"* leaf.10 > data",
        ):
            self.assertFalse(_matches_prompt(bad, previous, "extreme_exos"))
        for mark in (b"#", b">", b"="):
            self.assertTrue(
                _matches_prompt(
                    b"* leaf.10 " + mark, b"* leaf.9 " + mark, "extreme_exos"
                )
            )

    def test_foreign_command_refused_before_sending(self):
        profile = "cisco_wlc_ssh"
        prompt = b"(Cisco Controller) > "
        with (
            TemporaryDirectory() as td,
            patch("tests.test_transport.PROMPT", prompt),
            LocalShell({}) as server,
        ):
            pins = Path(td) / "pins"
            server.write_pins(pins)
            with (
                SSHSession(
                    LOCAL,
                    server.port,
                    server.username,
                    server.password,
                    pins,
                    4,
                    65536,
                    routing_profile=profile,
                ) as client,
                self.assertRaisesRegex(TransportError, "^invalid_command$"),
            ):
                client.run(COMMANDS["hp_comware"]["inventory"])
            self.assertEqual(server.commands, [])

    def test_s300_wrapped_labels_are_one_cell(self):
        # Adjusted, synthetic values in the pinned S300 template's 13/17-column layout.
        raw = (
            b"  Port        Device ID        Port ID       System Name    Capabilities  TTL\n"
            b"--------- ----------------- ------------- ----------------- ------------ -----\n"
            b"gi10      02:00:00:00:00:01 02:00:00:00:0                        O       100\n"
            b"                            0:01\n"
            b"gi11      02:00:00:00:00:02      Gi0      campus-switch-123      B        100\n"
            b"                                          .example\n"
        )
        rows = parse("cisco_s300", "lldp", raw)
        self.assertEqual(rows[1]["neighbor_name"], ["campus-switch-123", ".example"])
        observations = [
            {
                "name": "edge",
                "host": "192.0.2.10",
                "platform": "cisco_s300",
                "session": {},
                "results": [
                    {
                        "dataset": "lldp",
                        "status": "ok",
                        "rows": rows,
                        "sha256": "a" * 64,
                    }
                ],
            }
        ]
        for number, name in enumerate(
            ["None", "campus-switch-123.example", "campus-switch-123"], 11
        ):
            observations.append(
                {"name": name, "host": f"192.0.2.{number}", "results": []}
            )
        a, b = links(observations)
        self.assertEqual(a["remote_port"], "02:00:00:00:00:01")
        self.assertIsNone(a["target"])
        self.assertEqual(b["target"], "campus-switch-123.example")
        self.assertEqual(b["remote_port"], "Gi0")
        self.assertEqual(len(circuits([a, b])), 2)
        rows[1]["neighbor_name"] = ["campus-", "switch-123"]
        rows[1]["neighbor_interface"] = ["Gi", "0"]
        a, b = links(observations)
        self.assertIsNone(b["target"])
        self.assertEqual(b["remote_port"], "")


if __name__ == "__main__":
    unittest.main()
