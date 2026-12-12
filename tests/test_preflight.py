"""Local, explicit trust checks. Never read the current user's SSH configuration."""

import io
import ipaddress
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import paramiko

from relaymap import desktop
from relaymap.cli import main
from relaymap.editor import save_inventory
from relaymap.inventory import Device
from relaymap.preflight import inspect_local
from relaymap.transport import HostPins, TransportError, _pins, pin_target
from tests.test_vendor_api import make_cert


def line(target, key):
    return f"{target} {key.get_name()} {key.get_base64()} simulated-comment\n".encode(
        "ascii"
    )


class TrustReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.first = paramiko.RSAKey.generate(2048)
        cls.second = paramiko.ECDSAKey.generate()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.pins = self.root / "pins"
        self.spec = self.root / "inventory.json"
        self.d1 = Device(
            "core", "192.0.2.1", "cisco_nxos", ("version",), account="Campus"
        )
        self.d2 = replace(self.d1, name="edge", host="192.0.2.2", port=2222, seed=False)
        self.d3 = replace(
            self.d1,
            name="tls",
            host="192.0.2.3",
            port=443,
            transport="nxapi",
            account="Cloud",
        )
        self.devices = [self.d1, self.d2, self.d3]
        save_inventory([d.record() for d in self.devices], self.spec)
        self.enterContext(
            patch(
                "socket.socket",
                side_effect=AssertionError("preflight cannot open a socket"),
            )
        )
        self.enterContext(
            patch(
                "getpass.getpass",
                side_effect=AssertionError("preflight cannot prompt for a secret"),
            )
        )
        self.enterContext(
            patch(
                "builtins.input", side_effect=AssertionError("preflight cannot prompt")
            )
        )

    def test_hashed_literal_and_nonstandard_port_matches_and_no_keys_in_output(self):
        special = pin_target(self.d2.host, self.d2.port)
        self.assertEqual(special, "[192.0.2.2]:2222")
        self.pins.write_bytes(
            line("dummy.invalid," + self.d1.host, self.first)
            + line(paramiko.HostKeys.hash_host(special), self.second)
        )
        _, ca = make_cert(self.root)
        with (
            redirect_stdout(io.StringIO()) as text,
            redirect_stderr(io.StringIO()) as errors,
        ):
            code = main(
                [
                    "preflight",
                    str(self.spec),
                    "--known-hosts",
                    str(self.pins),
                    "--ca-file",
                    str(ca),
                ]
            )
        self.assertEqual(code, 0, errors.getvalue())
        proof = json.loads(text.getvalue())
        self.assertEqual(
            [d["local_trust"] for d in proof["devices"]],
            ["trust_entry_present", "trust_entry_present", "ca_file_loaded"],
        )
        self.assertEqual(
            (proof["attention"], proof["listed"], len(proof["accounts"])), (0, 3, 2)
        )
        for text_value in (
            self.first.get_base64(),
            self.second.get_base64(),
            "simulated-comment",
            str(self.root),
        ):
            self.assertNotIn(text_value, text.getvalue() + errors.getvalue())
        plan = desktop.prepare(
            desktop.LIVE, self.spec, self.pins, self.root, ca_file=ca
        )
        preview = desktop.preview(plan)
        self.assertIn("0 need attention", preview)
        self.assertIn("trust entry present", preview)
        self.assertIn("ca file loaded", preview)
        self.assertNotIn(self.first.get_base64(), preview)
        self.assertFalse(plan.output.exists())

    def test_max_inventory_size_and_local_key_index_are_processed_without_network(self):
        start = ipaddress.IPv6Address("2001:db8::")
        devices = [
            replace(
                self.d1,
                name=f"sample-{i}",
                host=str(start + i),
                account=f"group{i % 8}",
            )
            for i in range(1, 4097)
        ]
        known = b"".join(line(device.host, self.second) for device in devices)
        checked = inspect_local(devices, known_hosts=known)
        self.assertEqual(checked["listed"], 4096)
        self.assertEqual(checked["attention"], 0)
        self.assertEqual(len(checked["accounts"]), 8)
        self.assertTrue(all(group["targets"] == 512 for group in checked["accounts"]))

    def test_missing_pin_bad_port_and_invalid_ca_are_distinct(self):
        absent = inspect_local(self.devices)
        self.assertEqual(absent["attention"], 2)
        self.assertEqual(absent["devices"][0]["local_trust"], "no_known_hosts")
        self.assertEqual(absent["devices"][2]["local_trust"], "system_trust_selected")
        data = line(self.d1.host, self.first) + line(self.d2.host, self.second)
        checked = inspect_local(
            self.devices, known_hosts=data, ca_file=b"bad trust input"
        )
        self.assertEqual(checked["devices"][1]["local_trust"], "unknown_host_key")
        self.assertEqual(checked["devices"][2]["local_trust"], "invalid_ca_file")
        self.assertEqual(checked["attention"], 2)
        self.assertTrue(checked["devices"][1]["conditional"])
        prior = inspect_local(self.devices, known_hosts=data, retained=(1, 2))
        self.assertEqual(prior["attention"], 0)
        self.assertEqual(
            prior["accounts"],
            [{"account": "Campus", "auth_method": "password", "targets": 1}],
        )
        self.assertEqual(
            [d["local_trust"] for d in prior["devices"]][1:], ["retained", "retained"]
        )
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["preflight", str(self.spec)]), 2)
        self.assertEqual(json.loads(out.getvalue())["attention"], 2)

    def test_indexed_and_direct_checks_agree_for_conflicting_duplicate_and_invalid_records(
        self,
    ):
        ip = self.d1.host
        hidden = paramiko.HostKeys.hash_host(ip)
        valid = line(ip, self.first)
        other = paramiko.RSAKey.generate(2048)
        for material, expected in (
            (valid + valid, 1),
            (valid + line(hidden, self.first), 1),
            (valid + line(hidden, self.second), 2),
            (b"\xef\xbb\xbf" + valid, 1),
            (b"# comment only\n", "unknown_host_key"),
            (line(ip + "0", self.first), "unknown_host_key"),
            (line(ip, other) + line(hidden, self.first), "invalid_known_hosts"),
            (valid + b"@revoked blocked\n", "invalid_known_hosts"),
            (b"not-a-key\n" + valid, "invalid_known_hosts"),
            (b"\xff" + valid, "invalid_known_hosts"),
            (
                valid.replace(self.first.get_base64().encode(), b"broken"),
                "invalid_known_hosts",
            ),
        ):
            with self.subTest(expected=expected):
                for arg in (material, HostPins(material)):
                    if isinstance(expected, int):
                        self.assertEqual(len(_pins(paramiko, arg, ip)), expected)
                    else:
                        with self.assertRaisesRegex(TransportError, expected):
                            _pins(paramiko, arg, ip)
                actual = inspect_local([self.d1], known_hosts=material)
                self.assertEqual(actual["attention"], int(isinstance(expected, str)))

    def test_user_file_is_unchanged_and_approvals_are_unchanged_after_snapshot_of_bytes(
        self,
    ):
        original = line(self.d1.host, self.first)
        self.pins.write_bytes(original)
        index = HostPins(self.pins.read_bytes())
        self.assertEqual(
            inspect_local([self.d1], known_hosts=self.pins)["attention"], 0
        )
        self.assertEqual(self.pins.read_bytes(), original)
        self.pins.write_bytes(line(self.d2.host, self.second))
        self.assertEqual(
            _pins(paramiko, index, self.d1.host)[self.first.get_name()], self.first
        )
        self.assertEqual(
            inspect_local([self.d1], known_hosts=self.pins)["attention"], 1
        )
