"""Public fixtures and local transports only. No external connections."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap.acquire import digest
from relaymap.catalog import CATALOG, parse
from relaymap.cli import main
from relaymap.connections import connections
from relaymap.engine import SSH, Files, Network, encode, recover, run, verify
from relaymap.inventory import PAGING, Device, identify, inventory, read_json
from relaymap.transport import TransportError, _read
from tests.test_catalog import EOS, IOS, JUNOS, NX
from tests.test_engine import DEMO, FILES
from tests.test_transport import LocalShell
from tests.test_vendor_api import (
    BASIC,
    PASSWORD,
    USER,
    encoded,
    eos_reply,
    loopback,
    make_cert,
    nx_reply,
    target,
)

AUTO = Device("sim", "127.0.0.1", "auto", ("version", "lldp"))
VERSION = CATALOG["cisco_ios"]["version"]
FLOOR = (DEMO / "responses/floor-01/lldp.txt").read_bytes()


class Transactions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "run"
        self.pins = self.root / "pins"

    def via_ssh(self, device, replies, password=None, destination=None):
        destination = destination or self.out
        with LocalShell(replies) as server:
            server.write_pins(self.pins)
            d = replace(device, port=server.port)
            source = SSH(server.username, password or server.password, self.pins, 5, login_timeout=4)
            snap = run([d], source, destination)
        self.assertEqual(snap, verify(destination))
        return server.commands, snap

    def test_no_contact_on_missing_pin_and_no_first_command_failure(self):
        self.pins.write_bytes(b"")
        with patch("relaymap.transport.socket.socket") as open_socket:
            run([AUTO], SSH("sim", "simulation", self.pins, 3), self.out)
            open_socket.assert_not_called()
        snap = verify(self.out)
        row = connections(snap)["devices"][0]
        self.assertEqual((row["outcome"], row["attempted"], row["sent"]), ("not_contacted", False, 0))
        self.assertEqual([r["status"] for r in snap["devices"][0]["results"]], ["skipped", "skipped"])
        self.assertEqual(row["error"], "unknown_host_key")

    def test_denied_login_is_not_a_command_attempt(self):
        commands, snap = self.via_ssh(AUTO, {}, password="deliberately-wrong")
        self.assertFalse(commands)
        row = connections(snap)["devices"][0]
        self.assertEqual((row["outcome"], row["attempted"], row["sent"]), ("authentication", True, 0))
        self.assertEqual(row["error"], "authentication_failed")
        self.assertIsInstance(row["login_ms"], int)
        self.assertEqual(snap["settings"]["ssh_login_seconds"], 4)
        self.assertTrue(all(r["delivery"] == "not_sent" and r["captured"] is None
                            for r in snap["devices"][0]["results"]))

    def test_trust_file_edit_does_not_enable_a_new_target_mid_run(self):
        with LocalShell({VERSION: IOS}) as server:
            self.pins.write_bytes(b"")
            source = SSH(server.username, server.password, self.pins, 2)
            server.write_pins(self.pins)
            device = replace(AUTO, port=server.port, datasets=("version",))
            with patch("relaymap.transport.socket.socket") as open_socket:
                snap = run([device], source, self.out)
                open_socket.assert_not_called()
        self.assertEqual(connections(snap)["devices"][0]["error"], "unknown_host_key")

    def test_session_paging_command_has_own_evidence(self):
        for platform, version, message in [
            ("cisco_ios", IOS, b""), ("cisco_nxos", NX, b""),
            ("arista_eos", EOS, b"Pagination disabled.\r\n"),
            ("juniper_junos", JUNOS, b"Screen length set to 0\r\n"),
        ]:
            with self.subTest(platform=platform):
                action = PAGING[platform]
                d = replace(AUTO, platform=platform, datasets=("version",), disable_paging=True)
                dest = self.root / platform
                commands, snap = self.via_ssh(d, {action: message, VERSION: version}, destination=dest)
                self.assertEqual(commands, [action, VERSION])
                row = connections(snap)["devices"][0]
                self.assertEqual(row["sent"], 1)
                self.assertEqual(row["setup"]["sha256"], digest(message))
                self.assertEqual(row["outcome"], "completed")
                (dest / "raw/0-paging.bin").write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "digest mismatch"):
                    verify(dest)

    def test_unconfirmed_paging_aborts_collection_without_issuing_other_commands(self):
        d = replace(AUTO, platform="cisco_ios", disable_paging=True)
        commands, snap = self.via_ssh(d, {PAGING[d.platform]: b"% Invalid input detected\n"})
        self.assertEqual(commands, [PAGING[d.platform]])
        row = connections(snap)["devices"][0]
        self.assertEqual(row["sent"], 0)
        self.assertEqual(row["error"], "unconfirmed_paging_setup")
        self.assertEqual(row["outcome"], "paging")

    def test_junos_pager_fragment_is_caught_before_timeout(self):
        class Parts:
            stream = iter((b"---(mo", b"re)---"))

            def recv(self, _limit):
                return next(self.stream)

            def settimeout(self, _seconds):
                pass

        with self.assertRaisesRegex(TransportError, "pager"):
            _read(Parts(), 54, float("inf"))
        with self.assertRaisesRegex(ValueError, "pager"):
            parse("juniper_junos", "version", JUNOS + b"---(more)---")
        with self.assertRaisesRegex(ValueError, "command_rejected"):
            parse("juniper_junos", "version", JUNOS + b"unknown command.\n")

    def test_version_once_then_only_selected_vendor_branch(self):
        lldp = CATALOG["cisco_ios"]["lldp"]
        commands, snap = self.via_ssh(AUTO, {VERSION: IOS, lldp: FLOOR})
        self.assertEqual(commands, [VERSION, lldp])
        d = snap["devices"][0]
        self.assertEqual((d["declared_platform"], d["platform"]), ("auto", "cisco_ios"))
        self.assertEqual(d["status"], "complete")
        self.assertEqual(connections(snap)["attempted"], 1)
        self.assertEqual(len(snap["links"]), 1)
        self.assertEqual(AUTO.preview()["after_identification"]["juniper_junos"]["lldp"],
                         CATALOG["juniper_junos"]["lldp"])
        self.assertTrue(all(r["elapsed_ms"] >= 0 for r in d["results"]))

    def test_unconfirmed_or_contradictory_platform_stops_session(self):
        tests = [
            (AUTO, b"unknown simulation\n", "unknown_platform"),
            (replace(AUTO, platform="cisco_nxos", confirm_platform=True), IOS, "platform_mismatch"),
        ]
        for device, body, reason in tests:
            with self.subTest(reason=reason):
                sent, snap = self.via_ssh(device, {VERSION: body}, destination=self.root / reason)
                self.assertEqual(sent, [VERSION])
                first, second = snap["devices"][0]["results"]
                self.assertEqual(first["error"], reason)
                self.assertEqual(second["error"], "identification_failed")
                self.assertEqual(second["delivery"], "not_sent")
                self.assertEqual(connections(snap)["devices"][0]["outcome"], "identification")

    def test_ambiguous_version_never_selects_a_fallback(self):
        with patch("relaymap.catalog.parse", return_value=[{}]), self.assertRaisesRegex(ValueError, "ambiguous"):
            identify(IOS)
        for raw, value in [(IOS, "cisco_ios"), (NX, "cisco_nxos"), (EOS, "arista_eos"),
                           (JUNOS, "juniper_junos")]:
            self.assertEqual(identify(raw), value)

    def test_mixed_version_blocks_automatic_and_confirmation_followups(self):
        for n,(device,body) in enumerate((
            (AUTO,IOS+EOS),
            (AUTO,JUNOS+NX),
            (replace(AUTO,platform="cisco_ios",confirm_platform=True),IOS+JUNOS),
            (replace(AUTO,platform="cisco_nxos",confirm_platform=True),NX+EOS),
        )):
            out=self.root/f"mixed-{n}"
            with self.subTest(device=device.platform,order=n):
                sent,snap=self.via_ssh(device,{VERSION:body},destination=out)
                self.assertEqual(sent,[VERSION])
                self.assertEqual(verify(out),snap)
                first,second=snap["devices"][0]["results"]
                self.assertIn(first["error"],{"ambiguous_platform","unknown_platform"})
                self.assertFalse(first["rows"])
                self.assertEqual(second["error"],"identification_failed")
                self.assertEqual(second["delivery"],"not_sent")
                self.assertFalse(second["sha256"])

    def test_no_implicit_setup_on_ordinary_import(self):
        dev = replace(inventory(read_json(DEMO / "inventory.json"))[1], disable_paging=True)
        snap = run([dev], FILES, self.out)
        row = connections(snap)["devices"][0]
        self.assertIsNone(row["setup"])
        self.assertEqual((row["sent"], row["outcome"]), (0, "offline"))
        self.assertEqual(verify(self.out), snap)

    def test_auto_from_files_and_cli_connections(self):
        folder = self.root / AUTO.name
        folder.mkdir()
        (folder / "version.txt").write_bytes(IOS)
        (folder / "lldp.txt").write_bytes(FLOOR)
        snap = run([AUTO], Files(self.root), self.out)
        self.assertEqual(verify(self.out), snap)
        self.assertEqual(snap["devices"][0]["platform"], "cisco_ios")
        with patch("socket.socket", side_effect=AssertionError("offline")), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["identify", str(folder / "version.txt")]), 0)
            self.assertEqual(json.loads(out.getvalue())["matched_profile"], "cisco_ios")
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["connections", str(self.out)]), 0)
            self.assertEqual(json.loads(out.getvalue())["outcomes"], {"offline": 1})

    def test_disallow_incompatible_api_and_identification_settings(self):
        entry = {"name": "test", "host": "192.0.2.1", "platform": "cisco_nxos"}
        for row in [{"transport": "eapi"}, {"transport": "nxapi", "disable_paging": True},
                    {"transport": "https"}, {"transport": []}, {"disable_paging": "yes"},
                    {"platform": "auto", "disable_paging": True}, {"platform": "auto", "transport": "nxapi"},
                    {"platform": "auto", "datasets": ["lldp"]}, {"confirm_platform": True, "datasets": ["arp"]},
                    {"platform": "auto", "datasets": ["version", "cdp"]}, {"payload": {}}]:
            with self.subTest(row=row), self.assertRaises(ValueError):
                inventory({"devices": [{**entry, **row}]})
        self.assertEqual(inventory({"devices": [{**entry, "transport": "nxapi"}]})[0].port, 443)

    def test_api_certificate_rejection_is_pre_dispatch(self):
        server, ca = make_cert(self.root, "192.0.2.9")
        with loopback(server, lambda _: (200, "text/json", b"{}")) as (port, requests):
            device = target(port, keys=("version", "arp"))
            snap = run([device], Network(USER, PASSWORD, None, 4, ca_file=ca), self.out)
        self.assertEqual(requests, [])
        self.assertEqual(snap, verify(self.out))
        row = connections(snap)["devices"][0]
        self.assertEqual((row["outcome"], row["error"], row["sent"]), ("tls", "certificate_rejected", 0))

    def test_api_cli_no_credentials_in_snapshot_or_report(self):
        server, ca = make_cert(self.root)
        reply = encoded(nx_reply(NX.decode()))
        with loopback(server, lambda _: (200, "text/json", reply)) as (port, requests):
            d = target(port)
            cfg = self.root / "inventory.json"
            cfg.write_bytes(encode({"devices": [d.record()]}))
            with (
                patch("getpass.getpass", return_value=PASSWORD),
                redirect_stdout(io.StringIO()) as output,
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(main(["collect", str(cfg), "--username", USER, "--ca-file", str(ca),
                                       "--out", str(self.out)]), 0)
            self.assertEqual(json.loads(output.getvalue())["parsed"], 1)
            self.assertEqual(len(requests), 1)
        data = verify(self.out)
        self.assertEqual(data["devices"][0]["results"][0]["http_status"], 200)
        self.assertEqual(data["devices"][0]["results"][0]["api"]["response_sha256"], digest(reply))
        self.assertEqual((self.out / "raw/0-version.bin").read_bytes(), NX)
        self.assertEqual((self.out / "raw/0-version.json").read_bytes(), reply)
        for path in self.out.rglob("*"):
            if path.is_file():
                self.assertNotIn(PASSWORD.encode(), path.read_bytes())
                self.assertNotIn(BASIC.encode(), path.read_bytes())
        (self.out / "raw/0-version.json").write_bytes(reply + b" ")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            verify(self.out)

    def test_api_recovery_and_consistency_checks(self):
        server, ca = make_cert(self.root)
        with loopback(server, lambda r: (200, "application/json", encoded(eos_reply(EOS.decode(), r["id"])))) as (p, _):
            d = target(p, "arista_eos", "eapi")
            snap = run([d], Network(USER, PASSWORD, None, 4, ca_file=ca), self.out)
        self.assertEqual(verify(self.out), snap)
        (self.out / "snapshot.sha256").unlink()
        new = self.root / "recovered"
        with patch("socket.socket", side_effect=AssertionError("offline")):
            recover(self.out, new)
            self.assertTrue(connections(verify(new))["incomplete"])
        path = self.out / "journal/0.json"
        journal = read_json(path)
        journal["results"][0]["api"]["request_sha256"] = "0" * 64
        path.write_bytes(encode(journal))
        with self.assertRaisesRegex(ValueError, "API text or request mismatch"):
            recover(self.out, self.root / "invalid")

    def test_access_denied_is_one_request_and_terminates_remaining_plan(self):
        server, ca = make_cert(self.root)
        with loopback(server, lambda _: (401, "text/plain", b"")) as (p, requests):
            d = target(p, keys=("version", "interfaces", "arp"))
            snap = run([d], Network(USER, PASSWORD, None, 4, ca_file=ca), self.out)
        self.assertEqual(verify(self.out), snap)
        self.assertEqual(len(requests), 1)
        row = connections(snap)["devices"][0]
        self.assertEqual((row["sent"], row["error"]), (1, "api_access_denied"))
        self.assertEqual([g["delivery"] for g in row["gaps"]], ["sent", "not_sent", "not_sent"])
