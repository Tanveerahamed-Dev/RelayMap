"""Ephemeral identities and loopback-only account binding. No workstation SSH keys used."""

import gc
import io
import json
import queue
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import paramiko
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from relaymap import desktop
from relaymap.accounts import KEY, PASSWORD, Login
from relaymap.catalog import COMMANDS
from relaymap.cli import main
from relaymap.connections import connections
from relaymap.engine import BoundNetwork, digest, encode, recover, run, verify
from relaymap.inventory import Device
from tests.test_catalog import NX
from tests.test_transport import LocalShell
from tests.test_vendor_api import PASSWORD as API_PASS
from tests.test_vendor_api import USER, encoded, loopback, make_cert, nx_reply

HOST1 = "127.0.0.1"
HOST2 = "127.0.0.2"
USER1 = "test-only-ops-west"
USER2 = "test-only-ops-east"
SECRET = "simulation-lab-secret"
PHRASE = "ephemeral-test-key-phrase"
CMD = COMMANDS["cisco_nxos"]["version"]


def identity(folder, private=None, password=PHRASE):
    """Generate a temporary encrypted OpenSSH file under the test directory only."""
    if private is None:
        private = ed25519.Ed25519PrivateKey.generate()
    path = folder / "synthetic-identity"
    path.write_bytes(
        private.private_bytes(
            ser.Encoding.PEM,
            ser.PrivateFormat.OpenSSH,
            ser.BestAvailableEncryption(password.encode())
            if password
            else ser.NoEncryption(),
        )
    )
    public = private.public_key().public_bytes(
        ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH
    )
    return path, public


class KeyServer(LocalShell):
    def __init__(self, approved):
        super().__init__({CMD: NX})
        self.approved = approved

    def get_allowed_auths(self, username):
        return "publickey"

    def check_auth_publickey(self, username, key):
        self.auth_attempts.append("publickey")
        encoded_key = f"{key.get_name()} {key.get_base64()}".encode()
        return (
            paramiko.AUTH_SUCCESSFUL
            if username == USER1 and encoded_key == self.approved
            else paramiko.AUTH_FAILED
        )


def key_device(server):
    return Device(
        "west",
        HOST1,
        "cisco_nxos",
        ("version",),
        server.port,
        account="west_ops",
        auth_method=KEY,
    )


class AccountWireTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.pins = self.root / "pins"
        self.dest = self.root / "run"

    def assert_private(self, root, extra=()):
        forbidden = [
            USER1,
            USER2,
            SECRET,
            PHRASE,
            API_PASS,
            "synthetic-identity",
            str(self.root),
            *extra,
        ]
        for file in root.rglob("*"):
            if file.is_file():
                data = file.read_bytes()
                for marker in forbidden:
                    self.assertNotIn(marker.encode(), data, file.name)

    @unittest.skipUnless(desktop.tk, "Tk unavailable")
    def test_hidden_review_and_worker_use_verified_login_and_clear_it_after_run(self):
        root = desktop.tk.Tk()
        root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        path, public = identity(self.root)
        pending = KeyServer(public)
        pending.listener.settimeout(25)
        with pending as server:
            server.write_pins(self.pins)
            device = key_device(server)
            config = self.root / "devices.json"
            config.write_text(json.dumps({"devices": [device.record()]}))
            plan = desktop.prepare(desktop.LIVE, config, self.pins, self.root)
            self.assertIn("trust entry present", desktop.preview(plan))

            def hidden(dialog, parent, title):
                desktop.tk.Toplevel.__init__(dialog, parent)
                dialog.withdraw()
                frame = desktop.ttk.Frame(dialog)
                frame.pack()
                dialog.body(frame)
                dialog.buttonbox()
                self.assertTrue(dialog.last)
                self.assertTrue(dialog.key_based)
                dialog.user.insert(0, USER1)
                dialog.key_path.set(str(path))
                dialog.secret.insert(0, PHRASE)
                self.assertTrue(dialog.validate())
                dialog.apply()
                self.assertFalse(dialog.secret.get())
                dialog.destroy()

            with patch("tkinter.simpledialog.Dialog.__init__", hidden):
                logins = desktop.approve(root, plan)
            self.assertFalse(server.auth_attempts)
            self.assertFalse(plan.output.exists())
            path.write_bytes(b"changed input")
            channel = queue.Queue()
            desktop.worker(channel, threading.Event(), plan=plan, credentials=logins)
            events = list(channel.queue)
            self.assertEqual(events[-1], ("verified", (plan.output, 1, 1)))
            for value in (PHRASE, USER1, path.name):
                self.assertNotIn(value, repr(events))
            self.assertEqual(server.auth_attempts, ["publickey"])
            self.assertEqual(server.commands, [CMD])
            with self.assertRaises(ValueError):
                logins["west_ops"].value(KEY, "ssh")
        self.assertEqual(verify(plan.output)["devices"][0]["status"], "complete")
        self.assert_private(plan.output)

    def test_three_key_families_over_ssh_known_host_then_one_public_key(self):
        for kind, private in (
            ("ed25519", ed25519.Ed25519PrivateKey.generate()),
            ("rsa", rsa.generate_private_key(65537, 2048)),
            ("ecdsa", ec.generate_private_key(ec.SECP256R1())),
        ):
            with self.subTest(kind=kind):
                path, public = identity(self.root, private)
                login = Login(USER1, PHRASE, key_file=path)
                with KeyServer(public) as server:
                    server.write_pins(self.pins)
                    devices = [key_device(server)]
                    source = BoundNetwork(devices, {"west_ops": login}, self.pins, 6)
                    # A replaced file cannot substitute a different identity after preflight.
                    path.write_bytes(b"unavailable")
                    snap = run(devices, source, self.root / kind)
                    self.assertEqual(server.auth_attempts, ["publickey"])
                    self.assertEqual(server.commands, [CMD])
                self.assertEqual(verify(self.root / kind), snap)
                self.assertEqual(snap["devices"][0]["status"], "complete")
                self.assertEqual(snap["devices"][0]["auth_method"], KEY)
                self.assert_private(self.root / kind, [public.split()[1].decode()])
                with self.assertRaises(ValueError):
                    login.value(KEY, "ssh")

    def test_rejected_public_key_does_not_fall_back_or_try_another_account(self):
        path, _ = identity(self.root)
        with KeyServer(b"no-approved-identity") as server:
            server.write_pins(self.pins)
            devices = [key_device(server)]
            source = BoundNetwork(
                devices, {"west_ops": Login(USER1, PHRASE, key_file=path)}, self.pins, 6
            )
            snap = run(devices, source, self.dest)
            self.assertEqual(server.auth_attempts, ["publickey"])
            self.assertFalse(server.commands)
        self.assertEqual(verify(self.dest), snap)
        self.assertEqual(
            snap["devices"][0]["session"]["error"], "authentication_failed"
        )
        self.assert_private(self.dest)

    def test_host_key_mismatch_prevents_user_key_submission(self):
        path, public = identity(self.root)
        with KeyServer(public) as server:
            server.write_pins(self.pins, key=paramiko.RSAKey.generate(2048))
            devices = [key_device(server)]
            source = BoundNetwork(
                devices, {"west_ops": Login(USER1, PHRASE, key_file=path)}, self.pins, 6
            )
            snap = run(devices, source, self.dest)
            self.assertEqual(server.auth_attempts, [])
            self.assertFalse(server.commands)
        self.assertEqual(snap["devices"][0]["session"]["error"], "host_key_mismatch")
        self.assertEqual(verify(self.dest), snap)

    def test_mixed_accounts_use_distinct_local_servers_and_cli_never_logs_secrets(self):
        path, public = identity(self.root)
        second = self.root / "east-pins"
        with (
            KeyServer(public) as west,
            patch("tests.test_transport.LOCAL", HOST2),
            LocalShell({CMD: NX}) as east,
        ):
            east.username = USER2
            east.password = SECRET
            east.write_pins(second)
            with patch("tests.test_transport.LOCAL", HOST1):
                west.write_pins(self.pins)
            with self.pins.open("ab") as pins:
                pins.write(second.read_bytes())
            devices = [
                key_device(west),
                Device(
                    "east",
                    HOST2,
                    "cisco_nxos",
                    ("version",),
                    east.port,
                    account="east_ops",
                ),
            ]
            inventory = self.root / "devices.json"
            inventory.write_text(json.dumps({"devices": [d.record() for d in devices]}))
            with (
                patch("builtins.input", side_effect=[USER1, str(path), USER2]),
                patch("getpass.getpass", side_effect=[PHRASE, SECRET]),
                redirect_stdout(io.StringIO()) as log,
                redirect_stderr(io.StringIO()) as errors,
            ):
                result = main(
                    [
                        "collect",
                        str(inventory),
                        "--out",
                        str(self.dest),
                        "--known-hosts",
                        str(self.pins),
                    ]
                )
            self.assertEqual(result, 0, errors.getvalue())
            self.assertEqual(json.loads(log.getvalue())["parsed"], 2)
            self.assertEqual(west.auth_attempts, ["publickey"])
            self.assertEqual(east.auth_attempts, ["password"])
            self.assertEqual(west.commands, [CMD])
            self.assertEqual(east.commands, [CMD])
            for marker in (USER1, USER2, SECRET, PHRASE, str(path)):
                self.assertNotIn(marker, log.getvalue() + errors.getvalue())
        snap = verify(self.dest)
        self.assertEqual(
            [d["account"] for d in snap["devices"]], ["west_ops", "east_ops"]
        )
        self.assert_private(self.dest)

    def test_resumed_run_only_prompts_for_the_interrupted_account(self):
        second = self.root / "east-pins"
        with patch("tests.test_transport.LOCAL", HOST2):
            pending = LocalShell({CMD: NX})
            pending.listener.settimeout(25)
        with (
            LocalShell({CMD: NX}) as west,
            patch("tests.test_transport.LOCAL", HOST2),
            pending as east,
        ):
            east.username = USER2
            east.password = SECRET
            east.write_pins(second)
            with patch("tests.test_transport.LOCAL", HOST1):
                west.write_pins(self.pins)
            with self.pins.open("ab") as pins:
                pins.write(second.read_bytes())
            devices = [
                Device(
                    "west",
                    HOST1,
                    "cisco_nxos",
                    ("version",),
                    west.port,
                    account="west_ops",
                ),
                Device(
                    "east",
                    HOST2,
                    "cisco_nxos",
                    ("version",),
                    east.port,
                    account="east_ops",
                ),
            ]
            logins = {
                "west_ops": Login(west.username, west.password),
                "east_ops": Login(USER2, SECRET),
            }
            stop = threading.Event()

            def after_first(i, device):
                self.assertEqual(i, 0)
                stop.set()

            source = BoundNetwork(devices, logins, self.pins, 6)
            with self.assertRaises(InterruptedError):
                run(
                    devices,
                    source,
                    self.dest,
                    workers=1,
                    progress=after_first,
                    stop=stop,
                )
            self.assertEqual(west.commands, [CMD])
            self.assertFalse(east.auth_attempts)
            parent = self.root / "recovery"
            original = recover(self.dest, parent)
            new = self.root / "continued"
            inventory = self.root / "devices.json"
            inventory.write_text(json.dumps({"devices": [d.record() for d in devices]}))
            with (
                patch("builtins.input", side_effect=[USER2]) as names,
                patch("getpass.getpass", side_effect=[SECRET]) as passwords,
                redirect_stdout(io.StringIO()) as log,
                redirect_stderr(io.StringIO()) as errors,
            ):
                result = main(
                    [
                        "collect",
                        str(inventory),
                        "--out",
                        str(new),
                        "--known-hosts",
                        str(self.pins),
                        "--continue-from",
                        str(parent),
                        "--parent-sha256",
                        digest(encode(original)),
                    ]
                )
            self.assertEqual(result, 0, errors.getvalue())
            names.assert_called_once()
            passwords.assert_called_once()
            self.assertNotIn("west_ops", errors.getvalue())
            self.assertIn("east_ops", errors.getvalue())
            self.assertEqual(json.loads(log.getvalue())["retained"], 1)
            self.assertEqual(west.auth_attempts, ["password"])
            self.assertEqual(east.auth_attempts, ["password"])
            self.assertEqual(east.commands, [CMD])
        saved = verify(new)
        self.assertEqual(saved["devices"][0], original["devices"][0])
        old, current = connections(saved)["accounts"]
        self.assertEqual(
            (old["retained"], old["authenticated"], old["attempted"]), (1, 0, 0)
        )
        self.assertEqual(
            (current["retained"], current["authenticated"], current["attempted"]),
            (0, 1, 1),
        )
        self.assert_private(new)

    def test_account_bound_tls_uses_the_reviewed_group(self):
        ctx, ca = make_cert(self.root)

        def respond(_):
            return 200, "text/json", encoded(nx_reply(NX.decode(), CMD))

        with loopback(ctx, respond) as (port, requests):
            devices = [
                Device(
                    "api",
                    HOST1,
                    "cisco_nxos",
                    ("version",),
                    port,
                    transport="nxapi",
                    account="api_read",
                )
            ]
            login = Login(USER, API_PASS)
            source = BoundNetwork(devices, {"api_read": login}, None, 6, ca_file=ca)
            snap = run(devices, source, self.dest)
        self.assertEqual(len(requests), 1)
        self.assertTrue(requests[0][1])
        self.assertEqual(verify(self.dest), snap)
        self.assertEqual(snap["devices"][0]["status"], "complete")
        self.assert_private(self.dest)
        with self.assertRaises(ValueError):
            login.value(PASSWORD, "nxapi")

    def test_password_reflection_is_discarded_on_both_transports(self):
        with LocalShell({CMD: NX + b"\n" + SECRET.encode()}) as server:
            server.password = SECRET
            server.write_pins(self.pins)
            devices = [
                Device(
                    "east",
                    HOST1,
                    "cisco_nxos",
                    ("version",),
                    server.port,
                    account="east_ops",
                )
            ]
            cli = BoundNetwork(
                devices, {"east_ops": Login(server.username, SECRET)}, self.pins, 6
            )
            snap = run(devices, cli, self.dest)
            self.assertEqual(server.auth_attempts, ["password"])
        event = snap["devices"][0]["results"][0]
        self.assertEqual(event["error"], "credential_reflected")
        self.assertIsNone(event["sha256"])
        self.assert_private(self.dest)
        self.assertEqual(snap, verify(self.dest))
        ctx, ca = make_cert(self.root)

        def echo(_):
            return (
                200,
                "text/json",
                encoded(nx_reply(NX.decode() + "\n" + API_PASS, CMD)),
            )

        with loopback(ctx, echo) as (port, requests):
            devices = [
                Device(
                    "api",
                    HOST1,
                    "cisco_nxos",
                    ("version",),
                    port,
                    transport="nxapi",
                    account="api_read",
                )
            ]
            api = BoundNetwork(
                devices, {"api_read": Login(USER, API_PASS)}, None, 6, ca_file=ca
            )
            snap = run(devices, api, self.root / "api")
        self.assertEqual(len(requests), 1)
        event = snap["devices"][0]["results"][0]
        self.assertEqual(event["error"], "api_credential_reflected")
        self.assertIsNone(event["sha256"])
        self.assert_private(self.root / "api")
        self.assertEqual(snap, verify(self.root / "api"))
