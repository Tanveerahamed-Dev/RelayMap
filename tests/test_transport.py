"""Loopback SSH simulation only. No device output or CLI acceptance is implied."""

import logging
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import paramiko

from relaymap.transport import SSHSession, TransportError, _read

# ntc-templates 9.1.0 templates/index, cisco_ios_show_version.textfsm
VERSION = "show version"
LOCAL = "127.0.0.1"
PROMPT = b"simulated# "
_SERVER_LOG = logging.getLogger(__name__ + ".simulator")
_SERVER_LOG.addHandler(logging.NullHandler())
_SERVER_LOG.propagate = False


class LocalShell(paramiko.ServerInterface):
    """One ephemeral SSH server on loopback. Replies are opaque simulated bytes."""

    username = "simulation"
    password = "loopback-only"

    def __init__(self, replies, *, echo=True, stall_pty=False):
        self.replies, self.echo, self.stall_pty = replies, echo, stall_pty
        self.key = paramiko.RSAKey.generate(2048)
        self.commands = []
        self.auth_attempts = []
        self.shell = threading.Event()
        self.done = threading.Event()
        self.error = None
        self.listener = socket.socket()
        self.listener.bind((LOCAL, 0))
        self.port = self.listener.getsockname()[1]
        self.listener.listen(1)
        self.listener.settimeout(4)

    def write_pins(self, path, key=None, hashed=False):
        target = f"[{LOCAL}]:{self.port}"
        if hashed:
            target = paramiko.HostKeys.hash_host(target)
        pins = paramiko.HostKeys()
        key = key or self.key
        pins.add(target, key.get_name(), key)
        pins.save(str(path))

    def get_allowed_auths(self, username):
        return "keyboard-interactive"

    def check_auth_password(self, username, password):
        self.auth_attempts.append("password")
        if username == self.username and password == self.password:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_auth_interactive(self, username, submethods):
        self.auth_attempts.append("interactive")
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        if self.stall_pty:
            self.done.wait(5)
            return False
        return True

    def check_channel_shell_request(self, channel):
        self.shell.set()
        return True

    def _serve(self):
        try:
            conn, _ = self.listener.accept()
            with conn, paramiko.Transport(conn) as server:
                # Client termination is expected on failed exchanges.
                server.set_log_channel(_SERVER_LOG.name)
                server.add_server_key(self.key)
                server.start_server(server=self)
                channel = server.accept(4)
                if channel is None or not self.shell.wait(4):
                    return
                channel.settimeout(5)
                channel.sendall(b"Simulation only\r\n" + PROMPT)
                pending = b""
                while chunk := channel.recv(1024):
                    pending += chunk
                    while b"\n" in pending:
                        wire, pending = pending.split(b"\n", 1)
                        command = wire.decode("ascii")
                        self.commands.append(command)
                        reply = self.replies[command]
                        if self.echo:
                            channel.sendall(wire + b"\r\n")
                        if reply is None:
                            return
                        if callable(reply):
                            reply(channel)
                            continue
                        channel.sendall(reply)
                        if reply and not reply.endswith(b"\n"):
                            channel.sendall(b"\r\n")
                        channel.sendall(PROMPT)
        except (OSError, EOFError):
            # The client closes its socket on every failed exchange.
            pass
        except Exception as exc:  # noqa: BLE001 - re-raised on the test thread
            self.error = exc

    def __enter__(self):
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, typ, exc, traceback):
        self.done.set()
        self.listener.close()
        self.thread.join(6)
        if typ is None:
            if self.thread.is_alive():
                raise AssertionError("Loopback server did not stop")
            if self.error:
                raise self.error


class TransportTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.pins = Path(td.name) / "known_hosts"

    def connect(self, server, *, password=None, limit=65536, timeout=3):
        return SSHSession(LOCAL, server.port, server.username, password or server.password,
                          self.pins, timeout, limit)

    def test_success_no_probes_exact_bytes_and_single_authentication(self):
        output = b"  synthetic  \r\n" + b"x" * 33000 + b"\xff\r\n" + PROMPT + b"middle\n"
        with LocalShell({VERSION: output}) as server:
            server.write_pins(self.pins, hashed=True)
            before = self.pins.read_bytes()
            with self.connect(server) as client:
                for _ in range(2):
                    self.assertEqual(client.run(VERSION), output)
            self.assertEqual(self.pins.read_bytes(), before)
            with self.assertRaisesRegex(TransportError, "^session_closed$"):
                client.run(VERSION)
        self.assertEqual(server.commands, [VERSION, VERSION])
        self.assertEqual(server.auth_attempts, ["password"])

    def test_no_echo_preserves_unrelated_first_line(self):
        with LocalShell({VERSION: b"first\r\nsecond\r\n"}, echo=False) as server:
            server.write_pins(self.pins)
            with self.connect(server) as client:
                self.assertEqual(client.run(VERSION), b"first\r\nsecond\r\n")

    def test_refuse_invalid_host_or_missing_pin_before_socket_creation(self):
        with patch("relaymap.transport.socket.socket") as create:
            for host in ("localhost", "0.0.0.0", "::", "224.1.2.3", "127.0.0.0/8"):
                with self.assertRaisesRegex(TransportError, "^invalid_host$"):
                    SSHSession(host, 22, "test", "test", self.pins, 1, 1024)
            for content, code in (("", "unknown_host_key"),
                                  ("@revoked", "invalid_known_hosts"),
                                  ("malformed", "invalid_known_hosts")):
                self.pins.write_text(content, encoding="utf-8")
                with (
                    self.assertRaisesRegex(TransportError, f"^{code}$"),
                    SSHSession(LOCAL, 22, "test", "test", self.pins, 1, 1024),
                ):
                    self.fail("untrusted host accepted")
            create.assert_not_called()

    def test_conflicting_plain_and_hashed_keys_fail_before_connect(self):
        plain = paramiko.RSAKey.generate(2048)
        hidden = paramiko.RSAKey.generate(2048)
        pins = paramiko.HostKeys()
        pins.add(LOCAL, plain.get_name(), plain)
        pins.add(paramiko.HostKeys.hash_host(LOCAL), hidden.get_name(), hidden)
        pins.save(str(self.pins))
        with patch("relaymap.transport.socket.socket") as create:
            with (
                self.assertRaisesRegex(TransportError, "^invalid_known_hosts$"),
                SSHSession(LOCAL, 22, "test", "test", self.pins, 1, 1024),
            ):
                self.fail("conflicting keys accepted")
            create.assert_not_called()

    def test_mismatch_before_authentication(self):
        with LocalShell({}) as server:
            server.write_pins(self.pins, key=paramiko.RSAKey.generate(2048))
            with (
                self.assertRaisesRegex(TransportError, "^host_key_mismatch$"),
                self.connect(server),
            ):
                self.fail("incorrect host key accepted")
        self.assertFalse(server.auth_attempts)

    def test_password_failure_never_tries_interactive_or_logs_secret(self):
        with LocalShell({}) as server:
            server.write_pins(self.pins)
            with (
                self.assertNoLogs("relaymap", "DEBUG"), self.assertRaises(TransportError) as caught,
                self.connect(server, password="incorrect"),
            ):
                self.fail("incorrect password accepted")
        self.assertEqual(caught.exception.code, "authentication_failed")
        self.assertEqual(str(caught.exception), "authentication_failed")
        self.assertEqual(server.auth_attempts, ["password"])

    def test_line_break_cannot_send_two_commands(self):
        with LocalShell({}) as server:
            server.write_pins(self.pins)
            with (
                self.connect(server) as client,
                self.assertRaisesRegex(TransportError, "^invalid_command$"),
            ):
                client.run(VERSION + "\n" + VERSION)
        self.assertFalse(server.commands)

    def test_incomplete_responses_invalidate_the_session(self):
        cases = (
            (None, "disconnected"),
            (b"x" * 500, "output_limit"),
            (b"partial\n--More--", "pager"),
            (lambda channel: channel.sendall(b"partial\r\nchanged#"), "timeout"),
        )
        for reply, code in cases:
            with self.subTest(code=code), LocalShell({VERSION: reply}) as server:
                server.write_pins(self.pins)
                with self.connect(server, limit=256, timeout=1.5) as client:
                    with self.assertRaisesRegex(TransportError, f"^{code}$"):
                        client.run(VERSION)
                    with self.assertRaisesRegex(TransportError, "^session_closed$"):
                        client.run(VERSION)
                self.assertEqual(server.commands, [VERSION])

    def test_pty_handshake_hard_deadline(self):
        with LocalShell({}, stall_pty=True) as server:
            server.write_pins(self.pins)
            start = time.monotonic()
            with (
                self.assertRaisesRegex(TransportError, "^timeout$"),
                self.connect(server, timeout=1),
            ):
                self.fail("stalled PTY accepted")
            self.assertLess(time.monotonic() - start, 3)
            self.assertEqual(server.auth_attempts, ["password"])

    def test_watchdog_shutdown_is_timeout_even_before_clock_tick(self):
        client = SSHSession(LOCAL, 22, "test", "test", self.pins, 1, 1024)
        client._ssh = paramiko
        with (
            patch("relaymap.transport.threading.Timer") as timer,
            patch("relaymap.transport._abort") as abort,
            patch("relaymap.transport.time.monotonic", return_value=10),
            self.assertRaisesRegex(TransportError, "^timeout$"),
            client._bounded(),
        ):
            timer.call_args.args[1]()
            abort.assert_called_once()
            raise OSError("watchdog closed socket")
        timer.return_value.join.assert_called_once()

    def test_fragmented_pager_or_prompt_without_waiting_for_real_io(self):
        class Chunks:
            def __init__(self, *parts):
                self.parts = iter(parts)

            def settimeout(self, timeout):
                pass

            def recv(self, nbytes):
                chunk = next(self.parts, None)
                if chunk is None:
                    raise TimeoutError
                return chunk

        with self.assertRaisesRegex(TransportError, "^pager$"):
            _read(Chunks(b"--- Mo", b"re ---"), 128, time.monotonic() + 1)
        prompt, body = _read(Chunks(b"aaa\nsim", b"ulated#", b" later\n", PROMPT),
                             128, time.monotonic() + 1, PROMPT.strip())
        self.assertEqual(prompt, PROMPT.strip())
        self.assertEqual(body, b"aaa\nsimulated# later\n")
