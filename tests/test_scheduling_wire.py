"""Ephemeral loopback SSH/HTTPS. No authentication against actual equipment."""

import tempfile
import threading
import unittest
from collections import Counter
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap.accounts import Login
from relaymap.engine import BoundNetwork, run, verify
from relaymap.scheduling import summary
from tests.test_account_wire import CMD
from tests.test_catalog import NX
from tests.test_scheduling import sample
from tests.test_transport import LocalShell
from tests.test_vendor_api import PASSWORD, USER, encoded, loopback, make_cert, nx_reply


class LimitWireTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pins = self.root / "pins"
        self.fleet, self.rules = sample()

    def test_two_compatible_servers_enter_together_and_release_before_second_pair(self):
        # Two independent server threads must reach this barrier. Sequential
        # processing or reserving two conflicting slots cannot satisfy the test.
        barrier = threading.Barrier(2)
        seen = []
        active = Counter()
        peak = Counter()
        lock = threading.Lock()
        trust = []
        peers = []
        targets = []
        names = {"Blue": "lab-a", "Green": "lab-b"}

        def answer(i):
            keys = ("all", self.fleet[i].account, "North" if i < 2 else "South")

            def reply(channel):
                with lock:
                    seen.append(i)
                    for key in keys:
                        active[key] += 1
                        peak[key] = max(active[key], peak[key])
                try:
                    barrier.wait(timeout=4)
                    channel.sendall(NX + b"\r\nsimulated# ")
                finally:
                    with lock:
                        for key in keys:
                            active[key] -= 1

            return reply

        with ExitStack() as servers:
            for i, d in enumerate(self.fleet):
                host = "127.0.0." + str(i + 1)
                with patch("tests.test_transport.LOCAL", host):
                    server = LocalShell({CMD: answer(i)})
                    server.listener.settimeout(16)
                    server.username = names[d.account]
                    server.write_pins(self.pins)
                    trust.append(self.pins.read_bytes())
                peers.append(servers.enter_context(server))
                targets.append(replace(d, host=host, port=server.port))
            self.pins.write_bytes(b"".join(trust))
            logins = {
                key: Login(name, LocalShell.password) for key, name in names.items()
            }
            data = run(
                targets,
                BoundNetwork(targets, logins, self.pins, 7),
                self.root / "first",
                limits=self.rules,
                workers=4,
            )
        self.assertEqual(set(seen[:2]), {0, 3})
        self.assertEqual(set(seen[2:]), {1, 2})
        self.assertEqual(
            peak, {"all": 2, "North": 1, "South": 1, "Blue": 1, "Green": 1}
        )
        for server in peers:
            self.assertEqual(server.auth_attempts, ["password"])
            self.assertEqual(server.commands, [CMD])
        self.assertTrue(all(d["results"][0]["status"] == "ok" for d in data["devices"]))
        self.assertEqual(verify(self.root / "first"), data)
        self.assertEqual(summary(data)["peak"], 2)
        self.assertTrue(all(g["peak"] == 1 for g in summary(data)["groups"]))

    def test_slot_is_shared_across_https_and_ssh_with_the_same_account(self):
        order = []

        def respond(packet):
            self.assertEqual(packet["ins_api"]["input"], CMD)
            order.append("nxapi")
            return 200, "text/json", encoded(nx_reply(NX.decode(), CMD))

        def reply(channel):
            order.append("ssh")
            channel.sendall(NX + b"\r\nsimulated# ")

        context, ca = make_cert(self.root)
        with patch("tests.test_transport.LOCAL", "127.0.0.2"):
            peer = LocalShell({CMD: reply})
            peer.username = USER
            peer.password = PASSWORD
            peer.write_pins(self.pins)
        with peer, loopback(context, respond) as (port, requests):
            targets = [
                replace(self.fleet[0], host="127.0.0.1", transport="nxapi", port=port),
                replace(self.fleet[2], host="127.0.0.2", port=peer.port),
            ]
            provider = BoundNetwork(
                targets, {"Blue": Login(USER, PASSWORD)}, self.pins, 7, ca_file=ca
            )
            data = run(
                targets,
                provider,
                self.root / "mixed",
                limits={"per_account": 1},
                workers=4,
            )
        self.assertEqual(len(requests), 1)
        self.assertTrue(requests[0][1])
        self.assertEqual(order, ["nxapi", "ssh"])
        self.assertEqual(peer.auth_attempts, ["password"])
        self.assertEqual(peer.commands, [CMD])
        self.assertTrue(all(d["results"][0]["status"] == "ok" for d in data["devices"]))
        self.assertEqual(
            [(action, i) for action, i, _ in data["schedule"]],
            [("start", 0), ("finish", 0), ("start", 1), ("finish", 1)],
        )
        self.assertEqual(summary(verify(self.root / "mixed"))["peak"], 1)
        nx, ssh = [d["results"][0]["processing"] for d in data["devices"]]
        self.assertGreater(nx["envelope_bytes"], nx["body_bytes"])
        self.assertEqual(ssh["envelope_bytes"], 0)
        self.assertEqual(nx["body_bytes"], len(NX))


if __name__ == "__main__":
    unittest.main()
