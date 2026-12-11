"""Exercise the collector as installed, including its actual SSH transport."""

import copy
import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap.analysis import compare, find, lookup
from relaymap.catalog import CATALOG, parse
from relaymap.cli import main
from relaymap.engine import SSH, Files, digest, encode, recover, run, verify
from relaymap.inventory import Device, inventory, read_json
from relaymap.topology import links
from tests.test_catalog import EOS, EOS_LLDP, JUNOS, JUNOS_LLDP, NX
from tests.test_catalog import IOS as IOS_VERSION
from tests.test_transport import LocalShell

DEMO = Path(__file__).resolve().parents[1] / "examples" / "demo"
FILES = Files(DEMO / "responses")
IOS = "cisco_ios"
# Adapted from ntc-templates v9.1.0 tests/cisco_ios/show_ip_route/cisco_ios_show_ip_route.raw
# (Apache-2.0). Shortened and replaced addresses with documentation ranges.
ROUTES = b"""Gateway of last resort is 198.51.100.1 to network 0.0.0.0

     192.0.2.0/32 is subnetted, 1 subnets
S       192.0.2.1 [1/0] via 198.51.100.1
                [1/0] via 198.51.100.2
"""


class Collector(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "run"
        self.fleet = inventory(read_json(DEMO / "inventory.json"))

    def test_full_demo_offline_and_replay(self):
        with patch("socket.socket", side_effect=AssertionError("offline")):
            snap = run(self.fleet, FILES, self.out)
            self.assertEqual(snap, verify(self.out, expected=digest(encode(snap))))
            self.assertEqual([d["status"] for d in snap["devices"]], ["complete"] * 3 + ["partial"])
            self.assertEqual(len(snap["links"]), 6)
            self.assertEqual(len(list((self.out / "raw").glob("*.bin"))), 19)
            self.assertEqual(sum(len(r["rows"]) for d in snap["devices"] for r in d["results"]), 48)
            self.assertTrue(all(obs["match"] == "management_ip" for obs in snap["links"]))
            self.assertEqual(len(find(snap, "192.0.2.13")["hits"]), 3)
            self.assertEqual(find(snap, "192.0.2.13")["coverage_gaps"][0]["reason"], "missing_capture")
            with self.assertRaises(FileExistsError):
                run(self.fleet, FILES, self.out)

    def test_ssh_full_path_pinned_loopback_no_credentials_in_run(self):
        commands = self.fleet[1].commands
        data = {cmd: (FILES.root / "floor-01" / f"{key}.txt").read_bytes()
                for key, cmd in commands.items()}
        with LocalShell(data) as server:
            pins = self.root / "known_hosts"
            server.write_pins(pins)
            d = replace(self.fleet[1], host="127.0.0.1", port=server.port)
            cfg = self.root / "config.json"
            cfg.write_bytes(encode({"devices": [d.record()]}))
            with patch("getpass.getpass", return_value=server.password), redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()):
                rc = main(["collect", str(cfg), "--out", str(self.out), "--username", server.username,
                           "--known-hosts", str(pins), "--timeout", "4"])
            self.assertEqual(rc, 0)
            self.assertEqual(server.commands, list(commands.values()))
            self.assertEqual(server.auth_attempts, ["password"])
        snapshot = verify(self.out)
        self.assertEqual(snapshot["source"], "ssh")
        self.assertEqual(snapshot["devices"][0]["status"], "complete")
        for r in snapshot["devices"][0]["results"]:
            self.assertEqual(r["sha256"], digest(data[r["command"]]))
        for path in self.out.rglob("*"):
            if path.is_file():
                self.assertNotIn(server.password.encode(), path.read_bytes())

    def test_fatal_transport_stops_only_one_session(self):
        command = CATALOG[IOS]["interfaces"]
        with LocalShell({command: None}) as server:
            pins = self.root / "pins"
            server.write_pins(pins)
            d = replace(self.fleet[1], host="127.0.0.1", port=server.port)
            other = self.fleet[2]
            snap = run([d, other], SSH(server.username, server.password, pins, 3), self.out)
            self.assertEqual(server.commands, [command])
            self.assertEqual(snap["devices"][1]["results"][0]["error"], "unknown_host_key")
            results = snap["devices"][0]["results"]
            self.assertEqual(results[0]["error"], "disconnected")
            self.assertTrue(all(r["status"] == "skipped" for r in results[1:]))
            self.assertFalse(any(r["rows"] for r in results))
        self.assertEqual(verify(self.out), snap)

    def test_every_platform_over_encrypted_loopback(self):
        for platform, version, lldp in [
            (IOS, IOS_VERSION, (FILES.root / "floor-01" / "lldp.txt").read_bytes()),
            ("cisco_nxos", NX, (FILES.root / "core-01" / "lldp.txt").read_bytes()),
            ("arista_eos", EOS, EOS_LLDP),
            ("juniper_junos", JUNOS, JUNOS_LLDP),
        ]:
            catalog = CATALOG[platform]
            replies = {catalog["version"]: version, catalog["lldp"]: lldp}
            with self.subTest(platform=platform), LocalShell(replies) as server:
                pins = self.root / "pins"
                server.write_pins(pins)
                d = Device("example", "127.0.0.1", platform, ("version", "lldp"), server.port)
                run([d], SSH(server.username, server.password, pins, 4), self.root / platform)
                replay = verify(self.root / platform)
                self.assertEqual(server.commands, list(replies))
                self.assertEqual(replay["devices"][0]["status"], "complete")
                self.assertTrue(replay["links"])

    def test_seed_expansion_and_cycles_use_declared_addresses_only(self):
        called = []

        class Tracked(Files):
            def collect(self, device, limit, stop):
                called.append(device.host)
                yield from super().collect(device, limit, stop)

        fleet = [replace(d, seed=d.name == "floor-01") for d in self.fleet]
        fleet[-1] = replace(fleet[-1], host="192.0.2.98")  # same name, no advertised IP match
        snap = run(fleet, Tracked(FILES.root), self.out)
        self.assertEqual(called, ["192.0.2.11", "192.0.2.1", "192.0.2.12"])
        self.assertEqual([d["depth"] for d in snap["devices"]], [1, 0, 2, None])
        self.assertEqual(snap["devices"][-1]["results"][0]["error"], "not_observed")
        conflict = next(link for link in snap["links"] if link["neighbor"] == "floor-03")
        self.assertEqual(conflict["match"], "address_conflict")
        self.assertIsNone(conflict["target"])
        self.assertEqual(len(set(called)), len(called))

    def test_concurrent_but_bounded_and_deterministic(self):
        lock, barrier = threading.Lock(), threading.Barrier(2, timeout=5)
        active = peak = 0

        class Concurrent(Files):
            def collect(self, device, limit, stop):
                nonlocal active, peak
                with lock:
                    active += 1
                    peak = max(peak, active)
                barrier.wait()
                yield from super().collect(device, limit, stop)
                with lock:
                    active -= 1

        snap = run(self.fleet, Concurrent(FILES.root), self.out, workers=2)
        self.assertEqual(peak, 2)
        self.assertEqual([d["name"] for d in snap["devices"]], [d.name for d in self.fleet])

    def test_conflict_does_not_collapse_nodes(self):
        snap = run(self.fleet, FILES, self.out)
        lldp = next(r for r in snap["devices"][0]["results"] if r["dataset"] == "lldp")
        lldp["rows"][0]["neighbor_name"] = "floor-02"
        obs = links(snap["devices"])[0]
        self.assertIsNone(obs["target"])
        self.assertEqual(obs["match"], "conflict")

    def test_missing_output_oversize_and_invalid_output_are_distinct(self):
        folder = self.root / "floor-01"
        folder.mkdir()
        (folder / "ports.txt").write_bytes(b"")
        (folder / "interfaces.txt").write_bytes(b"x" * 65)
        (folder / "arp.txt").write_bytes(b"\xff")
        (folder / "lldp.txt").write_bytes(b"unrecognized simulation")
        run([self.fleet[1]], Files(self.root), self.out, limit=64)
        record = verify(self.out)["devices"][0]
        self.assertEqual(record["status"], "failed")
        self.assertEqual([r["error"] for r in record["results"]],
                         ["unsafe_or_oversize", "empty_output", "missing_capture",
                          "unrecognized_output", "invalid_encoding"])
        self.assertEqual(len(list((self.out / "raw").iterdir())), 3)

    def test_recovery_excludes_uncommitted_devices_no_contact(self):
        class Broken(Files):
            def collect(self, device, limit, stop):
                if device.name == "floor-01":
                    raise RuntimeError("test interruption")
                yield from super().collect(device, limit, stop)

        with self.assertRaises(RuntimeError):
            run(self.fleet, Broken(FILES.root), self.out, workers=1)
        new = self.root / "recovered"
        with patch("socket.socket", side_effect=AssertionError("offline")):
            recovered = recover(self.out, new)
            self.assertEqual(recovered, verify(new))
        self.assertEqual(recovered["devices"][0]["status"], "complete")
        self.assertEqual(recovered["devices"][1]["results"][0]["error"], "interrupted")
        self.assertEqual(recovered["source"], "recovery")
        self.assertFalse((self.out / "snapshot.sha256").exists())
        with self.assertRaisesRegex(ValueError, "sealed"):
            recover(new, self.root / "invalid")

    def test_stop_before_first_session(self):
        event = threading.Event()
        event.set()
        with patch("relaymap.engine.SSHSession") as session, self.assertRaises(InterruptedError):
            run(self.fleet, SSH("test", "test", self.root / "pins", 1), self.out, stop=event)
        session.assert_not_called()
        self.assertFalse((self.out / "snapshot.sha256").exists())

    def test_verification_checks_raw_journal_rows_report_and_external_anchor(self):
        snap = run(self.fleet[:1], FILES, self.out)
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            verify(self.out, expected="0" * 64)
        for name in ("raw/0-interfaces.bin", "journal/0.json", "report.html", "snapshot.json"):
            path = self.out / name
            original = path.read_bytes()
            path.write_bytes(original + b"x")
            with self.assertRaises(ValueError, msg=name):
                verify(self.out)
            path.write_bytes(original)
        snap["devices"][0]["results"][0]["rows"] = []
        (self.out / "snapshot.json").write_bytes(encode(snap))
        (self.out / "snapshot.sha256").write_text(digest(encode(snap)), encoding="ascii")
        with self.assertRaisesRegex(ValueError, "replay differs"):
            verify(self.out)

    def test_interruption_during_seal_leaves_recoverable_journal(self):
        def interrupt(path, destination):
            if path.name == "snapshot.pending":
                raise OSError("simulated error at seal")
            return os.rename(path, destination)

        with patch.object(Path, "rename", interrupt), self.assertRaises(OSError):
            run(self.fleet[:1], FILES, self.out)
        self.assertFalse((self.out / "snapshot.sha256").exists())
        recovered = self.root / "recovered"
        recover(self.out, recovered)
        self.assertEqual(verify(recovered)["devices"][0]["status"], "complete")

    def test_reject_untrusted_journal_fields_and_failure_disguised_as_success(self):
        snap = run(self.fleet[-1:], FILES, self.out)
        (self.out / "snapshot.sha256").unlink()
        path = self.out / "journal" / "0.json"
        journal = read_json(path)
        path.write_bytes(encode({**journal, "arbitrary": 1}))
        with self.assertRaisesRegex(ValueError, "journal"):
            recover(self.out, self.root / "extra")
        journal["results"][-1]["error"] = "ok"
        path.write_bytes(encode(journal))
        with self.assertRaisesRegex(ValueError, "missing command evidence"):
            recover(self.out, self.root / "forged")
        snap["devices"][0]["results"][-1]["error"] = "ok"
        self.assertEqual(len(compare(snap, snap)["not_comparable"]), 1)

    def test_ordinary_capture_refuses_hardlinks_and_directory_redirects(self):
        name = self.fleet[1].name
        folder = self.root / name
        folder.mkdir()
        body = self.root / "outside"
        body.write_bytes((FILES.root / name / "interfaces.txt").read_bytes())
        os.link(body, folder / "interfaces.txt")
        snap = run(self.fleet[1:2], Files(self.root), self.out)
        self.assertEqual(snap["devices"][0]["results"][0]["error"], "unsafe_or_oversize")
        alias = self.root / "alias"
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(FILES.root), str(alias))
        else:
            alias.symlink_to(FILES.root, target_is_directory=True)
        snap = run(self.fleet[1:2], Files(alias), self.root / "linked")
        self.assertEqual(snap["devices"][0]["status"], "failed")

    def test_compare_preserves_duplicates_and_unknowns(self):
        snap = run(self.fleet, FILES, self.out)
        after = copy.deepcopy(snap)
        rows = after["devices"][0]["results"][0]["rows"]
        rows.reverse()
        self.assertFalse(compare(snap, after)["changed"])
        rows.append(rows[0])
        after["devices"][1]["host"] = "192.0.2.65"
        result = compare(snap, after)
        self.assertEqual(result["changed"][0]["added"], [rows[0]])
        self.assertEqual(len(result["not_comparable"]), 2)
        self.assertEqual(result["not_comparable"][1]["before"], "missing_capture")

    def test_route_lookup_retains_all_best_matches_and_unknowns(self):
        d = Device("test", "192.0.2.9", IOS, ("routes",))
        (self.root / "test").mkdir()
        (self.root / "test" / "routes.txt").write_bytes(ROUTES)
        run([d], Files(self.root), self.out)
        snap = verify(self.out)
        result = lookup(snap, "test", "192.0.2.1")
        self.assertEqual(len(result["rows"]), 2)
        self.assertEqual(lookup(snap, "test", "192.0.2.2")["status"], "no_captured_match")
        self.assertEqual(lookup(snap, "test", "192.0.2.1", "unknown")["status"], "unknown")
        with self.assertRaises(ValueError):
            parse(IOS, "routes", ROUTES.split(b"\n", 1)[1])

    def test_bad_inventory_rejected_before_any_io(self):
        dev = self.fleet[0].record()
        for override in [{"host": "test.invalid"}, {"host": "192.0.2.0/24"}, {"host": "::ffff:192.0.2.1"},
                         {"host": "0.0.0.0"}, {"host": "ff02::1"}, {"name": "CON.txt"}, {"name": "../x"},
                         {"seed": False}, {"seed": 1}, {"password": "invalid"}, {"datasets": ["missing"]},
                         {"datasets": ["lldp", "lldp"]}, {"command": ""}, {"port": True}, {"platform": ""}]:
            with self.subTest(override=override), self.assertRaises(ValueError):
                inventory({"devices": [{**dev, **override}]})
        for duplicate in [{"host": "192.0.2.6"}, {"name": "different"}]:
            with self.assertRaises(ValueError):
                inventory({"devices": [dev, {**dev, **duplicate}]})
        path = self.root / "invalid.json"
        path.write_text('{"devices":[],"devices":[]}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            read_json(path)

    def test_cli_manual_replay_and_report_repair(self):
        with redirect_stdout(io.StringIO()) as data, redirect_stderr(io.StringIO()):
            self.assertEqual(main(["plan", str(DEMO / "inventory.json")]), 0)
            self.assertIn("commands", json.loads(data.getvalue())[0])
            self.assertEqual(main(["import", str(DEMO / "inventory.json"), str(FILES.root),
                                   "--out", str(self.out)]), 2)
            report = self.out / "report.html"
            original = report.read_bytes()
            report.unlink()
            self.assertEqual(main(["replay", str(self.out)]), 1)
            self.assertEqual(main(["replay", str(self.out), "--report", str(report)]), 2)
            self.assertEqual(original, report.read_bytes())
            self.assertEqual(main(["compare", str(self.out), str(self.out)]), 2)
            self.assertEqual(main(["find", str(self.out), "192.0.2.1"]), 2)
