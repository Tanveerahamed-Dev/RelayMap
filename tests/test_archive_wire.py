"""End-to-end bounded assignment on a one-session loopback SSH simulator."""

import gzip
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import archive_bundle, archive_demo, archive_jobs, engine, site_jobs
from relaymap.archive_reader import decode, encoded
from relaymap.catalog import COMMANDS, parse
from tests.test_transport import LOCAL, LocalShell


class ArchiveAssignmentWire(unittest.TestCase):
    def test_saved_requests_are_never_replayed_as_live_instructions(self):
        # All addresses and protocol exchanges in this test are local simulations.
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with archive_demo._campus() as sample:
            ports = (sample / "responses/floor-01/ports.txt").read_bytes()
            arp = (sample / "responses/floor-01/arp.txt").read_bytes()
        table = COMMANDS["cisco_ios"]
        replies = {table["ports"]: ports, table["arp"]: arp}
        server = LocalShell(replies)
        self.addCleanup(server.listener.close)
        key, parts, tasks, devices = archive_demo._inputs(True)
        record = decode(parts[3][1])
        record["ip"] = LOCAL
        tasks[1]["ip"] = LOCAL
        parts[3] = (parts[3][0], encoded(record))
        log, body = parts[2]
        lines = [decode(row) for row in gzip.decompress(body).splitlines()]
        for row in lines:
            row["host"] = LOCAL
        # Literal from the read-only recorded form allowlist. The issued job
        # must contain only the independently approved inventory spelling.
        alternate = table["arp"] + "  | e #^$"
        selected = lines[-1]["command"]
        self.assertEqual(selected["name"], table["arp"])
        selected["name"] = alternate
        selected["responseRaw"] = selected["responseRaw"].replace(
            table["arp"], alternate, 1
        )
        parts[2] = (log, archive_demo._gzip(b"".join(map(encoded, lines))))
        raw = base / "in.tar"
        raw.write_bytes(archive_demo._pack(key, parts, tasks))
        one = {**devices[1], "host": LOCAL, "port": server.port}
        # The other address is never admitted, regardless of the archive.
        excluded = {**devices[2], "seed": False}
        config = base / "approved.json"
        config.write_bytes(encoded({"devices": [one, excluded]}))
        folder = base / "review"
        target = base / "assignment"
        with patch(
            "socket.socket", side_effect=AssertionError("no planning I/O")
        ) as socket:
            receipt = archive_bundle.build(raw, folder)
            opts = {"expected": receipt["sha256"], "workers": 1}
            prepared = archive_jobs.prepare(folder, raw, config, target, "plan", **opts)
            self.assertEqual(
                prepared,
                archive_jobs.prepare(
                    folder,
                    raw,
                    config,
                    target,
                    "plan",
                    assignment_sha256=prepared["sha256"],
                    **opts,
                ),
            )
            with self.assertRaises(ValueError):
                site_jobs.read_job(target / archive_jobs.JOB, "0" * 64)
            assignment = site_jobs.read_job(
                target / archive_jobs.JOB, prepared["job_sha256"]
            )
            self.assertEqual(assignment.method, "live")
            self.assertEqual(assignment.source, "ssh")
            (device,) = assignment.devices
            self.assertEqual((device.host, device.port), (LOCAL, server.port))
            self.assertEqual(device.datasets, ("ports", "arp"))
            self.assertEqual(list(device.commands.values()), list(replies))
            self.assertNotIn(alternate.encode(), assignment.raw)
            self.assertEqual(server.auth_attempts, [])
            socket.assert_not_called()
        with server:
            server.write_pins(base / "known_hosts")
            source = engine.SSH(
                server.username, server.password, base / "known_hosts", 8
            )
            result = engine.run(
                assignment.devices, source, base / "result", site_job=assignment
            )
        self.assertEqual(server.commands, list(replies))
        self.assertEqual(server.auth_attempts, ["password"])
        self.assertEqual(result, engine.verify(base / "result"))
        self.assertEqual(result["site_job"], assignment.receipt())
        for row in result["devices"][0]["results"]:
            self.assertEqual(row["status"], "ok")
            self.assertEqual(
                row["rows"],
                parse(device.platform, row["dataset"], replies[row["command"]]),
            )
