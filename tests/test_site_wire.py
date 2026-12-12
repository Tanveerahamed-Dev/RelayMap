"""Loopback verification of site method, pin and command binding before login."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop, site_jobs, sites
from relaymap.catalog import COMMANDS
from relaymap.engine import verify
from relaymap.inventory import Device
from tests.test_site_jobs import LAB, invoke
from tests.test_transport import LOCAL, LocalShell
from tests.test_vendor_api import PASSWORD, USER, loopback, make_cert
from tests.test_vlan_wire import serve


class SiteWire(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.plan = self.root / "plan"
        self.input = self.plan / "jobs" / "West.site.json"
        self.results = self.root / "returns"
        self.site = self.results / "West"
        self.output = self.root / "review"

    def prepare(self, profile, port, transport):
        device = Device(
            "edge", LOCAL, profile, ("version", "arp"), port, transport=transport
        )
        job = site_jobs.issue(
            "West", "1" * 32, "live", [device], workers=2, limits={"per_account": 1}
        )
        self.review = site_jobs.save(self.plan, [job])
        self.assertEqual(job, site_jobs.read_job(self.input, job.digest))
        return job

    def check(self, job):
        snap = verify(self.site)
        self.assertEqual(snap["site_job"], job.receipt())
        self.assertEqual(snap["source"], job.source)
        self.assertEqual(snap["devices"][0]["status"], "complete")
        self.assertEqual(snap["settings"]["limits"], {"per_account": 1})
        result = sites.build(
            self.output,
            self.plan,
            self.results,
            plan_sha256=self.review["manifest_sha256"],
        )
        self.assertFalse(result["summary"]["review"])
        self.assertEqual(
            result,
            sites.verify_sites(
                self.output, self.plan, self.results, expected=result["sha256"]
            ),
        )
        self.assertEqual(result["summary"]["devices"], 1)
        self.assertNotIn(str(self.root), str(result))

    def test_ssh_job_proof_before_password_and_one_login_on_success(self):
        profile = "cisco_ios"
        data = {
            COMMANDS[profile][key]: (
                LAB / "before" / "floor-01" / (key + ".txt")
            ).read_bytes()
            for key in ("version", "arp")
        }
        with LocalShell(data) as server:
            server.listener.settimeout(12)
            pins = self.root / "known_hosts"
            server.write_pins(pins)
            job = self.prepare(profile, server.port, "ssh")
            args = [
                "collect",
                self.input,
                "--out",
                self.site,
                "--username",
                server.username,
                "--known-hosts",
                pins,
            ]
            with patch(
                "relaymap.cli.getpass.getpass",
                side_effect=AssertionError("no password before confirmation"),
            ):
                self.assertIn("--job-sha256", invoke(*args, status=1))
                self.assertIn(
                    "digest mismatch", invoke(*args, "--job-sha256", "0" * 64, status=1)
                )
                self.assertIn(
                    "differs",
                    invoke(*args, "--job-sha256", job.digest, "--workers", 8, status=1),
                )
                self.assertIn(
                    "source method",
                    invoke(
                        "import",
                        self.input,
                        LAB / "before",
                        "--out",
                        self.site,
                        status=1,
                    ),
                )
                self.assertFalse(self.site.exists())
                self.assertFalse(server.auth_attempts)
            preflight = invoke(
                "preflight",
                self.input,
                "--known-hosts",
                pins,
                "--job-sha256",
                job.digest,
            )
            self.assertEqual(preflight["site_job"], job.receipt())
            self.assertFalse(server.auth_attempts)
            with patch("relaymap.cli.getpass.getpass", return_value=server.password):
                result = invoke(*args, "--job-sha256", job.digest)
            self.assertEqual(result["site_job"], job.receipt())
            self.assertEqual(server.auth_attempts, ["password"])
            self.assertEqual(server.commands, list(data))
        self.check(job)
        for output in (
            self.site / "plan.json",
            self.site / "snapshot.json",
            self.output / "sites.json",
            self.output / "report.html",
        ):
            self.assertNotIn(server.password.encode(), output.read_bytes())

    def test_tls_site_uses_only_selected_nxapi_requests(self):
        profile = "cisco_nxos"
        ctx, ca = make_cert(self.root)
        data = {
            COMMANDS[profile][key]: (
                LAB / "before" / "core-01" / (key + ".txt")
            ).read_bytes()
            for key in ("version", "arp")
        }
        with loopback(ctx, serve(data)) as (port, requests):
            job = self.prepare(profile, port, "nxapi")
            self.results.mkdir()
            plan = desktop.prepare(
                desktop.LIVE, self.input, None, self.results, ca_file=ca
            )
            self.assertIn(job.digest, desktop.preview(plan))
            self.assertFalse(requests)
            with patch("relaymap.cli.getpass.getpass", return_value=PASSWORD):
                result = invoke(
                    "collect",
                    self.input,
                    "--username",
                    USER,
                    "--ca-file",
                    ca,
                    "--job-sha256",
                    job.digest,
                    "--out",
                    self.site,
                )
            self.assertEqual(result["parsed"], 2)
            self.assertEqual(len(requests), 2)
            from relaymap.vendor_api import request_body

            self.assertEqual(
                [p[3] for p in requests],
                [request_body("nxapi", k) for k in ("version", "arp")],
            )
        self.check(job)
