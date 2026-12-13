"""Protocol checks against ephemeral loopback servers. No production devices."""

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import gap_plan, gap_review, site_jobs
from relaymap.engine import SSH, Network, run, verify
from relaymap.vendor_api import request_body
from tests import test_route_limits_wire as limits
from tests.test_forwarding import BRANCH, EDGE, NEXUS, raw
from tests.test_repeat_wire import TwoSessions
from tests.test_site_jobs import invoke
from tests.test_transport import LOCAL, LocalShell
from tests.test_vendor_api import PASSWORD, USER, loopback, make_cert


class TargetedWire(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.base / "inventory.json"
        self.parent = self.base / "baseline"
        self.pin_file = self.base / "trusted"
        self.review = self.base / "plan"
        self.job_path = self.review / gap_review.JOB
        self.after = self.base / "after"

    def start(self, device, reader):
        self.path.write_text(json.dumps({"devices": [device.record()]}), "utf8")
        self.earlier = run(
            [device], reader, self.parent, workers=2, limits={"per_account": 1}
        )
        self.pin = (self.parent / "snapshot.sha256").read_text().strip()

    def checked(self, **choices):
        with patch(
            "socket.socket", side_effect=AssertionError("review must be offline")
        ):
            self.proof = gap_review.prepare(
                self.path, self.parent, self.review, expected=self.pin, **choices
            )
            self.assertEqual(
                gap_review.verify(
                    self.review, self.parent, expected=self.proof["sha256"]
                ),
                self.proof,
            )
        job = site_jobs.read_job(self.job_path, self.proof["job_sha256"])
        self.assertEqual(job.method, "live")
        self.assertEqual(job.workers, 2)
        self.assertEqual(job.limits.record(), {"per_account": 1})
        return job

    def compare(self):
        digest = (self.after / "snapshot.sha256").read_text().strip()
        with patch("socket.socket", side_effect=AssertionError("pairing is offline")):
            folder = self.base / "result"
            output = gap_review.compare(
                self.review,
                self.parent,
                self.after,
                folder,
                expected=self.proof["sha256"],
                current_sha256=digest,
            )
            self.assertEqual(
                gap_review.verify(
                    folder, self.parent, current=self.after, expected=output["sha256"]
                ),
                output,
            )
            self.assertFalse((folder / gap_review.JOB).exists())
        return output["summary"]

    def test_partial_ssh_repeat_runs_only_the_exact_missing_table_after_fresh_review(
        self,
    ):
        answers = {literal: raw(EDGE, key) for key, literal in EDGE.commands.items()}
        command = EDGE.commands["cef_detail"]
        answers[command] = raw(BRANCH, "cef_detail")
        with TwoSessions(answers) as server:
            server.write_pins(self.pin_file)
            device = replace(EDGE, host=LOCAL, port=server.port)
            self.start(device, SSH(server.username, server.password, self.pin_file, 9))
            self.assertEqual(
                self.earlier["devices"][0]["results"][-1]["error"], "incomplete_output"
            )
            job = self.checked()
            self.assertEqual(job.devices[0].datasets, ("cef_detail",))
            self.assertEqual(server.commands, list(device.commands.values()))
            args = (
                "collect",
                self.job_path,
                "--out",
                self.after,
                "--username",
                server.username,
                "--known-hosts",
                self.pin_file,
            )
            with patch("getpass.getpass", side_effect=AssertionError("no prompt")):
                self.assertIn("--job-sha256", invoke(*args, status=1))
                self.assertIn(
                    "digest", invoke(*args, "--job-sha256", "9" * 64, status=1)
                )
                self.assertIn(
                    "differs",
                    invoke(*args, "--job-sha256", job.digest, "--workers", 7, status=1),
                )
            self.assertEqual(server.auth_attempts, ["password"])
            self.assertFalse(self.after.exists())
            answers[command] = raw(EDGE, "cef_detail")
            with patch("getpass.getpass", return_value=server.password) as prompt:
                result = invoke(*args, "--job-sha256", job.digest)
                prompt.assert_called_once()
            self.assertEqual(server.commands, [*device.commands.values(), command])
            self.assertEqual(server.auth_attempts, ["password", "password"])
            self.assertEqual(result["parsed"], 1)
        summary = self.compare()
        self.assertEqual(summary["now_accepted"], 1)
        self.assertEqual(summary["planned_tables"], 1)
        for file in self.review.iterdir():
            self.assertNotIn(server.password.encode(), file.read_bytes())
            self.assertNotIn(self.pin_file.read_bytes(), file.read_bytes())

    def test_route_ceiling_rechecked_without_other_vrfs_or_the_held_table(self):
        bodies = limits.replies(limits.EDGE)
        with TwoSessions(bodies) as shell:
            shell.write_pins(self.pin_file)
            device = replace(limits.EDGE, host=LOCAL, port=shell.port)

            def client():
                return SSH(shell.username, shell.password, self.pin_file, 10)

            self.start(device, client())
            first = list(shell.commands)
            self.assertEqual(first, list(bodies))
            job = self.checked(tables=[device.name + "/" + limits.RED])
            self.assertEqual(
                job.devices[0].datasets, ("vrfs", limits.RED_REVIEW, limits.RED)
            )
            self.assertEqual(job.devices[0].route_limits, (device.route_limits[1],))
            run(job.devices, client(), self.after, site_job=job)
            self.assertEqual(
                shell.commands,
                first + [device.commands["vrfs"], device.commands[limits.RED_REVIEW]],
            )
            self.assertEqual(shell.auth_attempts, ["password", "password"])
        record = verify(self.after)["devices"][0]["results"][-1]
        self.assertEqual(
            (record["error"], record["delivery"]), ("bgp_route_limit", "not_sent")
        )
        summary = self.compare()
        self.assertEqual(
            (
                summary["now_accepted"],
                summary["still_unavailable"],
                summary["accepted_support"],
            ),
            (0, 1, 2),
        )

    def test_nxapi_reuses_the_reviewed_body_builder_for_one_failed_response(self):
        context, ca = make_cert(self.base)
        data = {literal: raw(NEXUS, key) for key, literal in NEXUS.commands.items()}
        selected = NEXUS.commands["fib"]
        data[selected] = b""
        with loopback(context, limits.nx_answer(data)) as (port, requests):
            d = replace(NEXUS, host=LOCAL, port=port, transport="nxapi")
            self.start(d, Network(USER, PASSWORD, None, 10, ca_file=ca))
            self.assertEqual(
                [x[3] for x in requests],
                [request_body("nxapi", key) for key in d.datasets],
            )
            job = self.checked()
            self.assertEqual(job.source, "network")
            self.assertEqual(job.devices[0].datasets, ("fib",))
            data[selected] = raw(NEXUS, "fib")
            run(
                job.devices,
                Network(USER, PASSWORD, None, 10, ca_file=ca),
                self.after,
                site_job=job,
            )
            self.assertEqual(
                [x[3] for x in requests],
                [request_body("nxapi", key) for key in (*d.datasets, "fib")],
            )
            self.assertTrue(all(x[1] for x in requests))
        self.assertEqual(self.compare()["now_accepted"], 1)
        self.assertEqual((self.after / "raw/0-fib.bin").read_bytes(), raw(NEXUS, "fib"))
        for file in self.review.iterdir():
            self.assertNotIn(PASSWORD.encode(), file.read_bytes())

    def test_unconfirmed_trust_is_held_without_attempting_another_login(self):
        with LocalShell({}) as server:
            other = LocalShell({})
            other.listener.close()
            server.write_pins(self.pin_file, key=other.key)
            device = replace(EDGE, host=LOCAL, port=server.port)
            self.start(device, SSH(server.username, server.password, self.pin_file, 6))
            self.assertFalse(server.auth_attempts)
            self.assertFalse(server.commands)
        with patch("socket.socket", side_effect=AssertionError("no automatic retry")):
            query = gap_plan.plan(self.path, self.parent, expected=self.pin)
            self.assertIsNone(query.job)
            self.assertEqual(
                {tuple(t["reasons"]) for t in query.document()["tables"]},
                {("login_unconfirmed",)},
            )
            output = gap_review.prepare(
                self.path, self.parent, self.review, expected=self.pin
            )
            self.assertEqual(output["summary"]["held"], len(device.datasets))
            self.assertFalse(self.job_path.exists())
