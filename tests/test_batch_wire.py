"""Mixed SSH and controller paths on ephemeral loopback listeners only."""

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import batch, batch_plan
from relaymap.accounts import Login
from relaymap.inventory import Device
from relaymap.meraki_contract import DEVICES
from relaymap.vendor_api import request_body, tls_context
from tests import catalyst_samples as fabric
from tests import manager_samples as manager
from tests import test_meraki_https as dashboard
from tests.ssh_samples import ORIGINAL, PROFILE, VERSION
from tests.test_batch import cloud, source
from tests.test_route_limits_wire import SPINE, nx_answer, replies
from tests.test_site_jobs import invoke
from tests.test_transport import LOCAL, LocalShell
from tests.test_vendor_api import PASSWORD, USER, loopback, make_cert


class MixedWireBase(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out = self.base / "observed"
        self.config = self.base / "batch.json"
        self.pins = self.base / "pins"
        self.context, self.ca = make_cert(self.base)

    def plan(self, *sources, parallel=2):
        self.config.write_text(
            json.dumps({"jobs": list(sources), "parallel": parallel}), encoding="utf-8"
        )
        return batch_plan.load(self.config)

    def spec(self, name, data):
        with (self.base / name).open("w", encoding="utf8") as f:
            json.dump(data, f)
        return name

    def device(self, server):
        server.write_pins(self.pins)
        d = Device("terminal", LOCAL, PROFILE, ("version",), server.port)
        return {
            "name": "Terminal",
            "type": "devices",
            "live": True,
            "plan": self.spec("devices.json", {"devices": [d.record()]}),
            "known_hosts": "pins",
        }

    def controller(self, port):
        scope = replace(fabric.SCOPE, controller=fabric.LOOPBACK, port=port)
        return {
            "name": "Campus",
            "type": "catalyst",
            "live": True,
            "plan": self.spec("center.json", scope.record()),
            "ca_file": self.ca.name,
        }

    def check_private(self, *secrets):
        for path in self.out.rglob("*"):
            if path.is_file():
                content = path.read_bytes()
                for value in secrets:
                    self.assertNotIn(value.encode(), content, path.name)


class MixedWire(MixedWireBase):
    def test_local_ssh_manager_and_center_are_bound_separately(self):
        replies = manager.responses()
        pages = fabric.pages()

        def get(index, path):
            self.assertEqual(fabric.ORDER[index][0], path)
            return pages[fabric.ORDER[index][1]]

        with (
            manager.server(self.context, replies.__getitem__) as (port, calls),
            fabric.server(self.context, get) as (origin, gets),
            LocalShell({VERSION: ORIGINAL}) as server,
        ):
            vendor = replace(manager.DRAFT, manager=manager.HOST, port=port)
            wan = {
                "name": "WAN",
                "type": "manager",
                "live": True,
                "plan": self.spec("wan.json", vendor.record()),
                "ca_file": self.ca.name,
            }
            plan = self.plan(
                self.device(server), wan, self.controller(origin), cloud(), parallel=3
            )
            self.assertFalse(calls or gets or server.commands)
            login = Login(server.username, server.password)
            answers = {
                "Terminal": {"default": login},
                "WAN": manager.TOKEN,
                "Campus": fabric.MARKER,
            }
            prompts = []

            def request(job):
                self.assertFalse(calls or gets or server.auth_attempts)
                prompts.append(job.name)
                return answers.pop(job.name)

            report = batch.collect(
                plan,
                self.out,
                allow_live=True,
                expected=plan.digest,
                credential=request,
            )
            self.assertEqual(server.commands, [VERSION])
            self.assertEqual(server.auth_attempts, ["password"])
            self.assertEqual(len(calls), 13)
            self.assertEqual(len(gets), 10)
            self.assertTrue(all(r[1] for r in calls + gets))
        self.assertEqual(prompts, ["Terminal", "WAN", "Campus"])
        self.assertFalse(answers)
        self.assertIsNone(login._secret)
        self.assertEqual(report["summary"]["reports"], 4)
        self.assertEqual(report["summary"]["peak_sources"], 3)
        self.assertEqual(report["summary"]["live_jobs"], 3)
        self.assertEqual(report["summary"]["receipts"], 13 + 10 + 28)
        self.assertEqual([j["attempts"] for j in report["jobs"]], [1, None, None, None])
        self.check_private(server.password, manager.TOKEN, fabric.MARKER)
        with patch(
            "socket.socket", side_effect=AssertionError("replay cannot connect")
        ):
            self.assertEqual(
                batch.verify_batch(
                    self.out, expected=report["sha256"], plan_digest=plan.digest
                ),
                report,
            )

    def test_dashboard_and_nxapi_stay_in_their_own_scopes(self):
        first = (dashboard.DEMO_DATA / DEVICES / "1.json").read_bytes()
        responses = replies(SPINE)
        context = tls_context(self.ca)
        with (
            dashboard.serve(self.context, [(200, {}, first)]) as requests,
            loopback(self.context, nx_answer(responses)) as (port, wire),
        ):
            d = replace(SPINE, host=LOCAL, transport="nxapi", port=port)
            direct = {
                "type": "devices",
                "name": "Nexus",
                "plan": self.spec("nexus.json", {"devices": [d.record()]}),
                "live": True,
                "ca_file": self.ca.name,
            }
            cloud_job = {
                "type": "dashboard",
                "name": "Cloud",
                "plan": self.spec("scope.json", dashboard.simulation(DEVICES).record()),
                "live": True,
            }
            plan = self.plan(direct, cloud_job)
            credentials = {
                "Nexus": {"default": Login(USER, PASSWORD)},
                "Cloud": dashboard.TOKEN,
            }
            with patch("relaymap.meraki_input.tls_context", return_value=context):
                result = batch.collect(
                    plan,
                    self.out,
                    allow_live=True,
                    expected=plan.digest,
                    credential=lambda job: credentials.pop(job.name),
                )
            self.assertEqual(len(requests), 1)
            self.assertTrue(requests[0][1])
            keys = [k for k, cmd in d.commands.items() if cmd in responses]
            self.assertEqual(len(wire), 5)
            self.assertEqual(
                [r[3] for r in wire], [request_body("nxapi", k) for k in keys]
            )
        self.assertEqual(result["summary"]["reports"], 2)
        self.assertEqual(batch.verify_batch(self.out), result)
        self.check_private(PASSWORD, dashboard.TOKEN)

    def test_live_approval_and_digest_both_precede_credentials(self):
        with LocalShell({VERSION: ORIGINAL}) as server:
            job = self.device(server)
            with self.assertRaisesRegex(ValueError, "multiple live jobs"):
                self.plan(job, {**job, "name": "Again"})
            plan = self.plan(job)
            for options in (
                {},
                {"allow_live": True},
                {"expected": plan.digest},
                {"allow_live": True, "expected": "9" * 64},
            ):
                with self.subTest(options=options), self.assertRaises(ValueError):
                    batch.collect(
                        plan,
                        self.out,
                        credential=lambda _: self.fail("asked for secret"),
                        **options,
                    )
            self.out.mkdir()
            with self.assertRaises(FileExistsError):
                batch.collect(
                    plan,
                    self.out,
                    allow_live=True,
                    expected=plan.digest,
                    credential=lambda _: self.fail("asked for secret"),
                )
            self.assertFalse(server.auth_attempts)

    def test_input_edit_during_credential_dialog_prevents_all_dispatch(self):
        with LocalShell({VERSION: ORIGINAL}) as server:
            plan = self.plan(self.device(server), source())
            login = Login(server.username, server.password)

            def ask(item):
                self.config.write_text(
                    json.dumps({"jobs": [source()], "parallel": 1}), encoding="utf8"
                )
                return {"default": login}

            with self.assertRaisesRegex(ValueError, "changed"):
                batch.collect(
                    plan,
                    self.out,
                    allow_live=True,
                    expected=plan.digest,
                    credential=ask,
                )
            self.assertFalse(server.auth_attempts)
            self.assertIsNone(login._user)
            self.assertIsNone(login._secret)
            self.assertFalse(self.out.exists())

    def test_changed_trust_never_uses_a_previous_review(self):
        with LocalShell({VERSION: ORIGINAL}) as server:
            plan = self.plan(self.device(server))
            original = self.pins.read_bytes()
            login = Login(server.username, server.password)

            def ask(item):
                self.pins.write_bytes(original + b"\n")
                return {"default": login}

            with self.assertRaisesRegex(ValueError, "host key file changed"):
                batch.collect(
                    plan,
                    self.out,
                    expected=plan.digest,
                    allow_live=True,
                    credential=ask,
                )
            self.assertIsNone(login._secret)
            self.assertFalse(server.auth_attempts)
            self.assertFalse(self.out.exists())

    def test_cli_live_choice_rereads_digests_and_closes_the_group(self):
        with LocalShell({VERSION: ORIGINAL}) as server:
            plan = self.plan(self.device(server))
            selection = invoke("batch", "plan", self.config)
            self.assertEqual(selection["plan_sha256"], plan.digest)
            with patch(
                "getpass.getpass",
                side_effect=AssertionError("no prompt before explicit live"),
            ):
                invoke(
                    "batch",
                    "run",
                    self.config,
                    "--out",
                    self.out,
                    "--plan-sha256",
                    plan.digest,
                    status=1,
                )
            with (
                patch("builtins.input", return_value=server.username),
                patch("getpass.getpass", return_value=server.password),
            ):
                result = invoke(
                    "batch",
                    "run",
                    self.config,
                    "--out",
                    self.out,
                    "--live",
                    "--plan-sha256",
                    plan.digest,
                )
            self.assertEqual(server.commands, [VERSION])
            self.assertEqual(server.auth_attempts, ["password"])
        self.assertEqual(result["summary"]["reports"], 1)
        self.assertEqual(result["jobs"][0]["authenticated"], 1)
        self.check_private(server.password)

    def test_one_denial_never_uses_another_source_token_or_stops_file_import(self):
        with fabric.server(self.context, lambda *_: (403, b"", {})) as (port, requests):
            plan = self.plan(self.controller(port), cloud())
            report = batch.collect(
                plan,
                self.out,
                allow_live=True,
                expected=plan.digest,
                credential=lambda _: fabric.MARKER,
            )
            self.assertEqual(len(requests), 1)
            self.assertTrue(requests[0][1])
        self.assertEqual(
            [entry["state"] for entry in report["jobs"]], ["partial", "complete"]
        )
        self.assertEqual([entry["receipts"] for entry in report["jobs"]], [1, 28])
        self.assertEqual(batch.verify_batch(self.out), report)
        self.check_private(fabric.MARKER)
