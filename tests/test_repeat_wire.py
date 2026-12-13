"""Fresh per-source credentials and transport boundaries on loopback only."""

from unittest.mock import patch

from relaymap import batch, batch_repeat
from relaymap.accounts import Login
from tests import catalyst_samples as center
from tests.ssh_samples import ORIGINAL, VERSION
from tests.test_batch_repeat import single
from tests.test_batch_wire import MixedWireBase
from tests.test_site_jobs import invoke
from tests.test_transport import LocalShell


class TwoSessions(LocalShell):
    """One local listener, one reviewed host key, two independent captures."""

    def _serve(self):
        self.listener.settimeout(30)
        for _ in range(2):
            if self.done.is_set():
                break
            self.shell.clear()
            super()._serve()


class RepeatWire(MixedWireBase):
    def earlier(self, plan, credential):
        self.before = self.base / "before"
        self.first = batch.collect(
            plan,
            self.before,
            expected=plan.digest,
            allow_live=True,
            credential=credential,
        )
        self.pin = self.first["sha256"]

    def select(self, *names):
        return batch_repeat.review(
            self.config, self.before, expected=self.pin, names=names
        )

    def test_one_new_login_for_the_selected_device_and_no_controller_access(self):
        with (
            TwoSessions({VERSION: ORIGINAL}) as server,
            center.server(self.context, lambda *_: (403, b"", {})) as (port, requests),
        ):
            plan = self.plan(self.controller(port), self.device(server), single())
            first = Login(server.username, server.password)
            supply = {"Campus": center.MARKER, "Terminal": {"default": first}}
            self.earlier(plan, lambda item: supply.pop(item.name))
            self.assertFalse(supply)
            self.assertIsNone(first._secret)
            self.assertEqual((server.commands, len(requests)), ([VERSION], 1))
            self.assertTrue(requests[0][1])
            self.assertEqual(self.first["jobs"][0]["state"], "partial")
            # A corrupt, omitted controller configuration must never be reopened.
            (self.base / "center.json").write_text("unavailable", encoding="utf8")
            self.ca.write_bytes(b"")
            args = (
                self.config,
                self.before,
                "--expected",
                self.pin,
                "--job",
                "Terminal",
            )
            preview = invoke("batch", "repeat-plan", *args)
            self.assertEqual([item["name"] for item in preview["jobs"]], ["Terminal"])
            self.assertNotIn(center.MARKER, str(preview))
            self.assertNotIn("Campus", str(preview))
            run = (
                "batch",
                "repeat",
                *args,
                "--out",
                self.out,
                "--plan-sha256",
                preview["plan_sha256"],
            )
            with (
                patch("getpass.getpass", side_effect=AssertionError("unauthorized")),
                patch("builtins.input", side_effect=AssertionError("unauthorized")),
            ):
                self.assertIn("live", invoke(*run, status=1))
            self.assertFalse(self.out.exists())
            with (
                patch("builtins.input", return_value=server.username) as user,
                patch("getpass.getpass", return_value=server.password) as password,
            ):
                result = invoke(*run, "--live")
            self.assertEqual((user.call_count, password.call_count), (1, 1))
            self.assertEqual(server.commands, [VERSION, VERSION])
            self.assertEqual(server.auth_attempts, ["password", "password"])
            self.assertEqual(len(requests), 1)
        self.assertTrue(result["parent_checked"])
        self.assertEqual(result["summary"]["live_jobs"], 1)
        self.assertEqual(result["jobs"][0]["authenticated"], 1)
        self.assertEqual(result["repeat"]["jobs"][0]["previous_position"], 2)
        self.assertEqual(
            result["jobs"][0]["table_comparison"]["counts"],
            {"new_gap": 0, "now_accepted": 0, "still_unavailable": 0},
        )
        self.check_private(server.password, center.MARKER)

    def test_controller_only_repeat_rebinds_the_same_reviewed_paths(self):
        files = center.pages()

        def answer(index, path):
            if index == 0:
                return 403, b"", {}
            self.assertEqual(path, center.ORDER[index - 1][0])
            return files[center.ORDER[index - 1][1]]

        with (
            LocalShell({VERSION: ORIGINAL}) as server,
            center.server(self.context, answer) as (port, requests),
        ):
            plan = self.plan(self.device(server), self.controller(port))
            login = Login(server.username, server.password)
            answers = {"Terminal": {"default": login}, "Campus": center.MARKER}
            self.earlier(plan, lambda item: answers.pop(item.name))
            self.assertEqual(len(requests), 1)
            self.pins.write_bytes(b"")
            (self.base / "devices.json").write_bytes(b"")
            again = self.select("Campus")
            self.assertEqual(again.preview()["maximum_slots"], 1)
            prompts = []

            def ask(job):
                self.assertEqual(len(requests), 1)
                prompts.append(job.name)
                return center.MARKER

            next_result = batch.collect(
                again, self.out, expected=again.digest, allow_live=True, credential=ask
            )
            self.assertEqual(prompts, ["Campus"])
            self.assertEqual([r[0] for r in requests[1:]], [v[0] for v in center.ORDER])
            self.assertTrue(all(r[1] for r in requests))
            self.assertEqual(server.commands, [VERSION])
            self.assertEqual(server.auth_attempts, ["password"])
        self.assertEqual(next_result["repeat"]["jobs"][0]["receipts"], 1)
        self.assertEqual(next_result["jobs"][0]["receipts"], 10)
        self.assertNotIn("table_comparison", next_result["jobs"][0])
        self.check_private(server.password, center.MARKER)
        with patch("socket.socket", side_effect=AssertionError("replay is offline")):
            self.assertEqual(
                batch.verify_batch(self.out, parent=self.before), next_result
            )

    def test_changed_target_trust_and_parent_during_review_never_start_new_work(self):
        with (
            LocalShell({VERSION: ORIGINAL}) as server,
            center.server(self.context, lambda *_: (403, b"", {})) as (port, requests),
        ):
            plan = self.plan(self.device(server), self.controller(port))
            initial = {
                "Terminal": {"default": Login(server.username, server.password)},
                "Campus": center.MARKER,
            }
            self.earlier(plan, lambda item: initial.pop(item.name))
            selected = self.select("Terminal", "Campus")

            def blocked(_):
                self.fail("asked for credentials on an invalid review")

            for file in (
                self.pins,
                self.ca,
                self.base / "devices.json",
                self.base / "center.json",
            ):
                before = file.read_bytes()
                file.write_bytes(before + b"\n")
                try:
                    with self.subTest(path=file.name), self.assertRaises(ValueError):
                        batch.collect(
                            selected,
                            self.out,
                            expected=selected.digest,
                            allow_live=True,
                            credential=blocked,
                        )
                finally:
                    file.write_bytes(before)
            for altered in (self.pins, self.ca, self.before / "jobs.csv", self.config):
                saved = altered.read_bytes()
                answer = Login(server.username, server.password)

                def change(job, answer=answer, altered=altered, saved=saved):
                    if job.name == "Terminal":
                        return {"default": answer}
                    altered.write_bytes(
                        saved + b" " if altered != self.config else b"{}"
                    )
                    return center.MARKER

                try:
                    with (
                        self.subTest(path=altered.name),
                        self.assertRaises(ValueError),
                        patch.object(
                            batch,
                            "_dispatch",
                            side_effect=AssertionError("dispatch before final check"),
                        ),
                    ):
                        batch.collect(
                            selected,
                            self.out,
                            expected=selected.digest,
                            allow_live=True,
                            credential=change,
                        )
                    self.assertIsNone(answer._secret)
                    self.assertIsNone(answer._user)
                finally:
                    altered.write_bytes(saved)
            self.assertFalse(self.out.exists())
            self.assertEqual(server.auth_attempts, ["password"])
            self.assertEqual(len(requests), 1)

    def test_an_offline_choice_from_a_live_batch_needs_no_credentials(self):
        with center.server(self.context, lambda *_: (403, b"", {})) as (port, requests):
            plan = self.plan(self.controller(port), single())
            self.earlier(plan, lambda item: center.MARKER)
            self.assertEqual(len(requests), 1)
            with patch(
                "socket.socket", side_effect=AssertionError("must remain offline")
            ):
                selected = self.select("Chassis")
                self.assertFalse(selected.live)
                with self.assertRaises(ValueError):
                    batch.collect(
                        selected, self.out, allow_live=True, expected=selected.digest
                    )
                result = batch.collect(
                    selected,
                    self.out,
                    expected=selected.digest,
                    credential=lambda _: self.fail("asked for a credential"),
                )
                self.assertEqual(
                    batch.verify_batch(self.out, parent=self.before), result
                )
                self.assertEqual(result["summary"]["live_jobs"], 0)
            self.assertEqual(len(requests), 1)
        self.check_private(center.MARKER)
