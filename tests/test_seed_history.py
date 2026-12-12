"""Historical seeds must be independently authorized, recent and re-identified."""

import copy
import io
import json
import shutil
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from relaymap import collection_scope
from relaymap import seed_history as seeds
from relaymap.cli import main
from relaymap.editor import read_inventory
from relaymap.engine import Files, _validate_plan, digest, encode, recover, run, verify
from relaymap.inventory import Device
from relaymap.jobs import preview
from relaymap.refresh import assert_lineage
from relaymap.workspace import build_manager_demo, build_workspace

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
CONFIG = LAB / "inventory.json"
FLEET = read_inventory(CONFIG)
BEFORE = LAB / "before"
BORDER = "border-01"
FLOOR = "floor-02"


def call(*argv, code=0):
    sink, err = io.StringIO(), io.StringIO()
    with redirect_stdout(sink), redirect_stderr(err):
        status = main([str(x) for x in argv])
    if status != code:
        raise AssertionError((status, code, err.getvalue()))
    return json.loads(sink.getvalue()) if code != 1 else err.getvalue()


class SeedReview(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.example = Path(folder.name) / "sim"
        cls.basis = cls.example / "before"
        cls.result = cls.example / "after"
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            cls.second = seeds.demo(cls.example)
            cls.initial = verify(cls.basis)
            cls.report = seeds.inspect(FLEET, cls.basis, days=7)
            cls.choice = seeds.choose(cls.basis, cls.report, [BORDER, FLOOR])

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )

    def test_selection_does_not_add_targets_or_change_original_plan(self):
        s = verify(self.result)
        self.assertEqual(s, self.second)
        self.assertEqual(s["inventory"], self.initial["inventory"])
        self.assertEqual(
            self.report["counts"],
            {"original_seed": 1, "eligible": 4, "unconfirmed_serial": 1},
        )
        self.assertEqual(s["seed_history"]["sha256"], self.choice.expected)
        self.assertNotIn(str(self.basis), str(s))
        self.assertEqual(
            [d["seed"] for d in s["devices"]], [True, False, False, False, False, False]
        )
        self.assertEqual(
            [row["round"] for row in s["discovery"]], [1, 1, None, None, 1, None]
        )
        self.assertEqual(
            [row["reason"] for row in s["discovery"]],
            [
                "seed",
                "history_seed",
                "not_observed",
                "not_observed",
                "history_seed",
                "not_observed",
            ],
        )
        result = seeds.evidence(s, self.basis)
        self.assertTrue(result["basis_replayed"])
        self.assertEqual(result["confirmed"], 1)
        self.assertFalse(seeds.evidence(s)["basis_replayed"])
        good, bad = result["decisions"]
        self.assertEqual(good["after_version"], 7)
        self.assertEqual(bad["after_version"], 0)
        self.assertEqual(bad["error"], "history_serial_changed")
        self.assertEqual(
            bad["version_sha256"], self.initial["devices"][4]["results"][0]["sha256"]
        )
        rows = s["devices"][4]["results"]
        self.assertEqual(rows[0]["rows"], [])
        self.assertTrue(
            all(r["delivery"] == "not_sent" and r["sha256"] is None for r in rows[1:])
        )
        self.assertFalse((self.result / "raw/4-arp.bin").exists())
        self.assertEqual(len(list((self.result / "raw").glob("4-*"))), 1)
        self.assertTrue((self.result / "raw/4-version.bin").exists())

    def test_unrequested_excluded_and_noneligible_names_cannot_be_selected(self):
        for names in [
            [],
            ["core-01"],
            ["lab-01"],
            [FLOOR, FLOOR],
            ["missing"],
            ["FLOOR-02"],
            [BORDER, "missing"],
        ]:
            with self.subTest(names=names), self.assertRaises(ValueError):
                seeds.choose(self.basis, self.report, names)
        narrowed = collection_scope.prepare(FLEET, {"exclude": ["192.0.2.12/32"]})
        review = seeds.inspect(narrowed, self.basis, days=7)
        self.assertEqual(review["counts"]["excluded"], 1)
        with self.assertRaises(ValueError):
            seeds.choose(self.basis, review, [FLOOR])
        allowed = seeds.choose(self.basis, review, [BORDER])
        snap = run(narrowed, Files(BEFORE), self.root / "scoped", seed_choice=allowed)
        self.assertNotIn(FLOOR, {d["name"] for d in snap["devices"]})
        self.assertEqual(verify(self.root / "scoped"), snap)
        self.assertEqual(seeds.evidence(snap, self.basis)["confirmed"], 1)
        with self.assertRaises(ValueError):
            run(FLEET, Files(BEFORE), self.root / "changed", seed_choice=allowed)
        self.assertFalse((self.root / "changed").exists())

    def test_selection_and_window_are_part_of_the_digest(self):
        other = seeds.choose(self.basis, self.report, [FLOOR, BORDER])
        self.assertEqual(other, self.choice)
        one = seeds.choose(self.basis, self.report, [FLOOR])
        self.assertNotEqual(one.expected, other.expected)
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            seeds.choose(self.basis, self.report, [FLOOR], expected=other.expected)
        for edited in (
            replace(other, days=6),
            replace(other, names=(FLOOR,)),
            replace(other, expected="a" * 64),
        ):
            with self.assertRaises(ValueError):
                seeds.authorize(FLEET, edited, "files")
        with self.assertRaisesRegex(ValueError, "snapshot digest mismatch"):
            seeds.inspect(FLEET, self.basis, days=7, prior_sha256="a" * 64)

    def test_age_and_absolute_cutoffs_use_utc_version_time(self):
        end = datetime.fromisoformat(self.initial["finished"])
        late = (end + timedelta(days=8)).isoformat()
        report = seeds.inspect(FLEET, self.basis, at=late, days=7)
        self.assertEqual(report["counts"].get("eligible", 0), 0)
        self.assertEqual(report["counts"]["outside_window"], 5)
        with self.assertRaises(ValueError):
            seeds.authorize(FLEET, self.choice, "files", at=late)
        since = (end.date() - timedelta(days=1)).isoformat()
        recent = seeds.inspect(FLEET, self.basis, at=late, since=since)
        self.assertEqual(recent["counts"]["eligible"], 4)
        self.assertNotEqual(
            seeds.choose(self.basis, recent, [BORDER, FLOOR]).expected,
            self.choice.expected,
        )
        future = (end - timedelta(days=1)).isoformat()
        with self.assertRaisesRegex(ValueError, "future"):
            seeds.inspect(FLEET, self.basis, at=future, days=7)
        for kwargs in (
            {},
            {"days": 0},
            {"days": True},
            {"days": 3651},
            {"days": 7, "since": since},
            {"since": "2999-01-01"},
            {"since": "2026-04-31"},
            {"since": "20260201"},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                seeds.inspect(FLEET, self.basis, **kwargs)

    def test_filters_for_changed_assignments_and_required_version(self):
        target = FLEET[1]
        for edited, reason in [
            (replace(target, host="192.0.2.200"), "address_changed"),
            (replace(target, name="replacement"), "address_reassigned"),
            (
                replace(target, name="elsewhere", host="192.0.2.199"),
                "absent_from_prior",
            ),
            (replace(target, port=2222), "assignment_changed"),
            (replace(target, account="changed"), "assignment_changed"),
            (
                replace(target, platform="auto", datasets=("version", "arp")),
                "unsupported_identity_profile",
            ),
            (replace(target, datasets=("arp", "version")), "version_must_be_first"),
        ]:
            reviewed = seeds.inspect([FLEET[0], edited], self.basis, days=7)
            self.assertEqual(reviewed["decisions"][1]["status"], reason)
        with self.assertRaisesRegex(ValueError, "invalid dataset"):
            seeds.inspect(
                [FLEET[0], replace(target, platform="auto")], self.basis, days=7
            )
        # Any changed approved command set invalidates a signed-off digest,
        # including changes on a device that was not selected as an extra start.
        changed = [replace(FLEET[0], datasets=("version",)), *FLEET[1:]]
        with self.assertRaises(ValueError):
            seeds.authorize(changed, self.choice, "files")

    def test_incomplete_shared_serial_and_inherited_records_not_reused(self):
        data = self.root / "captures"
        names = ["floor-01", "floor-02", "floor-03"]
        for name in names[:2]:
            (data / name).mkdir(parents=True)
            shutil.copyfile(
                BEFORE / "floor-01/version.txt", data / name / "version.txt"
            )
        devices = [
            Device(name, f"192.0.2.{11 + i}", "cisco_ios", ("version",))
            for i, name in enumerate(names)
        ]
        run(devices, Files(data), self.root / "basis")
        review = seeds.inspect(FLEET, self.root / "basis", days=7)
        self.assertEqual(review["counts"]["shared_serial"], 2)
        self.assertEqual(review["counts"]["incomplete_prior"], 1)
        run(
            FLEET,
            Files(BEFORE),
            self.root / "partial",
            refresh=self.basis,
            selected=["core-01"],
        )
        partial = seeds.inspect(FLEET, self.root / "partial", days=7)
        self.assertEqual(partial["counts"]["earlier_transaction"], 5)

    def test_prior_method_cannot_change_and_controller_is_ineligible(self):
        for source in ("ssh", "network", "toolkit"):
            with self.assertRaises(ValueError):
                seeds.authorize(FLEET, self.choice, source)
        build_manager_demo(self.root / "controller")
        with self.assertRaises(ValueError):
            seeds.inspect(FLEET, self.root / "controller", days=7)

    def test_cannot_reuse_replaced_evidence_after_review(self):
        original = self.root / "prior"
        shutil.copytree(self.basis, original)
        choice = replace(self.choice, folder=original)
        path = original / "raw" / "1-version.bin"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            run(FLEET, Files(BEFORE), self.root / "attempt", seed_choice=choice)
        self.assertFalse((self.root / "attempt").exists())
        with self.assertRaises(ValueError):
            seeds.evidence(self.second, original)

    def test_controlled_prior_failure_unknown_and_changed_serial(self):
        prior = seeds.entries(self.second)[FLOOR]
        version = (BEFORE / FLOOR / "version.txt").read_bytes()
        old = self.initial["devices"][4]["results"][0]["rows"]
        self.assertIsNone(seeds.version_error("cisco_ios", version, old, prior))
        for value in ([], ["None"], ["serial1", "serial2"], "0", "unknown", "—"):
            check = [dict(old[0], serial=value)]
            self.assertEqual(
                seeds.version_error("cisco_ios", version, check, prior),
                "history_serial_unconfirmed",
            )
        self.assertEqual(
            seeds.version_error("cisco_ios", version, old + old, prior),
            "history_serial_unconfirmed",
        )
        self.assertEqual(
            seeds.version_error(
                "cisco_ios", version, old, {**prior, "serial": "OTHER"}
            ),
            "history_serial_changed",
        )
        other = (BEFORE / BORDER / "version.txt").read_bytes()
        self.assertEqual(
            seeds.version_error("cisco_ios", other, old, prior),
            "history_platform_unconfirmed",
        )
        self.assertEqual(
            seeds.version_error("cisco_ios", version + other, old, prior),
            "history_platform_unconfirmed",
        )

    def test_failed_or_missing_version_never_opens_a_followup_file(self):
        for index, value in enumerate(
            (
                "missing_capture",
                b"",
                b"unrecognized",
                (BEFORE / BORDER / "version.txt").read_bytes(),
            )
        ):
            calls = []

            class Guarded(Files):
                def collect(self, device, limit, stop, reply=value, observed=calls):
                    if device.name == FLOOR:
                        observed.extend(device.datasets)
                        yield "version", reply
                    else:
                        yield from super().collect(device, limit, stop)

            root = self.root / str(index)
            snap = run(FLEET, Guarded(BEFORE), root, seed_choice=self.choice)
            self.assertEqual(calls, ["version"])
            self.assertEqual(snap, verify(root))
            self.assertTrue(
                all(
                    r["delivery"] == "not_sent"
                    for r in snap["devices"][4]["results"][1:]
                )
            )

    def test_rejected_name_evidence_keeps_the_source_row_without_triggering_a_device(
        self,
    ):
        source = self.root / "input"
        (source / "core-01").mkdir(parents=True)
        raw = (BEFORE / "core-01" / "lldp.txt").read_bytes()
        self.assertIn(b"border-01", raw)
        body = raw.replace(b"border-01", b"lab-01")
        (source / "core-01" / "lldp.txt").write_bytes(body)
        fleet = collection_scope.prepare(
            [replace(FLEET[0], datasets=("lldp",)), *FLEET[1:3]],
            {"exclude": [FLEET[2].host]},
        )
        snap = run(fleet, Files(source), self.root / "blocked")
        held = snap["discovery"][1]
        self.assertEqual(held["reason"], "not_observed")
        self.assertEqual(held["conflicts"], 1)
        self.assertEqual(held["blocked"][0]["sha256"], digest(body))
        self.assertEqual(held["blocked"][0]["dataset"], "lldp")
        self.assertTrue(held["blocked"][0]["conflict"])
        self.assertIsNone(held["round"])
        self.assertEqual(verify(self.root / "blocked"), snap)

    def test_schedule_keeps_original_limits_when_first_round_grows(self):
        from relaymap.scheduling import parse_limits, summary

        limits = parse_limits(
            json.loads((LAB / "session-limits.json").read_bytes()), FLEET
        )
        choice = seeds.choose(
            self.basis, self.report, ["floor-01", FLOOR, "floor-03", BORDER]
        )
        snap = run(
            FLEET,
            Files(BEFORE),
            self.root / "limited",
            workers=5,
            limits=limits,
            seed_choice=choice,
        )
        self.assertEqual(sum(t["round"] == 1 for t in snap["discovery"]), 5)
        self.assertEqual(summary(snap)["state"], "verified")
        self.assertLessEqual(summary(snap)["peak"], 3)
        self.assertEqual(verify(self.root / "limited"), snap)

    def test_stale_selection_cannot_change_current_source_or_plan_after_approval(self):
        prior = seeds.entries(self.second)[FLOOR]
        self.assertEqual(prior["serial"], "SIMFLR00002")
        options = seeds.decision(self.report, [BORDER, FLOOR])
        plain = preview(FLEET)
        plan = seeds.annotate(copy.deepcopy(plain), options)
        self.assertEqual(plan["seed_history"]["sha256"], self.choice.expected)
        for before, after in zip(plain, plan["devices"], strict=True):
            if before["name"] not in (BORDER, FLOOR):
                self.assertEqual(before, after)
                continue
            self.assertEqual(after["action"], "history_seed")
            self.assertEqual(list(after["commands"]), ["version"])
            self.assertEqual(
                {**after["commands"], **after["after_identity_confirmation"]},
                before["commands"],
            )
            self.assertFalse(after["seed"])
        changed = copy.deepcopy(options)
        changed["selected"][FLOOR]["serial"] = "REPLACED"
        mutated = {**self.second, "seed_history": changed}
        with self.assertRaises(ValueError):
            seeds.evidence(mutated, self.basis)

    def test_invalid_record_rejected_even_with_recomputed_local_digest(self):
        original = json.loads((self.result / "plan.json").read_bytes())
        for field, value in (
            ("index", True),
            ("round", -1),
            ("serial", "unknown"),
            ("captured", "1900-01-01T00:00:00+00:00"),
            ("platform", "arista_eos"),
            ("host", "192.0.2.99"),
            ("version_sha256", "wrong"),
        ):
            plan = copy.deepcopy(original)
            section = plan["seed_history"]
            section["selected"][FLOOR][field] = value
            section.pop("sha256")
            section["sha256"] = digest(encode(section).rstrip(b"\n"))
            with self.subTest(field=field), self.assertRaises(ValueError):
                _validate_plan(plan)
        old = copy.deepcopy(original)
        old["versions"]["relaymap"] = "0.18.0"
        with self.assertRaisesRegex(ValueError, "compatible"):
            _validate_plan(old)
        with self.assertRaises(ValueError):
            _validate_plan({**original, "seed_history": None})

    def test_replay_rejects_rewriting_the_discovery_round_or_bypassing_an_identity_gate(
        self,
    ):
        target = self.root / "copy"
        shutil.copytree(self.result, target)
        path = target / "journal/4.json"
        data = json.loads(path.read_bytes())
        data["depth"] = 1
        path.write_bytes(encode(data))
        with self.assertRaises(ValueError):
            verify(target)
        # Replace the guarded transaction with an accepted one at the same
        # depth, retaining an inconsistent historical serial in the plan.
        other = self.root / "valid"
        run(FLEET, Files(BEFORE), other, seed_choice=self.choice)
        policy = json.loads((other / "plan.json").read_bytes())
        altered = policy["seed_history"]
        altered["selected"][FLOOR]["serial"] = "OTHER"
        altered.pop("sha256")
        altered["sha256"] = digest(encode(altered).rstrip(b"\n"))
        (other / "plan.json").write_bytes(encode(policy))
        with self.assertRaisesRegex(ValueError, "parse status changed"):
            verify(other)

    def test_refresh_must_use_compatible_selection_and_not_report_old_guards_as_new(
        self,
    ):
        with self.assertRaisesRegex(ValueError, "reselect"):
            run(
                FLEET,
                Files(BEFORE),
                self.root / "incompatible",
                refresh=self.result,
                selected=["core-01"],
            )
        chosen = [BORDER]
        snap = run(
            FLEET,
            Files(BEFORE),
            self.root / "refresh",
            refresh=self.result,
            selected=chosen,
            seed_choice=self.choice,
        )
        self.assertEqual(snap, verify(self.root / "refresh"))
        self.assertEqual(assert_lineage(self.second, snap)["retained_verified"], 5)
        self.assertEqual(
            [d["round"] for d in snap["discovery"]], [None, 1, None, None, None, None]
        )
        check = seeds.evidence(snap, self.basis)
        self.assertEqual(check["confirmed"], 1)
        self.assertEqual(check["decisions"][1]["transaction"], "retained")
        fresh = run(
            FLEET,
            Files(BEFORE),
            self.root / "new",
            refresh=self.result,
            selected=["core-01"],
            seed_choice=self.choice,
        )
        retained = seeds.evidence(fresh, self.basis)
        self.assertTrue(retained["decisions"][0]["recorded_match"])
        self.assertFalse(retained["decisions"][0]["confirmed"])
        self.assertEqual(retained["confirmed"], 0)

    def test_recovery_requires_same_explicit_seed_selection_before_continuing(self):
        stop = threading.Event()

        class Interrupted(Files):
            def collect(self, device, limit, flag):
                if device.name == FLOOR and device.datasets[0] == "arp":
                    flag.set()
                    raise InterruptedError
                yield from super().collect(device, limit, flag)

        partial, reviewed, done = (self.root / k for k in ("partial", "saved", "done"))
        with self.assertRaises(InterruptedError):
            run(
                FLEET,
                Interrupted(BEFORE),
                partial,
                workers=1,
                stop=stop,
                seed_choice=self.choice,
            )
        prior = recover(partial, reviewed)
        self.assertEqual(prior, verify(reviewed))
        self.assertEqual(seeds.evidence(prior, self.basis)["confirmed"], 0)
        self.assertEqual(prior["devices"][4]["results"][0]["status"], "ok")
        self.assertEqual(prior["devices"][4]["session"]["stage"], "interrupted")
        with self.assertRaisesRegex(ValueError, "reselect"):
            run(FLEET, Files(BEFORE), done, resume=reviewed)
        result = run(
            FLEET, Files(BEFORE), done, resume=reviewed, seed_choice=self.choice
        )
        self.assertEqual(verify(done), result)
        self.assertEqual(result["devices"][4]["status"], "complete")
        self.assertEqual(result["discovery"][4]["reason"], "history_seed")
        self.assertEqual(seeds.evidence(result, self.basis)["confirmed"], 1)

    def test_manual_review_import_verification_and_refusals(self):
        review = call("seeds", "review", CONFIG, self.basis, "--days", 7)
        self.assertEqual(review["counts"]["eligible"], 4)
        args = [
            "--seed-from",
            self.basis,
            "--seed-days",
            7,
            "--seed-device",
            BORDER,
            "--seed-device",
            FLOOR,
        ]
        plan = call("plan", CONFIG, *args)
        self.assertEqual(plan["seed_history"]["sha256"], self.choice.expected)
        call("plan", CONFIG, "--seed-days", 7, code=1)
        call("plan", CONFIG, *args, "--seed-sha256", "0" * 64, code=1)
        out = self.root / "reviewed"
        result = call(
            "import",
            CONFIG,
            BEFORE,
            *args,
            "--seed-sha256",
            self.choice.expected,
            "--out",
            out,
        )
        self.assertEqual(result["history_seeds"], 2)
        self.assertEqual(result["identity_confirmed"], 2)
        replay = call(
            "seeds",
            "evidence",
            out,
            "--basis",
            self.basis,
            "--expected",
            result["sha256"],
        )
        self.assertTrue(replay["basis_replayed"])
        self.assertEqual(replay["confirmed"], 2)
        self.assertEqual(call("seeds", "evidence", self.result, code=2)["confirmed"], 1)
        self.assertEqual(
            call("discovery", out)["discovery"][1]["reason"], "history_seed"
        )
        with patch(
            "relaymap.cli.getpass.getpass",
            side_effect=AssertionError("no password prompt"),
        ):
            call("collect", CONFIG, *args, "--out", self.root / "live", code=1)
            call("preflight", CONFIG, *args, code=1)
        self.assertFalse((self.root / "live").exists())

    def test_ordinary_comparison_and_renewed_run_render_only_their_verified_evidence(
        self,
    ):
        target = self.root / "pair"
        build_workspace(self.result, target, before=self.basis)
        html = (target / "report.html").read_text("utf8")
        self.assertIn("history_serial_changed", html)
        self.assertNotIn(str(self.basis), html)
        data = json.loads(
            html.split('<script id="snapshot" type="application/json">', 1)[1].split(
                "</script>", 1
            )[0]
        )
        self.assertNotIn("history_seeds", data["runs"][0])
        self.assertEqual(
            data["runs"][1]["history_seeds"]["sha256"], self.choice.expected
        )
