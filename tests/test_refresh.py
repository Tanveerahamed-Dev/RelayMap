"""Refresh selection, discovery proof, origin tracking, recovery and negative cases."""

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap.analysis import compare
from relaymap.changes import changes
from relaymap.checks import evaluate
from relaymap.cli import main
from relaymap.connections import connections
from relaymap.editor import read_inventory
from relaymap.engine import Files, digest, encode, recover, run, verify
from relaymap.inventory import Device, read_json
from relaymap.jobs import inspect_result, job_status, preview
from relaymap.pages import PAGE_ROWS, PagedRows
from relaymap.refresh import assert_lineage, context, freshness
from relaymap.workspace import build_lab, build_workspace, verify_lab
from tests.test_pages import macs

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
CONFIG = LAB / "inventory.json"
CORE, BORDER, FLOOR = "core-01", "border-01", "floor-01"
SELECTION = (CORE, BORDER)


def hashes(folder):
    return {
        p.relative_to(folder): digest(p.read_bytes())
        for p in folder.rglob("*")
        if p.is_file()
    }


class RefreshTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.baseline = Path(tmp.name) / "original"
        cls.devices = read_inventory(CONFIG)
        cls.before = run(cls.devices, Files(LAB / "before"), cls.baseline)
        cls.frozen = hashes(cls.baseline)
        cls.anchor = digest(encode(cls.before))

    @classmethod
    def tearDownClass(cls):
        unittest.TestCase().assertEqual(hashes(cls.baseline), cls.frozen)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "selected"
        self.enterContext(
            patch(
                "socket.socket",
                side_effect=AssertionError("offline test opened a socket"),
            )
        )
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("no credentials"))
        )

    def capture(self, *, source=None, selected=SELECTION, allow_retained=False):
        result = run(
            self.devices,
            source or Files(LAB / "after"),
            self.out,
            refresh=self.baseline,
            selected=selected,
            allow_retained=allow_retained,
            expected=self.anchor,
        )
        self.assertEqual(verify(self.out, expected=digest(encode(result))), result)
        return result

    def cli(self, *args, status=0):
        with (
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors,
        ):
            self.assertEqual(
                main([str(arg) for arg in args]), status, errors.getvalue()
            )
        return json.loads(output.getvalue()) if output.getvalue() else None

    def test_only_selected_sources_open_and_copy_is_independent(self):
        calls = []

        class SelectedOnly(Files):
            def collect(self, device, limit, stop):
                calls.append(device.name)
                if device.name not in SELECTION:
                    raise AssertionError("a retained input was opened")
                yield from super().collect(device, limit, stop)

        snap = self.capture(source=SelectedOnly(LAB / "after"))
        self.assertEqual(calls, list(SELECTION))
        self.assertEqual(assert_lineage(self.before, snap)["retained_verified"], 4)
        self.assertEqual(snap["devices"][2:], self.before["devices"][2:])
        self.assertNotEqual(snap["devices"][0], self.before["devices"][0])
        self.assertEqual(snap["refresh"]["selected"], list(SELECTION))
        self.assertEqual(
            [r["round"] for r in snap["discovery"]], [1, 2, None, None, None, None]
        )
        self.assertTrue(all(r["reason"] == "retained" for r in snap["discovery"][2:]))
        self.assertEqual(connections(snap)["outcomes"], {"retained": 4, "offline": 2})
        self.assertTrue(connections(snap)["incomplete"])
        for p in (self.out / "raw").glob("3-*"):
            self.assertFalse(p.samefile(self.baseline / "raw" / p.name))
            self.assertEqual(
                digest(p.read_bytes()), self.frozen[p.relative_to(self.out)]
            )
        self.assertEqual(
            inspect_result(self.out, FLOOR, "version")["prior_origin"]["sha256"],
            self.anchor,
        )
        self.assertIsNone(inspect_result(self.out, CORE, "version")["prior_origin"])
        self.assertEqual(len(context(snap)["observation_times"]["retained"]), 4)

    def test_retained_multi_page_evidence_survives_removal_of_parent_and_original_inputs(
        self,
    ):
        devices = [
            Device("a", "192.0.2.40", "cisco_ios", ("mac",)),
            Device("b", "192.0.2.41", "cisco_ios", ("mac",)),
        ]
        count = 2 * PAGE_ROWS + 13
        with tempfile.TemporaryDirectory(dir=self.root) as simulation:
            area = Path(simulation)
            for d in devices:
                (area / d.name).mkdir()
                (area / d.name / "mac.txt").write_bytes(macs(count))
            parent = area / "parent"
            baseline = run(devices, Files(area), parent)
            (area / "a" / "mac.txt").write_bytes(macs(1))
            captured = run(
                devices, Files(area), self.out, refresh=parent, selected=("a",)
            )
            self.assertEqual(assert_lineage(baseline, captured)["retained_verified"], 1)
            self.assertEqual(len(list((self.out / "tables").iterdir())), 3)
            for page in (self.out / "tables").iterdir():
                self.assertFalse(page.samefile(parent / "tables" / page.name))
            anchor = digest(encode(captured))
        self.assertFalse(parent.exists())
        fresh = verify(self.out, expected=anchor)
        self.assertEqual(len(fresh["devices"][0]["results"][0]["rows"]), 1)
        rows = fresh["devices"][1]["results"][0]["rows"]
        self.assertIsInstance(rows, PagedRows)
        self.assertEqual(len(rows), count)
        self.assertEqual(
            inspect_result(self.out, "b", "mac", offset=count - 3)["rows"],
            list(rows)[-3:],
        )
        path = next((self.out / "tables").iterdir())
        path.write_bytes(b"changed page")
        with self.assertRaises(ValueError):
            verify(self.out, expected=anchor)

    def test_retained_tables_are_not_evidence_of_stability_or_a_passing_rule(self):
        snap = self.capture()
        diff = changes(self.before, snap)
        self.assertEqual(
            diff["summary"],
            {"not_refreshed": 32, "unchanged": 14, "rows_changed": 4, "timers_only": 1},
        )
        self.assertEqual(diff["caveats"], ["retained_evidence"])
        unchanged = [t for t in diff["datasets"] if t["kind"] == "unchanged"]
        self.assertTrue(all(t["device"] in SELECTION for t in unchanged))
        self.assertTrue(
            all(
                "removed" not in t and "added" not in t
                for t in diff["datasets"]
                if t["kind"] == "not_refreshed"
            )
        )
        exact = compare(self.before, snap)
        self.assertEqual(len(exact["not_comparable"]), 4)
        self.assertTrue(
            all(i["reason"] == "not_refreshed" for i in exact["not_comparable"])
        )
        rules = evaluate(snap, read_json(LAB / "checks.json"))
        self.assertEqual(rules["summary"], {"unknown": 5, "fail": 1})
        for decision in rules["evaluations"]:
            if decision["device"] not in SELECTION:
                self.assertEqual(decision["reason"], "not_refreshed")
        report = build_workspace(
            self.out,
            self.root / "view",
            before=self.baseline,
            rules=LAB / "checks.json",
        )
        self.assertEqual(report["lineage"]["retained_verified"], 4)
        self.assertTrue(report["incomplete"])

    def test_a_removed_neighbor_from_a_selected_seed_cannot_use_the_old_seed_row(self):
        subset = self.root / "inputs"
        shutil.copytree(LAB / "after" / CORE, subset / CORE)
        data = subset / CORE / "lldp.txt"
        text = data.read_bytes()
        self.assertIn(b"192.0.2.21", text)
        data.write_bytes(text.replace(b"192.0.2.21", b"192.0.2.99"))
        snap = self.capture(source=Files(subset), allow_retained=True)
        target = snap["devices"][1]
        self.assertIsNone(target["depth"])
        self.assertEqual(target["session"]["error"], "not_observed")
        self.assertEqual(snap["discovery"][1]["reason"], "not_observed")
        self.assertTrue(
            all(
                r["sha256"] is None and r["delivery"] == "not_sent"
                for r in target["results"]
            )
        )
        self.assertFalse(list((self.out / "raw").glob("1-*")))
        self.assertTrue(
            any(
                r["kind"] == "coverage_lost"
                for r in changes(self.before, snap)["datasets"]
            )
        )

    def test_stale_discovery_is_opt_in_and_identified_per_row(self):
        with self.assertRaisesRegex(ValueError, "select a seed"):
            run(
                self.devices,
                Files(LAB / "after"),
                self.out,
                refresh=self.baseline,
                selected=(BORDER,),
            )
        self.assertFalse(self.out.exists())
        snap = self.capture(selected=(BORDER,), allow_retained=True)
        trigger = snap["discovery"][1]
        self.assertEqual(trigger["round"], 2)
        (proof,) = trigger["evidence"]
        self.assertEqual(
            (proof["basis"], proof["origin"], proof["device"]),
            ("retained", self.before["id"], CORE),
        )
        self.assertEqual((proof["depth"], proof["original_depth"]), (None, 0))
        self.assertEqual(
            proof["sha256"],
            next(
                r["sha256"]
                for r in snap["devices"][0]["results"]
                if r["dataset"] == "lldp"
            ),
        )
        self.assertEqual(changes(self.before, snap)["summary"]["not_refreshed"], 43)

    def test_initial_inventory_and_parent_cannot_be_substituted_or_broadened(self):
        altered = [replace(self.devices[0], account="Different"), *self.devices[1:]]
        cases = (
            (self.devices, {}, ()),
            (self.devices, {}, ("typo",)),
            (self.devices, {}, (CORE, CORE)),
            (self.devices, {}, (BORDER,)),
            (self.devices, {"allow_retained": 1}, (CORE,)),
            (self.devices, {"expected": "0" * 64}, (CORE,)),
            (self.devices, {"limit": 512}, (CORE,)),
            (self.devices, {"resume": self.baseline}, (CORE,)),
            (altered, {}, (CORE,)),
            (list(reversed(self.devices)), {}, (CORE,)),
        )
        for devices, options, selected in cases:
            with (
                self.subTest(selection=selected, options=list(options)),
                self.assertRaises(ValueError),
            ):
                run(
                    devices,
                    Files(LAB / "after"),
                    self.out,
                    selected=selected,
                    refresh=self.baseline,
                    **options,
                )
            self.assertFalse(self.out.exists())
        with self.assertRaises(ValueError):
            run(self.devices, Files(LAB / "after"), self.out, selected=(CORE,))
        self.assertFalse(self.out.exists())
        with self.assertRaises(ValueError):
            run(
                [self.devices[0]],
                Files(LAB / "after", True),
                self.out,
                refresh=self.baseline,
                selected=(CORE,),
            )
        self.assertFalse(self.out.exists())

    def test_plans_and_cli_expose_selection_and_verify_both_anchors(self):
        plan = self.cli(
            "plan",
            CONFIG,
            "--refresh-from",
            self.baseline,
            "--select",
            CORE,
            "--select",
            BORDER,
        )
        self.assertEqual(plan["refresh"]["parent_sha256"], self.anchor)
        self.assertEqual(
            [d["action"] for d in plan["devices"]],
            ["refresh_device", "if_observed", *(["retain_device"] * 4)],
        )
        self.assertTrue(all(not d["commands"] for d in plan["devices"][2:]))
        result = self.cli(
            "import",
            CONFIG,
            LAB / "after",
            "--refresh-from",
            self.baseline,
            "--select",
            CORE,
            "--select",
            BORDER,
            "--parent-sha256",
            self.anchor,
            "--out",
            self.out,
            status=2,
        )
        self.assertEqual(
            (
                result["selected_devices"],
                result["selected_datasets"],
                result["selected_parsed"],
            ),
            (2, 19, 19),
        )
        self.assertTrue(result["mixed_times"])
        detail = self.cli(
            "freshness",
            self.out,
            "--expected",
            result["sha256"],
            "--parent",
            self.baseline,
            "--parent-sha256",
            self.anchor,
        )
        self.assertEqual(detail["verified_parent"]["retained_verified"], 4)
        self.assertEqual(detail["devices"][2]["basis"], "retained")
        self.cli(
            "freshness",
            self.out,
            "--parent",
            self.baseline,
            "--parent-sha256",
            "f" * 64,
            status=1,
        )
        self.cli("freshness", self.out, "--parent", self.out, status=1)
        self.cli("freshness", self.out, "--expected", "f" * 64, status=1)
        self.cli("plan", CONFIG, "--select", CORE, status=1)
        self.cli("plan", CONFIG, "--allow-retained-discovery", status=1)
        self.cli(
            "collect",
            CONFIG,
            "--refresh-from",
            self.baseline,
            "--select",
            CORE,
            "--out",
            self.root / "network",
            status=1,
        )
        self.assertFalse((self.root / "network").exists())

    def test_chain_preserves_the_oldest_source_for_untouched_evidence(self):
        first = self.capture()
        folder = self.root / "again"
        next_run = run(
            self.devices,
            Files(LAB / "after"),
            folder,
            refresh=self.out,
            selected=(
                CORE,
                FLOOR,
            ),
        )
        self.assertEqual(verify(folder), next_run)
        self.assertEqual(assert_lineage(first, next_run)["retained_verified"], 4)
        rows = {r["device"]: r for r in freshness(next_run)}
        self.assertEqual(rows[BORDER]["snapshot"], first["id"])
        self.assertEqual(rows["lab-01"]["snapshot"], self.before["id"])
        self.assertEqual(rows[CORE]["snapshot"], next_run["id"])
        self.assertEqual(rows[FLOOR]["snapshot"], next_run["id"])
        self.assertEqual(rows["floor-02"]["source_sha256"], self.anchor)
        self.assertIn("mixed_baseline", changes(first, next_run)["caveats"])
        with self.assertRaisesRegex(ValueError, "parent"):
            assert_lineage(self.before, next_run)

    def test_single_conditional_continuation_preserves_explicit_prior_evidence_permission(
        self,
    ):
        from relaymap import desktop

        class Cut(Files):
            def collect(self, device, limit, stop):
                for n, entry in enumerate(super().collect(device, limit, stop)):
                    if n == 1:
                        raise InterruptedError
                    yield entry

        with self.assertRaises(InterruptedError):
            self.capture(
                source=Cut(LAB / "after"), selected=(BORDER,), allow_retained=True
            )
        salvaged = self.root / "partial"
        recovered = recover(self.out, salvaged)
        plan = desktop.prepare(
            desktop.RAW, CONFIG, LAB / "after", self.root, resume=salvaged
        )
        self.assertTrue(plan.continuation_history)
        self.assertIn("Retained baseline observations", desktop.preview(plan))
        self.assertEqual(len(plan.retained), 5)
        self.assertEqual(recovered["discovery"][1]["evidence"][0]["basis"], "retained")
        new = run(
            self.devices,
            Files(LAB / "after"),
            plan.output,
            resume=salvaged,
            expected=plan.anchor,
        )
        self.assertEqual(verify(plan.output), new)
        self.assertEqual(new["refresh"]["selected"], [BORDER])
        self.assertEqual(new["devices"][1]["status"], "complete")
        self.assertEqual(connections(new)["outcomes"], {"retained": 5, "offline": 1})

    def test_recovery_keeps_selection_and_only_restarts_interrupted_member(self):
        calls = []

        class Cut(Files):
            def collect(self, d, limit, stop):
                calls.append(d.name)
                for n, row in enumerate(super().collect(d, limit, stop)):
                    if d.name == BORDER and n == 2:
                        raise InterruptedError
                    yield row

        with self.assertRaises(InterruptedError):
            self.capture(source=Cut(LAB / "after"))
        self.assertEqual(calls, list(SELECTION))
        recovery = self.root / "recovery"
        interrupted = recover(self.out, recovery)
        self.assertEqual(verify(recovery), interrupted)
        self.assertEqual(interrupted["devices"][1]["session"]["stage"], "interrupted")
        self.assertEqual(
            assert_lineage(self.before, interrupted)["retained_verified"], 4
        )
        with self.assertRaisesRegex(ValueError, "recovery"):
            run(
                self.devices,
                Files(LAB / "after"),
                self.root / "wrong",
                refresh=recovery,
                selected=SELECTION,
            )
        self.assertEqual(
            preview(self.devices, recovery)["devices"][2]["action"], "retain_device"
        )
        destination = self.root / "cli-continuation"
        with (
            redirect_stdout(io.StringIO()) as log,
            redirect_stderr(io.StringIO()) as progress,
        ):
            code = main(
                [
                    "import",
                    str(CONFIG),
                    str(LAB / "after"),
                    "--continue-from",
                    str(recovery),
                    "--out",
                    str(destination),
                ]
            )
        self.assertEqual(code, 2)
        self.assertEqual(
            json.loads(log.getvalue())["current_coverage"]["current_devices"], 1
        )
        states = {
            int(line.split()[1]): line.split()[2]
            for line in progress.getvalue().splitlines()
            if line.startswith("Device ")
        }
        self.assertEqual(
            states, {i: "complete" if i == 2 else "retained" for i in range(1, 7)}
        )
        calls.clear()

        class Resume(Files):
            def collect(self, d, limit, stop):
                calls.append(d.name)
                yield from super().collect(d, limit, stop)

        finished = self.root / "continued"
        result = run(self.devices, Resume(LAB / "after"), finished, resume=recovery)
        self.assertEqual(calls, [BORDER])
        self.assertEqual(verify(finished), result)
        self.assertEqual(result["refresh"], interrupted["refresh"])
        self.assertEqual(set(result["continuation"]["retained"]), {"0"})
        self.assertEqual(connections(result)["outcomes"], {"retained": 5, "offline": 1})
        self.assertEqual(freshness(result)[0]["basis"], "continued")
        self.assertEqual(freshness(result)[1]["basis"], "selected")
        self.assertEqual(assert_lineage(self.before, result)["retained_verified"], 4)

    def test_damaged_retained_record_or_missing_journal_cannot_be_recovered(self):
        class Stop(Files):
            def collect(self, d, limit, stop):
                raise InterruptedError

        with self.assertRaises(InterruptedError):
            self.capture(source=Stop(LAB / "after"))
        record = self.out / "journal" / "2.json"
        backup = record.read_bytes()
        row = json.loads(backup)
        row["elapsed_ms"] += 1
        record.write_bytes(encode(row))
        with self.assertRaisesRegex(ValueError, "inherited"):
            recover(self.out, self.root / "forged")
        record.write_bytes(backup)
        record.rename(self.root / "moved.json")
        with self.assertRaisesRegex(ValueError, "missing"):
            recover(self.out, self.root / "incomplete")

    def test_partial_preparation_never_publishes_a_live_plan_or_contacts_a_device(self):
        with (
            patch("relaymap.engine._copy_record", side_effect=InterruptedError),
            patch.object(
                Files, "collect", side_effect=AssertionError("issued a request")
            ),
            self.assertRaises(InterruptedError),
        ):
            self.capture()
        self.assertTrue((self.out / "preparing.json").is_file())
        self.assertFalse((self.out / "plan.json").exists())
        self.assertEqual(job_status(self.out)["state"], "preparing")
        with self.assertRaisesRegex(ValueError, "retained copy"):
            recover(self.out, self.root / "unsafe")

    def test_report_and_plan_corruption_are_detected(self):
        snap = self.capture()
        original = read_json(self.out / "plan.json")
        for update in (
            {"selected": [CORE]},
            {"allow_retained_discovery": "yes"},
            {"retained": {}},
            {"origins": {}},
            {"parent_id": snap["id"]},
            {"original_source": "ssh"},
        ):
            changed = {**original, "refresh": {**original["refresh"], **update}}
            (self.out / "plan.json").write_bytes(encode(changed))
            with self.subTest(keys=list(update)), self.assertRaises(ValueError):
                verify(self.out)
        (self.out / "plan.json").write_bytes(encode(original))
        (self.out / "report.html").write_text("invalid")
        with self.assertRaisesRegex(ValueError, "report differs"):
            verify(self.out)

    def test_offline_lab_verified_and_wrong_parent_receipt_rejected(self):
        info = build_lab(self.out, refresh=True)
        self.assertEqual(verify_lab(self.out), info)
        self.assertEqual(info["lineage"]["retained_verified"], 4)
        info["lineage"]["retained_verified"] = 0
        (self.out / "workspace.json").write_bytes(encode(info))
        with self.assertRaisesRegex(ValueError, "lineage"):
            verify_lab(self.out)
