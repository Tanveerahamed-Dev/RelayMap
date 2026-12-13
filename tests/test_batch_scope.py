"""Independent review reconstruction, archive boundaries and scope projection."""

import copy
import json
import os
import shutil
from unittest.mock import patch

from relaymap import batch, batch_plan, operation_sources, source_plan
from relaymap.inventory import read_json
from tests.test_batch import Offline, center, cloud, manager, source
from tests.test_site_jobs import BASE, LAB, invoke

DEMO = BASE / "batch" / "demo.batch.json"


class ArchivalChecks(Offline):
    def test_demo_and_source_browser_share_the_review_fingerprint(self):
        plan = batch_plan.load(DEMO)
        view = source_plan.read_plan(DEMO)
        self.assertEqual(plan.digest, view["sha256"])
        self.assertEqual(view["devices"], 4)
        self.assertEqual(len(view["groups"]), 7)
        self.assertEqual({r["source_position"] for r in view["groups"]}, {1, 2, 3, 4})
        self.assertFalse(any(r["live"] for r in view["groups"]))
        (export,) = [r for r in view["groups"] if r["adapter_kind"] == "manager_export"]
        self.assertEqual(len(export["steps"]), 6)
        self.assertTrue(
            all(s["request"].startswith("Saved export") for s in export["steps"])
        )
        self.assertNotIn("GET", str([s["request"] for s in export["steps"]]))
        self.assertNotIn("192.0.2.", str(view))
        self.assertNotIn("AP-Lobby", str(view))
        proof = operation_sources.build(self.path, DEMO)
        self.assertEqual(proof["plan_sha256"], plan.digest)
        self.assertEqual(
            proof, operation_sources.verify(self.path, DEMO, expected=proof["sha256"])
        )
        changed = copy.deepcopy(view)
        changed["groups"][-2]["live"] = True
        with self.assertRaises(ValueError):
            source_plan.check(
                changed, operation_sources.entries(operation_sources.catalog())
            )

    def test_stored_request_projections_cannot_override_contract(self):
        plan = self.configure(source(), manager(), cloud(), center())
        data = json.loads(plan.raw)
        batch_plan.validate_record(data)
        wrong = []
        for i in range(4):
            value = copy.deepcopy(data)
            value["jobs"][i]["live"] = True
            wrong.append(value)
        for mutate in (
            lambda x: x.update(maximum_slots=99),
            lambda x: x["jobs"][0]["targets"][0]["commands"].update(
                ap_summary=x["jobs"][0]["targets"][0]["commands"]["ap_cdp"]
            ),
            lambda x: x["jobs"][0]["controls"].update(workers=32),
            lambda x: x["jobs"][1].update(export_sha256="short"),
            lambda x: x["jobs"][2]["operations"]["conditional_requests"].clear(),
            lambda x: x["jobs"][3]["operations"]["groups"].reverse(),
            lambda x: x["jobs"][3].update(unexpected=True),
        ):
            edit = copy.deepcopy(data)
            mutate(edit)
            wrong.append(edit)
        for i, doc in enumerate(wrong):
            with (
                self.subTest(edit=i),
                self.assertRaisesRegex(ValueError, "saved batch selections"),
            ):
                batch_plan.validate_record(doc)

    def test_changed_valid_response_folder_with_same_scope_during_dispatch_is_excluded(
        self,
    ):
        plan = self.configure(source())
        old = self.base / "earlier"
        batch.collect(plan, old)

        def on_completion(n, state, _):
            if state != "returned":
                return
            captured = self.path / "runs" / str(n)
            # Preserve the fresh return separately to model a racing file exchange.
            captured.rename(self.base / "aside")
            shutil.copytree(old / "runs" / "1", captured)

        result = batch.collect(plan, self.path, progress=on_completion)
        self.assertEqual(result["jobs"][0]["state"], "unbound_snapshot")
        self.assertEqual(result["summary"]["reports"], 0)
        self.assertIsNone(result["inventory"])
        self.assertTrue(result["summary"]["review"])

    def test_hard_linked_return_proof_and_foreign_source_position_are_refused(self):
        plan = self.configure(source())
        batch.collect(plan, self.path)
        try:
            os.link(self.path / "returns" / "1.json", self.base / "copy.json")
        except OSError:
            self.skipTest("hard links unavailable")
        with self.assertRaises(ValueError):
            batch.verify_batch(self.path)
        (self.path / "runs" / "5").mkdir()
        with self.assertRaisesRegex(ValueError, "unexpected batch source"):
            batch.verify_batch(self.path)

    def test_relative_plan_paths_do_not_depend_on_working_directory(self):
        shutil.copyfile(source()["plan"], self.base / "inventory.json")
        sample = self.configure({**source(), "plan": "inventory.json"})
        self.assertEqual(sample.items[0].plan, self.base / "inventory.json")

    def test_invalid_selection_blocks_all_sources_before_dispatch(self):
        prepared = self.configure(source(), manager())
        bad = {
            "parallel": 1,
            "jobs": [source(), {**center(), "plan": str(self.base / "not-here")}],
        }
        self.plan.write_text(json.dumps(bad), "utf8")
        with (
            patch.object(batch, "_task", side_effect=AssertionError("no dispatch")),
            self.assertRaises(ValueError),
        ):
            batch.collect(prepared, self.path, expected=prepared.digest)
        self.assertFalse(self.path.exists())

    def test_command_positions_unchanged_with_branch_and_per_site_limits(self):
        choice = {
            "name": "Lab",
            "type": "devices",
            "plan": str(LAB / "inventory.json"),
            "files": str(LAB / "before"),
            "limits": str(LAB / "session-limits.json"),
            "workers": 3,
        }
        identified = {
            "name": "Branches",
            "type": "devices",
            "plan": str(BASE / "identification" / "inventory.json"),
            "files": str(BASE / "identification" / "responses"),
        }
        plan = self.configure(choice, identified)
        data = invoke(
            "batch",
            "run",
            self.plan,
            "--out",
            self.path,
            "--plan-sha256",
            plan.digest,
            status=2,
        )
        self.assertEqual(data["summary"]["reports"], 2)
        self.assertEqual(data["jobs"][0]["parsed"], 51)
        self.assertEqual(data["jobs"][1]["parsed"], 22)
        self.assertEqual(plan.preview()["jobs"][0]["controls"]["workers"], 3)
        self.assertEqual(
            len(plan.preview()["jobs"][1]["targets"][0]["after_identification"]), 8
        )
        self.assertEqual(
            read_json(self.path / "runs" / "1" / "plan.json")["settings"]["limits"],
            plan.items[0].limits.record(),
        )
        self.assertEqual(batch.verify_batch(self.path)["sha256"], data["sha256"])

    def test_recovery_cannot_write_into_the_original_folder(self):
        plan = self.configure(cloud())
        with (
            patch.object(batch, "_gather", side_effect=InterruptedError),
            self.assertRaises(InterruptedError),
        ):
            batch.collect(plan, self.path)
        with self.assertRaisesRegex(ValueError, "outside"):
            batch.recover(self.path, self.path / "copy", plan_digest=plan.digest)
        self.assertFalse((self.path / "copy").exists())
        out = self.base / "recovery"
        result = invoke(
            "batch",
            "recover",
            self.path,
            "--out",
            out,
            "--plan-sha256",
            plan.digest,
            status=2,
        )
        self.assertEqual(result["state"], "recovered")
        self.assertEqual(result["summary"]["reports"], 1)
        self.assertEqual(
            invoke(
                "batch",
                "verify",
                out,
                "--source",
                self.path,
                "--expected",
                result["sha256"],
                status=2,
            ),
            result,
        )
