"""Do not relax a scoped response check when narrowing the follow-up job."""

import copy
import shutil

from relaymap import batch_plan, collection_scope, source_plan
from relaymap.engine import _validate_plan, verify
from relaymap.inventory import inventory, read_json
from tests.test_gap_plan import Local
from tests.test_vlan_queries import CONFIG, FILES, LEAF, details


class DisplayChecks(Local):
    def check(self, dataset, alter, error):
        src = self.root / "inputs"
        shutil.copytree(FILES, src)
        file = src / LEAF / (dataset + ".txt")
        raw = file.read_bytes()
        replacement = alter(raw)
        self.assertNotEqual(raw, replacement)
        file.write_bytes(replacement)
        self.start(CONFIG.parent, inputs=src)
        first = details(self.parent, LEAF, dataset)
        self.assertEqual(first["error"], error)
        narrow = self.issue(tables=[LEAF + "/" + dataset])
        self.assertEqual(narrow.job.devices[-1].datasets, (dataset,))
        self.assertTrue(narrow.job.devices[-1].require_vlan_layout)
        report = self.paired(narrow, src)
        now = details(verify(self.after), LEAF, dataset)
        self.assertEqual(first["sha256"], now["sha256"])
        self.assertEqual(now["error"], error)
        self.assertEqual(report["summary"]["now_accepted"], 0)
        self.assertEqual(report["summary"]["still_unavailable"], 1)
        index = source_plan.read_plan(self.review / "followup.site.json")
        self.assertIn("original VLAN", str(index["groups"][-1]["steps"]))
        prior = read_json(self.after / "plan.json")
        prior["versions"]["relaymap"] = "0.33.0"
        with self.assertRaisesRegex(ValueError, "explicit layout"):
            _validate_plan(prior)

    def test_same_duplicate_nexus_cell_refused_even_without_per_vlan_commands(self):
        def duplicate(body):
            lines = body.splitlines(keepends=True)
            index = next(i for i, row in enumerate(lines) if b"Operational Mode" in row)
            lines.insert(index, lines[index])
            return b"".join(lines)

        self.check("switchports", duplicate, "ambiguous_switchport_value")

    def test_vlan_inventory_only_is_still_checked_against_native_columns(self):
        self.check(
            "vlans",
            lambda b: b.replace(b"Status", b" Status", 1),
            "unconfirmed_vlan_layout",
        )

    def test_layout_binding_is_explicit_in_new_projections_only(self):
        raw = read_json(CONFIG)
        self.assertTrue(
            all("require_vlan_layout" not in d.record() for d in inventory(raw))
        )
        raw["devices"][1]["require_vlan_layout"] = True
        devices = inventory(raw)
        self.assertTrue(devices[1].preview()["require_vlan_layout"])
        altered = copy.deepcopy(raw)
        altered["devices"][1]["require_vlan_layout"] = 1
        with self.assertRaises(ValueError):
            inventory(altered)
        no_tables = copy.deepcopy(raw)
        no_tables["devices"][1]["datasets"] = ["ports"]
        with self.assertRaises(ValueError):
            inventory(no_tables)
        subset = collection_scope.prepare(
            devices,
            {
                "rules": [
                    {
                        "name": "Remove",
                        "devices": [LEAF],
                        "omit": ["vlans", "switchports"],
                    }
                ]
            },
        )
        self.assertFalse(subset[1].require_vlan_layout)
        self.assertEqual(collection_scope.verify_document(subset.receipt()), subset)
        review = self.root / "checked.json"
        from relaymap.site_jobs import encode

        review.write_bytes(encode(raw))
        approved = batch_plan.compile_plan(
            {
                "parallel": 1,
                "jobs": [
                    {
                        "name": "Access",
                        "type": "devices",
                        "plan": str(review),
                        "files": str(FILES),
                    }
                ],
            },
            self.root,
        )
        doc = batch_plan.decode(approved.raw)
        batch_plan.validate_record(doc)
        doc["collector"] = "0.33.0"
        with self.assertRaises(ValueError):
            batch_plan.validate_record(doc)
