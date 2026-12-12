"""Reduction-only planning, verified replay and coverage distinctions."""

import copy
import shutil
import tempfile
import unittest
from collections import Counter
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import collection_scope as filters
from relaymap.analysis import compare
from relaymap.catalog import COMMANDS
from relaymap.changes import changes
from relaymap.editor import read_inventory
from relaymap.engine import Files, digest, encode, run, verify
from relaymap.inventory import Device, inventory, read_json
from relaymap.jobs import job_status, preview
from relaymap.workspace import build_scope_demo, build_workspace
from tests.test_scheduling import LAB

CONFIG = LAB / "inventory.json"
PLAN = LAB / "filters.json"
CAPTURES = LAB / "before"
WHOLE = read_inventory(CONFIG)
POLICY = read_json(PLAN)
LIMITS = read_json(LAB / "session-limits.json")
CORE, BORDER, LAB_DEVICE, ONE, TWO, THREE = [d.name for d in WHOLE]


def drop(keys, **where):
    return {"rules": [{"name": "Limit", "omit": keys, **where}]}


class ScopePolicy(unittest.TestCase):
    def test_every_fixed_task_can_be_removed_without_any_new_command(self):
        count = 0
        for profile, values in COMMANDS.items():
            original = Device("test", "192.0.2.7", profile, tuple(values))
            for key in values:
                with self.subTest(profile=profile, key=key):
                    reduced = filters.prepare([original], drop([key]))
                    self.assertEqual(len(reduced), 1)
                    self.assertEqual(
                        reduced[0].datasets, tuple(k for k in values if k != key)
                    )
                    self.assertEqual(
                        reduced[0].commands,
                        {k: literal for k, literal in values.items() if k != key},
                    )
                    [(omitted,)] = [
                        row["omitted"] for row in reduced.review()["entries"]
                    ]
                    self.assertEqual(omitted["commands"], {profile: values[key]})
                    self.assertEqual(
                        filters.verify_document(reduced.receipt()), reduced
                    )
                count += 1
        self.assertEqual(count, 200)

    def test_address_rules_handle_v4_v6_and_never_generate_a_target(self):
        example = [
            Device("v4", "192.0.2.33", "cisco_ios", ("version",)),
            Device("v6", "2001:db8::2", "cisco_ios", ("version",)),
            Device("outside", "198.51.100.5", "cisco_ios", ("version",)),
        ]
        rules = {
            "include": ["192.0.2.32/27", "2001:db8::/32"],
            "exclude": ["192.0.2.33"],
        }
        selection = filters.prepare(example, rules)
        self.assertEqual(tuple(selection), (example[1],))
        reasons = [r["reasons"] for r in selection.review()["entries"]]
        self.assertEqual(reasons, [["excluded_address"], [], ["outside_include"]])
        broad = filters.prepare(example, {"include": ["0.0.0.0/0", "::/0"]})
        self.assertEqual(tuple(broad), tuple(example))

    def test_conjunctive_selectors_and_overlap(self):
        d = [
            replace(device, account="West" if device.name in (ONE, TWO) else "Other")
            for device in WHOLE
        ]
        rules = {
            "rules": [
                {
                    "name": "Compound",
                    "networks": ["192.0.2.0/24"],
                    "devices": [ONE, THREE],
                    "platforms": ["cisco_ios"],
                    "accounts": ["West"],
                    "omit": ["mac", "arp"],
                },
                {"name": "Overlap", "devices": [ONE], "omit": ["mac"]},
                {
                    "name": "Elsewhere",
                    "networks": ["198.51.100.0/25"],
                    "omit_device": True,
                },
            ]
        }
        filtered = filters.prepare(d, rules)
        review = filtered.review()
        self.assertEqual(
            review["rule_matches"], {"Compound": 1, "Overlap": 1, "Elsewhere": 0}
        )
        self.assertEqual(review["unmatched_rules"], ["Elsewhere"])
        self.assertEqual(review["removed_selections"], 2)
        record = next(r for r in review["entries"] if r["device"] == ONE)
        self.assertEqual(
            next(r for r in record["omitted"] if r["dataset"] == "mac")["rules"],
            ["Compound", "Overlap"],
        )
        self.assertEqual(filtered[4], d[4])
        self.assertEqual(filtered[5], d[5])

    def test_prerequisite_closure_for_selected_vrfs_and_stp(self):
        original = Device(
            "s",
            "192.0.2.1",
            "cisco_nxos",
            (
                "version",
                "vrfs",
                "routes.BLUE",
                "routes.RED",
                "routes",
                "vlans",
                "stp.10",
                "stp.20",
                "stp_roots",
            ),
        )
        selected = filters.prepare([original], drop(["vrfs", "vlans"]))
        self.assertEqual(selected[0].datasets, ("version", "routes", "stp_roots"))
        self.assertEqual(
            Counter(
                item["reason"] for item in selected.review()["entries"][0]["omitted"]
            ),
            {"omitted": 2, "requires_vrfs": 2, "requires_vlans": 2},
        )
        group = filters.prepare([original], drop(["routes", "stp"]))
        self.assertEqual(group[0].datasets, ("version", "vrfs", "vlans", "stp_roots"))
        single = filters.prepare([original], drop(["routes.BLUE", "stp.10"]))
        self.assertEqual(
            single[0].datasets,
            ("version", "vrfs", "routes.RED", "routes", "vlans", "stp.20", "stp_roots"),
        )

    def test_version_confirmation_cannot_be_removed_independently(self):
        d = [
            WHOLE[0],
            replace(WHOLE[1], confirm_platform=True),
            Device("auto", "192.0.2.18", "auto", ("version", "mac")),
            Device("only", "192.0.2.26", "cisco_ios", ("version",)),
        ]
        selected = filters.prepare(d, drop(["version"]))
        self.assertEqual([x.name for x in selected], [CORE])
        self.assertNotIn("version", selected[0].datasets)
        self.assertEqual(
            [x["reasons"] for x in selected.review()["entries"]][1:],
            [
                ["requires_identification"],
                ["requires_identification"],
                ["no_remaining_tasks"],
            ],
        )
        self.assertEqual(
            selected.review()["removed_selections"],
            sum(len(x["omitted"]) for x in selected.review()["entries"]),
        )

    def test_shared_and_branch_commands_reduce_but_candidates_stay_unchanged(self):
        cases = inventory(
            {
                "devices": [
                    {"name": "A", "host": "192.0.2.1", "platform": "auto"},
                    {
                        "name": "B",
                        "host": "192.0.2.2",
                        "platform": "auto",
                        "branches": {
                            "cisco_ios": ["arp", "ports"],
                            "arista_eos": ["ports", "lldp"],
                        },
                    },
                ]
            }
        )
        reduced = filters.prepare(cases, drop(["ports", "arp"]))
        self.assertEqual(
            reduced[0].datasets, tuple(k for k in cases[0].datasets if k != "arp")
        )
        self.assertEqual(cases[1].candidates, reduced[1].candidates)
        self.assertEqual(
            dict(reduced[1].branches), {"cisco_ios": (), "arista_eos": ("lldp",)}
        )
        self.assertEqual(
            len(reduced.review()["entries"][0]["omitted"][0]["commands"]), 4
        )
        self.assertEqual(reduced.review()["removed_selections"], 4)

    def test_reject_bad_filters_and_no_seed_plans(self):
        bad_rules = [
            {"name": "No action"},
            {"name": "Empty", "omit": []},
            {"name": "Invalid", "omit_device": False},
            {"name": "Either", "omit_device": True, "omit": ["arp"]},
            {"name": "Nested", "skip": []},
            {"name": "Label", "accounts": ["not listed"], "omit": ["mac"]},
            {"name": "Label", "devices": ["no such device"], "omit": ["arp"]},
            {"name": "Label", "platforms": ["not supported"], "omit": ["arp"]},
            {"name": "Label", "omit": ["unregistered"]},
            {"name": "Label", "omit": ["arp", "arp"]},
            {"name": "Label", "omit": ["stp.99"]},
            {"name": "Label", "omit_device": 1},
            {"name": "*", "omit": ["arp"]},
            {"name": "Label", "password": "never", "omit": ["arp"]},
        ]
        rule = {"name": "Name", "omit": ["arp"]}
        invalid = [
            None,
            [],
            True,
            {},
            {"rules": []},
            {"include": []},
            {"exclude": []},
            {"scope": {}},
            {"rules": [rule, {**rule, "name": "NAME"}]},
            {"exclude": ["192.0.2.1/24"]},
            {"include": ["192.0.2.1", "192.0.2.1/32"]},
            {"include": ["example.invalid"]},
            {"exclude": ["fe80::2%3"]},
            {"exclude": ["192.0.2.1"]},
            {"include": ["198.51.100.0/24"]},
            {"rules": [{"name": "Entire", "omit_device": True}]},
        ]
        for policy in [*invalid, *({"rules": [item]} for item in bad_rules)]:
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                filters.prepare(WHOLE, policy)

    def test_saved_scope_binds_sources_choices_and_reduced_authority(self):
        chosen = filters.prepare(WHOLE, POLICY)
        self.assertEqual(len(chosen), 4)
        original = chosen.receipt()
        self.assertEqual(filters.verify_document(original, original["sha256"]), chosen)
        with self.assertRaises(ValueError):
            filters.verify_document(original, "0" * 64)
        for kind in ("source", "selection", "rule", "digest", "extra", "version"):
            changed = copy.deepcopy(original)
            if kind == "source":
                changed["source"][0]["host"] = "192.0.2.99"
            if kind == "selection":
                changed["filters"]["exclude"] = ["192.0.2.12"]
            if kind == "rule":
                changed["filters"]["rules"][0]["name"] = "Another"
            if kind == "digest":
                changed["sha256"] = "0" * 64
            if kind == "extra":
                changed["token"] = "unexpected"
            if kind == "version":
                changed["scope_format"] = True
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                filters.verify_document(changed)
        with self.assertRaises(TypeError):
            filters.prepare(chosen, POLICY)
        with self.assertRaises(ValueError):
            filters.validated(replace(chosen, effective=tuple(WHOLE)))
        with self.assertRaises(ValueError):
            filters.validated(replace(chosen, analysis=b"{}"))


class FilteredCollection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.enterClassContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        cls.selected = filters.prepare(WHOLE, POLICY)
        cls.plan = cls.root / "selected.json"
        filters.save(cls.selected, cls.plan)
        cls.digest = cls.selected.receipt()["sha256"]
        cls.full = cls.root / "all"
        cls.parent = cls.root / "filtered"
        cls.whole = run(WHOLE, Files(CAPTURES), cls.full)
        cls.scoped = build_scope_demo(cls.parent)
        cls.anchor = digest(encode(cls.scoped))

    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_scope_demo_and_actual_file_reads(self):
        calls = []

        class Recorder(Files):
            def collect(self, d, limit, stop):
                for key, content in super().collect(d, limit, stop):
                    calls.append((d.name, key))
                    yield key, content

        target = self.temp / "record"
        snapshot = run(self.selected, Recorder(CAPTURES), target)
        self.assertEqual(verify(target), snapshot)
        self.assertEqual({d.name for d in self.selected}, {CORE, BORDER, ONE, TWO})
        self.assertCountEqual(
            calls, [(d.name, key) for d in self.selected for key in d.datasets]
        )
        self.assertEqual(len(calls), 31)
        self.assertEqual(len(list((target / "raw").glob("*.bin"))), 31)
        self.assertEqual(len(list((target / "journal").glob("*.json"))), 4)
        self.assertEqual(
            sum(len(r["rows"]) for d in snapshot["devices"] for r in d["results"]), 66
        )
        self.assertEqual(
            len([r for r in snapshot["links"] if r["match"] == "excluded"]), 2
        )
        self.assertTrue(
            all(
                r["target"] is None
                for r in snapshot["links"]
                if r["match"] == "excluded"
            )
        )
        self.assertEqual(
            job_status(target)["collection_scope"]["active_selections"], 31
        )
        self.assertEqual(filters.decisions(snapshot)["sha256"], self.digest)
        self.assertEqual(filters.decisions(snapshot)["entries"][2]["requested"], 0)
        self.assertEqual(
            preview(self.selected)["collection_scope"]["reduced_devices"], 3
        )

    def test_excluded_names_cannot_open_a_target_when_ip_contradicts_name(self):
        source = self.temp / "conflicting"
        shutil.copytree(CAPTURES, source)
        body = source / CORE / "lldp.txt"
        original = body.read_bytes()
        changed = original.replace(
            b"System Name: floor-01", b"System Name: floor-03", 1
        )
        self.assertNotEqual(original, changed)
        body.write_bytes(changed)
        visited = []

        class Recorder(Files):
            def collect(self, d, limit, stop):
                visited.append(d.name)
                yield from super().collect(d, limit, stop)

        target = self.temp / "case"
        snap = run(self.selected, Recorder(source), target)
        self.assertEqual(snap, verify(target))
        self.assertNotIn(ONE, visited)
        self.assertNotIn(THREE, visited)
        self.assertEqual(
            next(r for r in snap["devices"] if r["name"] == ONE)["depth"], None
        )
        record = next(r for r in snap["links"] if r["address"] == WHOLE[3].host)
        self.assertEqual((record["match"], record["target"]), ("conflict", None))

    def test_manual_exclusions_never_turn_into_row_loss(self):
        for before, after, task, dev in (
            (self.whole, self.scoped, "task_excluded", "device_excluded"),
            (self.scoped, self.whole, "task_reselected", "device_reselected"),
        ):
            record = changes(before, after)
            self.assertEqual(record["summary"], {"unchanged": 31, task: 6})
            self.assertEqual(Counter(e["kind"] for e in record["inventory"]), {dev: 2})
            self.assertIn("collection_filters_changed", record["caveats"])
            self.assertTrue(
                all("removed" not in r for r in record["datasets"] if r["kind"] == task)
            )
            raw = compare(before, after)
            self.assertFalse(raw["changed"])
            self.assertEqual(
                Counter(row["reason"] for row in raw["not_comparable"]),
                {task: 6, dev: 2},
            )
        result = build_workspace(self.parent, self.temp / "pair", before=self.full)
        self.assertEqual(result["changes"]["task_excluded"], 6)
