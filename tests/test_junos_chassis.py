"""Explicit Junos device scope, parser refusals and evidence isolation."""

import copy
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import (
    batch,
    batch_plan,
    collection_scope,
    junos_chassis,
    operation_sources,
    source_plan,
)
from relaymap import junos_tables as vc
from relaymap.analysis import compare
from relaymap.catalog import (
    COMMANDS,
    DEFAULT_DATASETS,
    command_for,
    parse,
    profile_commands,
    template_files,
)
from relaymap.changes import changes
from relaymap.checks import assurance, columns, evaluate
from relaymap.editor import read_inventory
from relaymap.engine import Files, _validate_plan, digest, encode, recover, run, verify
from relaymap.facts import inventory_facts
from relaymap.inventory import inventory, read_json
from relaymap.jobs import inspect_result
from relaymap.workspace import build_chassis_demo
from tests.test_collection_scope import drop
from tests.test_scheduling import cli

HERE = Path(__file__).resolve().parents[1] / "examples" / "junos-chassis"
CONFIG = HERE / "inventory.json"
INPUT = HERE / "responses"
DEVICES = inventory(read_json(CONFIG))
EDGE, PAIR = DEVICES


def raw(key):
    return (
        INPUT / (PAIR.name if key == vc.VERSIONS else EDGE.name) / (key + ".txt")
    ).read_bytes()


def reported(key):
    return parse(vc.PROFILE, key, raw(key))


def make(key, replace_with):
    body = raw(key)
    for old, new in replace_with:
        if old not in body:
            raise AssertionError(old)
        body = body.replace(old, new, 1)
    return body


class JunosContract(unittest.TestCase):
    def test_literal_selection_scope_and_parser_keys(self):
        self.assertEqual(
            vc.COMMANDS,
            {
                vc.MEMBERS: "show virtual-chassis",
                vc.PORTS: "show virtual-chassis vc-port all-members",
                vc.TOPOLOGY: "show virtual-chassis device-topology",
                vc.VERSIONS: "show version",
            },
        )
        self.assertEqual(
            set(profile_commands(vc.PROFILE)) - set(COMMANDS[vc.PROFILE]),
            set(vc.COMMANDS),
        )
        self.assertEqual(sum(len(columns(vc.PROFILE, k)) for k in vc.COMMANDS), 35)
        self.assertFalse(set(DEFAULT_DATASETS[vc.PROFILE]).intersection(vc.COMMANDS))
        status, listed = cli("catalog")
        self.assertEqual(status, 0)
        self.assertEqual(listed[vc.PROFILE], profile_commands(vc.PROFILE))
        self.assertEqual(len(listed[vc.PROFILE]), 18)
        self.assertEqual(
            EDGE.preview()["commands"], {key: vc.COMMANDS[key] for key in EDGE.datasets}
        )
        self.assertEqual(PAIR.preview()["commands"], {vc.VERSIONS: "show version"})
        for key, command in vc.COMMANDS.items():
            self.assertEqual(command_for(vc.PROFILE, key), command)
            self.assertEqual(tuple(reported(key)[0]), columns(vc.PROFILE, key))
            if key == vc.VERSIONS:
                self.assertEqual(
                    template_files(vc.PROFILE, key),
                    template_files(vc.PROFILE, "version"),
                )
            else:
                self.assertFalse(template_files(vc.PROFILE, key))
            for other in COMMANDS:
                if other == vc.PROFILE:
                    continue
                with self.assertRaises((ValueError, KeyError)):
                    command_for(other, key)
                with self.assertRaises(ValueError):
                    parse(other, key, raw(key))
                with self.assertRaises(ValueError):
                    columns(other, key)

    def test_reviewed_plans_exclude_aliases_duplicates_and_automatic_branches(self):
        row = read_json(CONFIG)["devices"][0]
        for extra in (
            {"platform": "auto"},
            {"platform": "cisco_ios"},
            {"datasets": [vc.PORTS, vc.PORTS]},
            {"datasets": [vc.VERSIONS, "version"]},
            {"datasets": ["version", vc.VERSIONS]},
            {"datasets": [vc.VERSIONS], "confirm_platform": True},
            {"datasets": [vc.PORTS], "transport": "nxapi"},
            {"datasets": [vc.MEMBERS + ".0"]},
            {
                "platform": "auto",
                "datasets": ["version"],
                "branches": {"juniper_junos": [vc.PORTS], "arista_eos": ["inventory"]},
            },
        ):
            with self.subTest(change=extra), self.assertRaises(ValueError):
                inventory({"devices": [{**row, **extra}]})
        with self.assertRaises(ValueError):
            _ = replace(EDGE, datasets=("version", vc.VERSIONS)).commands
        self.assertEqual(read_inventory(CONFIG), DEVICES)

    def test_native_bindings_are_opt_in_and_verified_offline(self):
        catalog = operation_sources.catalog()
        self.assertEqual(len(catalog["native"]), 7)
        self.assertEqual(
            {r["dataset"] for r in catalog["native"] if r["profile"] == "cisco_ios"},
            {"memory", "clock", "ntp"},
        )
        native = [row for row in catalog["native"] if row["profile"] == vc.PROFILE]
        self.assertEqual(len(native), 4)
        self.assertEqual(
            [r["matrix"][0]["rows"] for r in native],
            [[159], [175], [160], [20, 55, 73, 131]],
        )
        scope = source_plan.read_plan(CONFIG)
        sources = operation_sources.entries(catalog)
        source_plan.check(scope, sources)
        self.assertEqual(
            [s["request"] for group in scope["groups"] for s in group["steps"]],
            list(vc.COMMANDS.values()),
        )
        self.assertTrue(
            all(
                s["sources"] == ["native/" + vc.PROFILE + "/" + s["dataset"]]
                for group in scope["groups"]
                for s in group["steps"]
            )
        )
        edited = copy.deepcopy(scope)
        edited["groups"][0]["steps"][0]["request"] = vc.COMMANDS[vc.TOPOLOGY]
        with self.assertRaises(ValueError):
            source_plan.check(edited, sources)
        with (
            patch.dict(vc.COMMANDS, {vc.MEMBERS: vc.COMMANDS[vc.PORTS]}),
            self.assertRaises(ValueError),
        ):
            operation_sources.catalog()

    def test_scope_filter_removes_each_requested_operation_without_substitution(self):
        original = replace(EDGE, datasets=tuple(vc.COMMANDS))
        for key in vc.COMMANDS:
            filtered = collection_scope.prepare([original], drop([key]))
            self.assertEqual(
                filtered[0].commands, {k: v for k, v in vc.COMMANDS.items() if k != key}
            )
            self.assertEqual(
                filtered, collection_scope.verify_document(filtered.receipt())
            )
        filtered = collection_scope.prepare([original], drop(["version"]))
        self.assertNotIn(vc.VERSIONS, filtered[0].commands)
        standard = replace(EDGE, datasets=("version", "inventory"))
        cisco = replace(standard, name="ios", host="192.0.2.99", platform="cisco_ios")
        both = collection_scope.prepare([standard, cisco], drop([vc.VERSIONS]))
        self.assertEqual(both[0].datasets, ("inventory",))
        self.assertEqual(both[1].datasets, ("version", "inventory"))
        self.assertEqual(both, collection_scope.verify_document(both.receipt()))
        qualified = collection_scope.prepare(
            [replace(standard, confirm_platform=True), cisco], drop([vc.VERSIONS])
        )
        self.assertEqual(list(qualified), [cisco])

    def test_table_specific_acceptance_and_cross_selection_refusal(self):
        for key, n in zip(vc.COMMANDS, (3, 6, 9, 2), strict=True):
            rows = reported(key)
            self.assertEqual(len(rows), n)
            self.assertEqual(
                parse(vc.PROFILE, key, raw(key).replace(b"\n", b"\r\n")), rows
            )
            for other in vc.COMMANDS:
                if other == key:
                    continue
                with self.assertRaises(ValueError):
                    parse(vc.PROFILE, other, raw(key))
            for data in (
                b"",
                raw(key) + b"\0",
                b"\xff" + raw(key),
                b"\n".join(raw(key).splitlines()[:2]),
                raw(key) + b"x" * 4097,
            ):
                with self.assertRaises(ValueError):
                    parse(vc.PROFILE, key, data)
        self.assertEqual(reported(vc.MEMBERS)[0]["neighbor_id"], ["1", "2"])
        self.assertEqual(reported(vc.MEMBERS)[0]["interface"], ["vcp-0", "vcp-1"])
        self.assertEqual(reported(vc.MEMBERS)[0]["role"], "Master*")
        self.assertEqual(reported(vc.TOPOLOGY)[-1]["observer"], "fpc2")
        self.assertEqual(reported(vc.PORTS)[4]["status"], "Down")
        self.assertFalse(reported(vc.PORTS)[4]["neighbor_interface"])

    def test_missing_token_ambiguous_member_duplicate_observer_and_limits(self):
        for key, old, new in (
            (vc.MEMBERS, b"Prsnt", b"Prsn"),
            (vc.MEMBERS, b"1 (FPC 1)", b"0 (FPC 1)"),
            (vc.MEMBERS, b"(FPC 0)", b"(FPC 5-2)"),
            (vc.MEMBERS, b"Serial No", b"Serial"),
            (vc.PORTS, b"fpc1:", b"fpc0:"),
            (vc.PORTS, b"1  vcp-1", b"1"),
            (vc.PORTS, b"fpc2:", b"member2:"),
            (vc.PORTS, b"Down", b"Up"),
            (vc.TOPOLOGY, b"fpc1:", b"fpc0:"),
            (vc.TOPOLOGY, b"0200.0000.1000", b"0200"),
            (vc.TOPOLOGY, b"Neighbor List", b""),
            (vc.VERSIONS, b"fpc1:", b"fpc0:"),
            (vc.VERSIONS, b"fpc1:", b"node1:"),
            (vc.VERSIONS, b"JUNOS EX  Software Suite", b""),
            (vc.VERSIONS, b"Hostname: lab-pair", b""),
        ):
            broken = make(key, [(old, new)])
            with self.subTest(key=key, field=old), self.assertRaises(ValueError):
                parse(vc.PROFILE, key, broken)
        for key in vc.COMMANDS:
            with patch.object(vc, "MAX_SECTIONS", 1), self.assertRaises(ValueError):
                reported(key)
        with patch.object(vc, "MAX_RECORDS", 5), self.assertRaises(ValueError):
            reported(vc.PORTS)
        with patch.object(vc, "MAX_NEIGHBORS", 1), self.assertRaises(ValueError):
            reported(vc.MEMBERS)
        with patch.object(vc, "MAX_NEIGHBORS", 1), self.assertRaises(ValueError):
            reported(vc.TOPOLOGY)

    def test_numbered_version_split_preserves_differences_and_old_refusal(self):
        data = make(vc.VERSIONS, [(b"Hostname: lab-pair", b"Hostname: first")])
        rows = parse(vc.PROFILE, vc.VERSIONS, data)
        self.assertEqual(
            [(r["section"], r["hostname"]) for r in rows],
            [("fpc0", "first"), ("fpc1", "lab-pair")],
        )
        with self.assertRaises(ValueError):
            parse(vc.PROFILE, "version", data)
        node = parse(vc.PROFILE, vc.VERSIONS, data.replace(b"fpc", b"node"))
        self.assertEqual([v["section"] for v in node], ["node0", "node1"])
        self.assertEqual(
            len(parse(vc.PROFILE, vc.VERSIONS, data + b"\n{master:0}\n")), 2
        )


class JunosEvidence(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.out = self.root / "run"
        self.source = self.root / "responses"

    def sample(self, change, tag="case", devs=DEVICES):
        folder = self.root / tag
        folder.mkdir()
        for device in devs:
            files = folder / device.name
            files.mkdir()
            for key in device.datasets:
                data = change[key] if key in change else raw(key)
                if data is not None:
                    (files / (key + ".txt")).write_bytes(data)
        out = self.root / (tag + "-run")
        data = run(devs, Files(folder), out)
        self.assertEqual(data, verify(out))
        return data, junos_chassis.observations(data)

    def test_reciprocity_requires_distinct_members_and_clickable_provenance(self):
        snap = build_chassis_demo(self.out)
        data = junos_chassis.observations(snap)
        self.assertEqual(
            data["counts"],
            {
                "members": 3,
                "ports": 6,
                "observers": 3,
                "versions": 2,
                "pairs": 2,
                "review": 1,
                "coverage": 4,
            },
        )
        self.assertEqual(
            [(p["left"], p["right"]) for p in data["pairs"]], [("0", "1"), ("1", "2")]
        )
        self.assertTrue(
            all(p["topology_checked"] and len(p["proof"]) == 10 for p in data["pairs"])
        )
        self.assertTrue(
            all(
                len(obs["views"]) == 3 and obs["state"] == "consistent_views"
                for obs in data["observers"]
            )
        )
        self.assertEqual(snap["links"], [])
        self.assertFalse(data["incomplete"])
        self.assertTrue(data["review_needed"])
        (review,) = data["review"]
        self.assertEqual(
            (review["reason"], review["subject"]), ("peer_port_not_up", "FPC 0 / vcp-1")
        )
        for group in junos_chassis.TABLES:
            for item in data[group]:
                for ref in item["proof"]:
                    self.assertEqual(ref["device"], item["device"])
                    selected = inspect_result(
                        self.out,
                        ref["device"],
                        ref["dataset"],
                        offset=ref["row"] - 1,
                        limit=1,
                    )
                    self.assertEqual(len(selected["rows"]), 1)
                    self.assertEqual(ref["sha256"], selected["sha256"])
        (check,) = assurance(snap)["review"]
        self.assertEqual(
            (check["check"], check["evidence"]), ("chassis_review", review["proof"])
        )
        assets = inventory_facts(snap)
        self.assertFalse(assets["devices"][0]["serials"])
        self.assertEqual(
            [r["serials"] for r in assets["components"]],
            [["DEMO0001"], ["DEMO0002"], ["DEMO0003"]],
        )
        self.assertEqual(assets["devices"][1]["software"], ["13.2X51-D35.3"])
        self.assertTrue(all(v["member"] is None for v in data["versions"]))

    def test_rejected_or_missing_input_stays_visible_and_optional_topology_does_not_become_a_requirement(
        self,
    ):
        saved, partial = self.sample({vc.TOPOLOGY: None})
        self.assertEqual(saved["devices"][0]["status"], "partial")
        self.assertTrue(partial["incomplete"])
        self.assertFalse(partial["pairs"])
        self.assertEqual(partial["coverage"][2]["error"], "missing_capture")
        self.assertIsNone(partial["coverage"][2]["rows"])
        _, without = self.sample(
            {}, "two", [replace(EDGE, datasets=(vc.MEMBERS, vc.PORTS))]
        )
        self.assertEqual(len(without["pairs"]), 2)
        self.assertTrue(all(not p["topology_checked"] for p in without["pairs"]))
        self.assertFalse(without["incomplete"])
        _, missing = self.sample({vc.MEMBERS: None}, "unbound")
        self.assertFalse(missing["pairs"])
        self.assertTrue(all(not p["member"] for p in missing["ports"]))
        bad = make(vc.MEMBERS, [(b"Prsnt", b"Prsn")])
        target, rejected = self.sample({vc.MEMBERS: bad}, "refused")
        self.assertEqual(target["devices"][0]["results"][0]["sha256"], digest(bad))
        self.assertFalse(rejected["members"])
        self.assertEqual(
            (self.root / "refused-run" / "raw" / "0-vc_members.bin").read_bytes(), bad
        )

    def test_competing_or_conflicting_endpoints_remove_positive_pairs(self):
        cases = [
            (
                vc.PORTS,
                [(b"32000     1  vcp-1", b"32000     1  vcp-0")],
                "reverse_mismatch",
            ),
            (vc.PORTS, [(b"32000     1  vcp-1", b"32000     0  vcp-1")], "self_report"),
            (
                vc.PORTS,
                [(b"32000     1  vcp-1", b"1000      1  vcp-1")],
                "speed_mismatch",
            ),
            (vc.PORTS, [(b"vcp-0", b"1/0")], "reverse_mismatch"),
            (vc.MEMBERS, [(b"DEMO0001", b"demo0002")], "duplicate_serial"),
            (vc.MEMBERS, [(b"DEMO0001", b"...")], "serial_unconfirmed"),
            (vc.MEMBERS, [(b"(FPC 0)", b"(FPC 0-2)")], "ambiguous_fpc"),
            (vc.MEMBERS, [(b"1   vcp-0", b"2   vcp-0")], "member_pair_missing"),
            (vc.MEMBERS, [(b"1   vcp-0", b"1   vcp-1")], "member_port_unconfirmed"),
            (vc.TOPOLOGY, [(b"0200.0000.1000", b"0200.0000.1001")], "views_disagree"),
        ]
        for i, (key, edits, reason) in enumerate(cases):
            with self.subTest(case=i):
                _, view = self.sample({key: make(key, edits)}, str(i))
                self.assertIn(reason, [r["reason"] for r in view["review"]])
                self.assertFalse(
                    any(r["left"] == "0" and r["right"] == "1" for r in view["pairs"])
                )

    def test_unreported_member_and_device_id_are_not_interchangeable(self):
        top = raw(vc.TOPOLOGY).replace(b"       1    Prsnt", b"       8    Prsnt")
        self.assertNotEqual(top, raw(vc.TOPOLOGY))
        _, view = self.sample({vc.TOPOLOGY: top})
        self.assertFalse(view["pairs"])
        self.assertIn("unresolved_device", [r["reason"] for r in view["review"]])
        self.assertTrue(
            any(o["member"] == "1" and o["unit"] == "8" for o in view["observers"])
        )

    def test_version_match_requires_same_device_fpc_and_model(self):
        single = [replace(EDGE, datasets=(vc.MEMBERS, vc.VERSIONS))]
        _, unresolved = self.sample({}, devs=single)
        self.assertTrue(
            all(v["state"] == "model_differs" for v in unresolved["versions"])
        )
        changed = raw(vc.MEMBERS).replace(b"ex4200-48p", b"ex4550-32f")
        _, bound = self.sample({vc.MEMBERS: changed}, "bound", single)
        self.assertEqual([v["member"] for v in bound["versions"]], ["0", "1"])
        self.assertTrue(all(len(r["proof"]) == 2 for r in bound["versions"]))
        cluster = raw(vc.VERSIONS).replace(b"fpc", b"node")
        _, separate = self.sample(
            {vc.MEMBERS: changed, vc.VERSIONS: cluster}, "nodes", single
        )
        self.assertTrue(
            all(
                v["state"] == "separate_node" and v["member"] is None
                for v in separate["versions"]
            )
        )

    def test_dataset_rule_device_history_and_row_diffs_remain_direct(self):
        now = build_chassis_demo(self.out)
        before, view = self.sample(
            {
                vc.PORTS: make(
                    vc.PORTS, [(b"Down     32000", b"Up       32000     0  vcp-1")]
                )
            }
        )
        self.assertEqual(len(view["pairs"]), 3)
        self.assertEqual(view["review"], [])
        self.assertEqual(len(changes(before, now)["datasets"]), 4)
        (changed,) = compare(before, now)["changed"]
        self.assertEqual((changed["device"], changed["dataset"]), (EDGE.name, vc.PORTS))
        document = {
            "checks": [
                {
                    "name": "Up reports",
                    "dataset": vc.PORTS,
                    "platform": vc.PROFILE,
                    "column": "status",
                    "test": "equals",
                    "expect": "Up",
                    "devices": [EDGE.name],
                }
            ]
        }
        self.assertEqual(evaluate(before, document)["summary"], {"pass": 1})
        self.assertEqual(evaluate(now, document)["summary"], {"fail": 1})

    def test_batch_uses_original_device_scope_and_counts_review_once(self):
        planfile = self.root / "chassis.batch.json"
        planfile.write_bytes(
            encode(
                {
                    "parallel": 1,
                    "jobs": [
                        {
                            "name": "Lab",
                            "type": "devices",
                            "plan": str(CONFIG),
                            "files": str(INPUT),
                        }
                    ],
                }
            )
        )
        plan = batch_plan.load(planfile)
        result = batch.collect(plan, self.out, expected=plan.digest)
        self.assertEqual(
            batch.verify_batch(self.out, expected=result["sha256"]), result
        )
        self.assertEqual(result["summary"]["findings"], 1)
        self.assertEqual(result["summary"]["parsed"], 4)
        self.assertEqual(result["jobs"][0]["state"], "review")

    def test_changed_report_body_or_earlier_version_refuses_replay(self):
        snap = build_chassis_demo(self.out)
        plan = read_json(self.out / "plan.json")
        plan["versions"]["relaymap"] = "0.30.0"
        with self.assertRaisesRegex(ValueError, "Junos chassis selections"):
            _validate_plan(plan)
        for name in (
            "raw/0-vc_ports.bin",
            "report.html",
            "journal/0.json",
            "plan.json",
            "snapshot.sha256",
            "snapshot.json",
        ):
            f = self.out / name
            previous = f.read_bytes()
            f.write_bytes(previous + b" ")
            with self.assertRaises(ValueError):
                verify(self.out)
            f.write_bytes(previous)
        self.assertEqual(verify(self.out), snap)
        with self.assertRaises(ValueError):
            verify(self.out, expected="0" * 64)

    def test_interruption_replays_only_committed_evidence(self):
        stop = threading.Event()

        def done(*_):
            stop.set()

        with self.assertRaises(InterruptedError):
            run(DEVICES, Files(INPUT), self.out, workers=1, stop=stop, progress=done)
        saved = recover(self.out, self.root / "restored")
        self.assertEqual(verify(self.root / "restored"), saved)
        reviewed = junos_chassis.observations(saved)
        self.assertTrue(reviewed["incomplete"])
        self.assertTrue(all(r["basis"] == "recovery" for r in reviewed["coverage"]))
        self.assertFalse(reviewed["versions"])
        self.assertEqual(len(reviewed["pairs"]), 2)

    def test_cli_outcome_is_distinct_from_a_review_finding(self):
        rc, created = cli(
            "--activity-report",
            self.root / "activity.html",
            "chassis",
            "demo",
            "--out",
            self.out,
        )
        self.assertEqual(
            (
                rc,
                created["requested"],
                created["parsed"],
                created["chassis"]["counts"]["review"],
            ),
            (0, 4, 4, 1),
        )
        self.assertEqual(cli("replay", self.out, "--expected", created["sha256"])[0], 0)
        for key in junos_chassis.TABLES:
            rc, view = cli(
                "chassis",
                "evidence",
                self.out,
                "--table",
                key,
                "--expected",
                created["sha256"],
            )
            self.assertEqual(rc, 2)
            self.assertEqual(len(view[key]), view["counts"][key])
            self.assertFalse((set(junos_chassis.TABLES) - {key}).intersection(view))
        self.assertEqual(
            cli("chassis", "evidence", self.out, "--expected", "0" * 64)[0], 1
        )
        self.assertNotIn(EDGE.name, (self.root / "activity.html").read_text("utf8"))
