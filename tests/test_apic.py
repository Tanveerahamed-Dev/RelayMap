"""APIC tests derive every accepted property from the public synthetic example."""

import copy
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import apic_capture as capture
from relaymap import apic_contract as api
from relaymap import batch, batch_plan, history, source_plan
from relaymap.analysis import compare
from relaymap.apic_cli import evidence
from relaymap.apic_input import Export, Responses
from relaymap.apic_model import summary
from relaymap.changes import changes
from relaymap.checks import assurance, columns, evaluate
from relaymap.connections import connections
from relaymap.engine import digest, encode, recover, verify
from relaymap.facts import inventory_facts
from relaymap.inventory import read_json
from relaymap.jobs import inspect_result, job_status
from relaymap.paths import adjacency
from relaymap.workspace import build_apic_demo
from tests.apic_samples import EXAMPLE, HOME, classes, document, envelope, scope, split
from tests.test_scheduling import cli


def kind_rows(rows, key):
    return [d[key] for d in rows if key in d]


class APICContract(unittest.TestCase):
    def test_legacy_batch_view_preserves_the_original_data_and_content_policy(self):
        from relaymap.batch_view import render

        # The two complete HTML digests were recorded independently with 0.29.0.
        for jobs, expected in (
            ([], "f55c15901dfcadaa7570468d0e1b8031b3ab8dd968b7d3df06d54b189d3839a7"),
            (
                [{"type": "manager_export"}, {"type": "dashboard"}],
                "6508e15107ac55a83c7cd748c2b3bfdf23f5e0af079aca18445674699d3a45d6",
            ),
        ):
            original = render({"collector": "0.29.0", "jobs": jobs})
            self.assertEqual(digest(original), expected)
            self.assertNotIn(b'"apic_export"', original)
            self.assertIn(
                b'"apic_export"', render({"collector": "0.30.0", "jobs": jobs})
            )

    def test_frozen_requests_and_dependency_order(self):
        plan = api.review(scope())
        self.assertEqual(plan["method"], "GET")
        self.assertEqual([row["class"] for row in plan["requests"]], api.ROOTS)
        self.assertEqual(
            [row["file"] for row in plan["requests"]], [k + ".json" for k in api.ROOTS]
        )
        self.assertEqual(plan["max_requests"], 11)
        self.assertFalse(any("?" in row["path"] for row in plan["requests"]))
        self.assertEqual(plan["requests"][7]["path"], "/api/node/class/fvTenant.json")
        for settings in (
            {"port": True},
            {"controller": ""},
            {"port": 65536},
            {"classes": []},
            {"classes": ["fvTenant"]},
            {"classes": ["fabricNode", "fabricNode"]},
            {"classes": ["fabricNode", "fvCtx"]},
            {"classes": ["fabricNode", "fvIp", "fvCEp"]},
            {"classes": ["fabricNode", "fvRsCEpToPathEp"]},
            {"classes": ["fabricNode", "fabricNodePEp"]},
            {"classes": ["fabricNode", {}]},
            {"classes": tuple(api.ROOTS)},
            {"path": "/"},
        ):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                api.parse_scope({**scope().record(), **settings})
        for selection in (
            scope(["fabricNode"]),
            scope(host="192.0.2.12"),
            scope(port=444),
        ):
            self.assertNotEqual(
                api.review(selection)["plan_sha256"], plan["plan_sha256"]
            )
        for host in ("192.0.2.11", "198.51.100.23", "203.0.113.12", "2001:db8::1"):
            with self.assertRaises(ValueError):
                api.live_host(scope(host=host))
        # Returned reviews must be independent from the installed contract.
        with patch.dict(api.FIELDS, {"fabricNode": list(api.FIELDS["fabricNode"])}):
            plan = api.review(scope())
            plan["requests"][0]["properties"].clear()
            self.assertEqual(len(api.FIELDS["fabricNode"]), 6)

    def test_sample_pin_and_numeric_counts_are_distinct(self):
        source = EXAMPLE.read_bytes()
        self.assertEqual(digest(source), api.DEMO)
        self.assertEqual(digest(encode(api.project(source))), api.DEMO_PROJECTION)
        for blob in (
            source + b" ",
            encode(document()),
            encode({"imdata": document()["imdata"], "totalCount": "synthetic-sample"}),
        ):
            with self.assertRaises(api.Refusal):
                api.project(blob)
        with self.assertRaises(api.Refusal):
            api.project(source, "fabricNode")
        self.assertFalse(api.project(envelope(document()["imdata"]))["sample"])

    def test_published_hierarchy_has_exact_positions_and_only_selected_attributes(self):
        raw = document()["imdata"]
        fields = {}
        origins = {}

        def visit(row, pos, parent):
            ((key, obj),) = row.items()
            fields.setdefault(key, set()).update(obj["attributes"])
            self.assertEqual(parent, api.PARENT.get(key))
            origins[tuple(pos)] = (key, obj["attributes"])
            for i, child in enumerate(obj.get("children", ()), 1):
                visit(child, [*pos, i], key)

        for i, row in enumerate(raw, 1):
            visit(row, [i], None)
        self.assertEqual(fields, {k: set(v) for k, v in api.FIELDS.items()})
        self.assertEqual(len(fields), 30)
        self.assertEqual(sum(map(len, fields.values())), 82)
        self.assertEqual(len(origins), 65)
        result = api.project(EXAMPLE.read_bytes())
        for row in result["items"]:
            self.assertEqual(
                origins.pop(tuple(row["position"])), (row["kind"], row["fields"])
            )
        self.assertFalse(origins)

    def test_refuse_typed_counts_wrong_class_duplicate_keys_and_children_on_get(self):
        items = document()["imdata"]
        for value in ("036", "-1", None, False, "0", 36, "36 ", "3.6e1"):
            with self.assertRaises(api.Refusal):
                api.project(encode({"imdata": items, "totalCount": value}))
        for raw in (
            b"{}",
            b"\xff",
            b'{"imdata":[], "imdata":[], "totalCount":"0"}',
            b'{"imdata":NaN, "totalCount":"0"}',
            envelope([]),
            envelope([None]),
            envelope([items[5]]),
        ):
            with self.assertRaises(api.Refusal):
                api.project(raw, "fabricNode")
        with self.assertRaisesRegex(api.Refusal, "unsupported_hierarchy"):
            api.project(envelope([items[23]]), "fvTenant")
        with self.assertRaisesRegex(api.Refusal, "unsupported_hierarchy"):
            api.project(envelope([items[0], items[23]["fvTenant"]["children"][0]]))
        with self.assertRaisesRegex(api.Refusal, "controller_error"):
            api.project(envelope([{"error": {}}]))
        with self.assertRaisesRegex(api.Refusal, "empty_node_inventory"):
            api.project(envelope([]))
        self.assertEqual(api.project(envelope([]), "fvIp")["items"], [])

    def test_replay_validates_shape_position_order_gaps_and_types(self):
        projected = api.project(EXAMPLE.read_bytes())
        for index, pos in (
            (0, [0]),
            (0, [True]),
            (0, [2]),
            (1, [1]),
            (2, [60]),
            (24, [23, 1]),
            (26, [24, 3, 1]),
            (24, [24, 1, 1]),
            (0, [1] * 10),
        ):
            forged = copy.deepcopy(projected)
            forged["items"][index]["position"] = pos
            with self.subTest(index=index, pos=pos), self.assertRaises(api.Refusal):
                api.validate_projection(forged, None)
        for name, value in (
            ("dn", ""),
            ("name", False),
            ("name", "\n"),
            ("serial", None),
            ("role", " " * 2),
            ("id", "0" * 1025),
        ):
            forged = copy.deepcopy(projected)
            forged["items"][0]["fields"][name] = value
            with self.assertRaises(api.Refusal):
                api.validate_projection(forged, None)
        with (
            patch.object(api, "MAX_ROWS", 37),
            self.assertRaisesRegex(api.Refusal, "object_limit"),
        ):
            api.project(EXAMPLE.read_bytes())
        with (
            patch.object(api, "MAX_NODES", 4),
            self.assertRaisesRegex(api.Refusal, "object_limit"),
        ):
            api.project(EXAMPLE.read_bytes())
        with patch.object(api, "MAX_DEPTH", 2), self.assertRaises(api.Refusal):
            api.project(EXAMPLE.read_bytes())

    def test_operation_sources_distinguish_class_and_export_only_records(self):
        plan = source_plan.read_plan(HOME / "scope.json")
        self.assertEqual(len(plan["groups"]), 1)
        steps = plan["groups"][0]["steps"]
        self.assertEqual(
            [s["request"] for s in steps], ["GET " + api.PATHS[k] for k in api.ROOTS]
        )
        self.assertFalse(any(s["dataset"] in api.PARENT for s in steps))
        self.assertNotIn(scope().controller, repr(plan))
        for key, kind in api.DATASETS.items():
            self.assertEqual(list(columns(api.PROFILE, key)), api.FIELDS[kind])
        with self.assertRaises(ValueError):
            columns(api.PROFILE, "fvCEp")


class APICOffline(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("no credentials"))
        )
        self.out = self.root / "out"
        self.items = document()["imdata"]

    def from_export(self, *, name="out"):
        data = self.root / (name + ".json")
        data.write_bytes(envelope(self.items))
        result = capture.collect(None, Export(data), self.root / name)
        self.assertEqual(verify(self.root / name), result)
        return result

    def test_example_provenance_management_and_no_direct_sessions(self):
        saved = build_apic_demo(self.out)
        self.assertTrue(saved["apic"]["sample"])
        self.assertIsNone(saved["scope"])
        meta = saved["apic"]
        expected = {
            "objects": 65,
            "nodes": 5,
            "neighbors": 5,
            "groups": 3,
            "endpoints": 5,
            "contracts": 1,
            "filters": 1,
            "matched_bindings": 2,
            "review_items": 3,
            "receipts": 1,
        }
        self.assertEqual({k: summary(saved)[k] for k in expected}, expected)
        views = inventory_facts(saved)
        self.assertEqual(len(views["addresses"]), 10)
        self.assertTrue(all(a["login_ip"] is None for a in views["devices"]))
        self.assertTrue(
            all(
                a["software"] and a["models"] and a["serials"] for a in views["devices"]
            )
        )
        self.assertEqual(connections(saved)["attempted"], 0)
        self.assertEqual(connections(saved)["authenticated"], 0)
        self.assertTrue(connections(saved)["incomplete"])
        self.assertTrue(all(n["peer"] for n in meta["neighbors"]))
        self.assertEqual(saved["links"], [])
        self.assertEqual(
            adjacency(
                saved,
                meta["nodes"][2]["node"],
                meta["nodes"][0]["node"],
                one_sided=True,
            )["status"],
            "no_observed_chain",
        )
        self.assertTrue(capture.input_check(saved, 1, EXAMPLE)["matched"])
        with self.assertRaises(ValueError):
            capture.input_check(saved, 1, HOME / "scope.json")
        self.assertEqual(job_status(self.out)["objects"], 65)
        self.assertEqual(
            [r["objects"] for r in assurance(saved)["review"]], [[60], [62], [64]]
        )
        for device in saved["devices"]:
            for result in device["results"]:
                self.assertIsNone(result["command"])
                for row, reference in zip(
                    result["rows"], result["source_rows"], strict=True
                ):
                    item = meta["objects"][reference["object"] - 1]
                    self.assertEqual(
                        (row, reference["position"]), (item["fields"], item["position"])
                    )
        part = inspect_result(
            self.out, meta["nodes"][2]["node"], "lldp", offset=1, limit=1
        )
        self.assertEqual(
            (part["total"], part["next_offset"], len(part["source_rows"])), (3, 2, 1)
        )
        self.assertEqual(
            part["rows"][0],
            meta["objects"][part["source_rows"][0]["object"] - 1]["fields"],
        )
        with self.assertRaises(ValueError):
            inspect_result(
                self.out, meta["nodes"][0]["node"], "devices", raw_out=self.root / "raw"
            )
        self.assertFalse((self.root / "raw").exists())

    def test_dual_web_groups_policy_references_and_missing_attachment_are_distinct(
        self,
    ):
        saved = self.from_export()
        meta = saved["apic"]
        by_group = {g["group"]: g for g in meta["groups"]}
        self.assertEqual(len(by_group), 3)
        web = [g for g in by_group.values() if g["label"] == "Web"]
        self.assertEqual(
            [(g["application"], g["bindings"]) for g in web],
            [("Shop", 1), ("Shop2", 0)],
        )
        self.assertEqual({g["bridge"] for g in web}, {"Web-BD"})
        self.assertEqual({g["context"] for g in by_group.values()}, {"Prod-VRF"})
        (contract,) = meta["contracts"]
        self.assertEqual(contract["consumed_by"], [g["group"] for g in web])
        self.assertEqual(len(contract["provided_by"]), 1)
        self.assertEqual(contract["filters"], ["https"])
        self.assertEqual(meta["filters"][0]["entry"]["dToPort"], "https")
        self.assertEqual(
            {item["reason"] for item in meta["review"]}, {"missing_endpoint_path"}
        )
        for entry in meta["endpoints"]:
            self.assertEqual(len(entry["addresses"]), 1)
            self.assertTrue(entry["bound"])
            if entry["group"] == web[0]["group"]:
                self.assertIsNone(entry["path"])
                self.assertEqual(entry["assessment"], "no_observation")
            else:
                self.assertEqual(entry["assessment"], "matches_configuration")
                kinds = [meta["objects"][i - 1]["kind"] for i in entry["evidence"]]
                self.assertEqual(kinds.count("fabricNode"), 2)
                self.assertEqual(kinds.count("fabricNodePEp"), 2)
                self.assertIn("fvRsPathAtt", kinds)
                self.assertIn("fvRsCEpToPathEp", kinds)
        self.assertNotIn("permit", repr(meta).casefold())

    def test_absent_or_invalid_optional_addresses_leave_nodes_visible(self):
        systems = kind_rows(self.items, "topSystem")
        del systems[0]["attributes"]["oobMgmtAddr"]
        saved = self.from_export(name="missing")
        self.assertIsNone(saved["devices"][0]["host"])
        self.assertEqual(len(inventory_facts(saved)["addresses"]), 9)
        for row in systems:
            row["attributes"].pop("address", None)
            row["attributes"]["oobMgmtAddr"] = "255.255.255.255"
        saved = self.from_export(name="unknown")
        self.assertEqual(len(saved["devices"]), 5)
        self.assertFalse(inventory_facts(saved)["addresses"])
        self.assertTrue(all(r["host"] is None for r in saved["devices"]))

    def test_duplicate_identities_port_conflicts_and_unbound_systems_stay_unknown(self):
        nodes = kind_rows(self.items, "fabricNode")
        nodes[1]["attributes"]["name"] = nodes[0]["attributes"]["name"]
        self.items.append(copy.deepcopy(self.items[2]))
        self.items.append(copy.deepcopy(self.items[4]))
        saved = self.from_export()
        self.assertEqual(len(saved["devices"]), 3)
        meta = saved["apic"]
        self.assertEqual(summary(saved)["matched_bindings"], 0)
        self.assertTrue(all(not n["peer"] for n in meta["neighbors"]))
        reasons = {r["reason"] for r in meta["review"]}
        self.assertTrue(
            {
                "ambiguous_node_identity",
                "unbound_neighbor",
                "system_identity_conflict",
                "unresolved_system_name",
                "unbound_system",
                "membership_conflict",
                "ambiguous_node_name",
            }
            <= reasons
        )

    def test_pair_node_role_and_configuration_cannot_substitute_for_observation(self):
        for sample in ("pair", "group", "encap", "role", "address", "owner", "path"):
            self.items = document()["imdata"]
            if sample == "pair":
                self.items.pop(20)
            if sample == "group":
                self.items.append(copy.deepcopy(self.items[19]))
            if sample == "encap":
                for endpoint in kind_rows(self.items, "fvCEp"):
                    endpoint["attributes"]["encap"] = "vlan-110"
            if sample == "role":
                self.items[2]["fabricNode"]["attributes"]["role"] = "spine"
            if sample == "address":
                for row in kind_rows(self.items, "fvIp"):
                    row["attributes"]["addr"] = "192.0.2.11"
            if sample == "owner":
                self.items.append(copy.deepcopy(self.items[23]))
            if sample == "path":
                for rel in kind_rows(self.items, "fvRsCEpToPathEp"):
                    rel["attributes"]["tDn"] = self.items[2]["fabricNode"][
                        "attributes"
                    ]["dn"]
            with self.subTest(case=sample):
                saved = self.from_export(name=sample)
                self.assertTrue(saved["apic"]["incomplete"])
                if sample == "address":
                    self.assertEqual(
                        [e["addresses"] for e in saved["apic"]["endpoints"]],
                        [[], [], [], ["192.0.2.11"], []],
                    )
                    self.assertEqual(
                        sum(
                            r["reason"] == "unbound_fvIp"
                            for r in saved["apic"]["review"]
                        ),
                        4,
                    )
                    for row in kind_rows(self.items, "fvIp"):
                        row["attributes"]["addr"] = self.items[9]["topSystem"][
                            "attributes"
                        ]["address"]
                    none = self.from_export(name="address-all-different")
                    self.assertTrue(
                        all(not e["addresses"] for e in none["apic"]["endpoints"])
                    )
                    self.assertEqual(summary(saved)["matched_bindings"], 2)
                else:
                    self.assertEqual(summary(saved)["matched_bindings"], 0)

    def test_no_identity_promotion_across_tenant_or_application(self):
        tenant = kind_rows(self.items, "fvTenant")[0]
        apps = kind_rows(tenant["children"], "fvAp")
        apps[0]["children"].append(copy.deepcopy(apps[0]["children"][1]))
        policy = kind_rows(tenant["children"], "vzBrCP")[0]
        tenant["children"].append({"vzBrCP": copy.deepcopy(policy)})
        saved = self.from_export()
        self.assertEqual(len(saved["apic"]["groups"]), 2)
        self.assertFalse(saved["apic"]["contracts"])
        self.assertFalse(
            any(g["consumes"] or g["provides"] for g in saved["apic"]["groups"])
        )
        self.assertEqual(summary(saved)["matched_bindings"], 0)
        self.assertTrue(all(not e["bound"] for e in saved["apic"]["endpoints"][:2]))

    def test_columns_evidence_and_filtered_coverage(self):
        saved = self.from_export()
        checks = {
            "checks": [
                {
                    "name": "Identity",
                    "platform": "cisco_apic",
                    "dataset": "devices",
                    "column": "role",
                    "test": "one_of",
                    "expect": ["spine", "leaf", "controller"],
                }
            ]
        }
        self.assertEqual(evaluate(saved, checks)["summary"], {"pass": 5})
        checks["checks"][0]["column"] = "oobMgmtAddr"
        with self.assertRaises(ValueError):
            evaluate(saved, checks)
        for table, total in (
            ("contracts", 1),
            ("nodes", 5),
            ("review", 3),
            ("receipts", 1),
            ("objects", 65),
        ):
            view = evidence(saved, table=table, offset=0, limit=1)
            self.assertEqual((view["total"], len(view["rows"])), (total, 1))
        for options in (
            {"offset": -1},
            {"limit": True},
            {"number": 0},
            {"request": 2},
            {"table": "endpoints", "kind": "fvCEp"},
            {"kind": ""},
            {"limit": 10001},
        ):
            with self.assertRaises(ValueError):
                evidence(saved, **options)

    def test_cli_paging_digests_and_mismatch_refusal(self):
        rc, review = cli("apic", "plan", HOME / "scope.json")
        self.assertEqual((rc, review["max_requests"]), (0, 11))
        rc, info = cli("apic", "import-export", EXAMPLE, "--out", self.out)
        self.assertEqual((rc, info["devices"], info["matched_bindings"]), (2, 5, 2))
        pin = info["sha256"]
        rc, records = cli(
            "apic",
            "evidence",
            self.out,
            "--expected",
            pin,
            "--class",
            "fvAEPg",
            "--offset",
            1,
            "--limit",
            1,
        )
        self.assertEqual((rc, records["total"], records["next_offset"]), (2, 3, 2))
        self.assertEqual(records["rows"][0]["number"], 37)
        rc, detail = cli("apic", "evidence", self.out, "--request", 1, "--object", 37)
        self.assertEqual(records["rows"], detail["rows"])
        rc, proof = cli("apic", "check-input", self.out, 1, EXAMPLE, "--expected", pin)
        self.assertEqual(
            (rc, proof["input_sha256"], proof["projection_sha256"]),
            (0, api.DEMO, api.DEMO_PROJECTION),
        )
        self.assertEqual(
            cli("apic", "check-input", self.out, 1, HOME / "scope.json")[0], 1
        )
        self.assertEqual(
            cli("apic", "evidence", self.out, "--expected", "a" * 64)[0], 1
        )
        self.assertEqual(cli("apic", "demo", "--out", self.out)[0], 1)
        self.assertEqual(
            verify(self.out, expected=pin)["apic"]["receipt_sha256"],
            detail["receipt_sha256"],
        )

    def test_class_responses_bound_to_the_input_and_projection(self):
        root = split(self.root / "pages")
        desired = api.review(scope())["plan_sha256"]
        target = self.root / "proof.json"
        args = [
            "apic",
            "files",
            HOME / "scope.json",
            root,
            "--out",
            self.out,
            "--plan-sha256",
        ]
        self.assertEqual(cli(*args, "f" * 64)[0], 1)
        self.assertFalse(self.out.exists())
        rc, info = cli("--activity-report", target.with_suffix(".html"), *args, desired)
        self.assertEqual(
            (rc, info["receipts"], info["groups"], info["endpoints"]), (2, 11, 0, 5)
        )
        snap = verify(self.out)
        data = snap["apic"]
        self.assertTrue(
            all(
                r["command"] and r["delivery"] == "offline"
                for d in snap["devices"]
                for r in d["results"]
            )
        )
        self.assertEqual(len(data["review"]), 10)
        self.assertFalse(data["sample"])
        self.assertTrue(all(not e["bound"] for e in data["endpoints"]))
        for i, (key, payload) in enumerate(classes().items(), 1):
            proof = capture.input_check(snap, i, root / (key + ".json"))
            self.assertEqual(proof["input_sha256"], digest(payload))
            self.assertNotEqual(proof["projection_sha256"], proof["input_sha256"])
            self.assertEqual(
                proof["projection_sha256"],
                digest((self.out / "projections" / f"{i}.json").read_bytes()),
            )
        self.assertNotIn("192.0.2.11", target.with_suffix(".html").read_text("utf8"))
        self.assertNotIn("Shop2", target.with_suffix(".html").read_text("utf8"))
        self.assertNotIn("Web-BD", repr(data))
        self.assertEqual(data["receipts"][7]["objects"], 1)

    def test_extra_properties_never_stored_and_new_input_requires_original_hash(self):
        # This property appears on topSystem, outside the node projection.
        self.items[0]["fabricNode"]["attributes"]["oobMgmtAddr"] = "omitted-value"
        saved = self.from_export()
        self.assertTrue(
            capture.input_check(saved, 1, self.root / "out.json")["matched"]
        )
        for p in self.out.rglob("*"):
            if p.is_file():
                self.assertNotIn(b"omitted-value", p.read_bytes())
        self.items[0]["fabricNode"]["attributes"]["oobMgmtAddr"] = "other-omitted-value"
        new = self.root / "different.json"
        new.write_bytes(envelope(self.items))
        self.assertEqual(
            digest(encode(api.project(new.read_bytes()))),
            saved["apic"]["receipts"][0]["projection_sha256"],
        )
        with self.assertRaisesRegex(ValueError, "input digest"):
            capture.input_check(saved, 1, new)

    def test_refused_source_has_no_raw_body_or_projection_and_no_second_attempt(self):
        root = split(self.root / "pages", chosen=["fabricNode", "topSystem"])
        chosen = scope(["fabricNode", "fabricNodeIdentP", "topSystem"])
        saved = capture.collect(chosen, Responses(root), self.out)
        self.assertEqual(verify(self.out), saved)
        self.assertEqual(len(saved["apic"]["receipts"]), 2)
        self.assertEqual(saved["apic"]["halt"], "missing_input")
        self.assertFalse((self.out / "projections" / "2.json").exists())
        self.assertTrue(
            all(d["results"][-1]["delivery"] == "not_sent" for d in saved["devices"])
        )
        self.assertTrue(all(not d["results"][-1]["rows"] for d in saved["devices"]))
        self.assertEqual(len(saved["devices"]), 5)
        with self.assertRaises(ValueError):
            capture.input_check(saved, 2, EXAMPLE)
        broken = self.root / "bad.json"
        broken.write_bytes(b'{"imdata":["private-input"')
        target = self.root / "bad"
        failed = capture.collect(None, Export(broken), target)
        self.assertEqual(verify(target), failed)
        self.assertFalse(failed["devices"])
        self.assertEqual(failed["apic"]["halt"], "invalid_json")
        self.assertNotIn("private-input", (target / "report.html").read_text("utf8"))

    def test_ordered_receipt_prefix_recovers_without_implicit_continuation(self):
        root = split(self.root / "files")
        stop = threading.Event()

        def progress(n, kind, error):
            if n == 4:
                stop.set()

        with self.assertRaises(InterruptedError):
            capture.collect(
                scope(), Responses(root), self.out, stop=stop, progress=progress
            )
        self.assertEqual(job_status(self.out)["committed_requests"], 4)
        self.assertFalse((self.out / "snapshot.sha256").exists())
        pending = self.out / "projections" / "5.json"
        pending.write_bytes(b"trailing partial projection")
        recovered = self.root / "recovery"
        saved = recover(self.out, recovered)
        self.assertEqual(verify(recovered), saved)
        self.assertEqual(saved["source"], "recovery")
        self.assertEqual(saved["apic"]["halt"], "interrupted")
        self.assertEqual(len(saved["apic"]["receipts"]), 4)
        self.assertTrue(saved["apic"]["incomplete"])
        self.assertEqual(len(saved["apic"]["neighbors"]), 5)
        self.assertTrue(
            capture.input_check(saved, 3, root / "topSystem.json")["matched"]
        )
        self.assertTrue(pending.is_file())
        self.assertFalse((recovered / "projections" / "5.json").exists())
        self.assertFalse((self.out / "requests" / "5.json").exists())
        with self.assertRaises(ValueError):
            recover(recovered, self.root / "twice")
        (self.out / "requests" / "3.json").write_bytes(
            (self.out / "requests" / "1.json").read_bytes()
        )
        with self.assertRaises(ValueError):
            recover(self.out, self.root / "bad")
        self.assertFalse((self.root / "bad").exists())

    def test_projection_budget_changed_receipt_or_extra_input_fails_its_own_check(self):
        with patch.object(api, "TOTAL_LIMIT", 512), self.assertRaises(ValueError):
            build_apic_demo(self.out)
        self.assertEqual(verify(self.out)["apic"]["halt"], "memory_limit")
        root = self.root / "valid"
        original = build_apic_demo(root)
        with patch.object(api, "TOTAL_LIMIT", 512), self.assertRaises(ValueError):
            verify(root)
        with self.assertRaises(ValueError):
            verify(root, expected="0" * 64)
        for name in (
            "projections/1.json",
            "requests/1.json",
            "report.html",
            "snapshot.json",
        ):
            path = root / name
            data = path.read_bytes()
            path.write_bytes(data + b" ")
            with self.assertRaises(ValueError):
                verify(root)
            path.write_bytes(data)
        self.assertEqual(verify(root), original)
        (root / "projections" / "2.json").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            verify(root)

    def test_pinned_example_cannot_be_relabelled_after_projection_modification(self):
        build_apic_demo(self.out)
        file = self.out / "projections" / "1.json"
        body = read_json(file)
        body["items"][0]["fields"]["name"] = body["items"][1]["fields"]["name"]
        file.write_bytes(encode(body))
        path = self.out / "requests" / "1.json"
        item = read_json(path)
        item["event"]["projection_sha256"] = digest(file.read_bytes())
        item["event"]["stored_bytes"] = len(file.read_bytes())
        del item["sha256"]
        item["sha256"] = digest(encode(item))
        path.write_bytes(encode(item))
        snap = read_json(self.out / "snapshot.json")
        with self.assertRaises(ValueError):
            capture.replay(
                self.out, read_json(self.out / "plan.json"), snap["finished"]
            )

    def test_changed_scope_export_and_serial_identity_do_not_become_inventory_drift(
        self,
    ):
        root = split(self.root / "files")
        picked = ["fabricNode", "topSystem"]
        first = capture.collect(scope(picked), Responses(root), self.root / "first")
        self.assertFalse(first["apic"]["incomplete"])
        self.assertEqual(compare(first, first)["unchanged_datasets"], 10)
        other = capture.collect(
            scope(picked, host="192.0.2.12"), Responses(root), self.root / "second"
        )
        limited = capture.collect(
            scope(picked[:1]), Responses(root), self.root / "narrow"
        )
        for later, reason in (
            (other, "controller_source_changed"),
            (limited, "controller_selection_changed"),
        ):
            self.assertEqual(
                compare(first, later)["not_comparable"],
                [{"device": None, "reason": reason}],
            )
            self.assertEqual(changes(first, later)["caveats"], [reason])
        old = build_apic_demo(self.root / "sample")
        fresh = self.from_export()
        self.assertIn("controller_source_changed", changes(old, fresh)["caveats"])
        self.items[0]["fabricNode"]["attributes"]["serial"] = self.items[1][
            "fabricNode"
        ]["attributes"]["serial"]
        (root / "fabricNode.json").write_bytes(
            classes({"imdata": self.items})["fabricNode"]
        )
        changed = capture.collect(
            scope(picked), Responses(root), self.root / "replacement"
        )
        self.assertEqual(
            changes(first, changed)["inventory"][0]["kind"], "serial_set_changed"
        )
        self.assertEqual(
            compare(first, changed)["not_comparable"][0]["reason"], "serial_set_changed"
        )

    def test_mixed_and_history_replay_keep_distinct_origins_without_new_connections(
        self,
    ):
        folder = split(self.root / "files")
        manifest = {
            "parallel": 2,
            "jobs": [
                {"name": "Export", "type": "apic_export", "files": str(EXAMPLE)},
                {
                    "name": "Fabric",
                    "type": "apic",
                    "files": str(folder),
                    "plan": str(HOME / "scope.json"),
                },
            ],
        }
        config = self.root / "batch.json"
        config.write_bytes(encode(manifest))
        plan = batch_plan.load(config)
        sources = source_plan.read_plan(config)
        from relaymap import operation_sources

        records = operation_sources.entries(operation_sources.catalog())
        source_plan.check(sources, records)
        for change in (
            {"live": True},
            {"adapter_kind": "manager_export"},
            {"adapter_kind": "apic"},
        ):
            bad = copy.deepcopy(sources)
            bad["groups"][0].update(change)
            with self.assertRaises(ValueError):
                source_plan.check(bad, records)
        bad = copy.deepcopy(sources)
        bad["groups"][0]["steps"][0]["request"] = "GET " + api.PATHS["fabricNode"]
        with self.assertRaises(ValueError):
            source_plan.check(bad, records)
        bad = copy.deepcopy(sources)
        bad["groups"][1]["steps"] = [bad["groups"][0]["steps"][8]]
        with self.assertRaisesRegex(ValueError, "unavailable controller method"):
            source_plan.check(bad, records)
        library = self.root / "references"
        result = operation_sources.build(library, config)
        self.assertEqual(
            result, operation_sources.verify(library, config, expected=result["sha256"])
        )
        self.assertEqual([len(g["steps"]) for g in sources["groups"]], [30, 11])
        self.assertTrue(
            all(
                not s["request"].startswith("GET")
                for s in sources["groups"][0]["steps"]
            )
        )
        data = batch.collect(plan, self.out, expected=plan.digest)
        self.assertEqual(batch.verify_batch(self.out, expected=data["sha256"]), data)
        self.assertEqual(data["summary"]["devices"], 10)
        self.assertEqual(data["summary"]["findings"], 13)
        self.assertEqual(data["summary"]["stored_replies"], 12)
        history.build(self.out / "runs", self.root / "book")
        book = history.verify_history(self.root / "book", source=self.out / "runs")
        self.assertEqual(book["endpoints"], 10)
        self.assertEqual(book["issues"], [])
        view = history.trace(book, "leaf-101")
        self.assertEqual(view["matches"], 2)
        self.assertEqual(
            [len(track["observations"]) for track in view["series"]], [1, 1]
        )
        self.assertEqual(
            {track["family"] for track in view["series"]}, {"apic_export", "apic_files"}
        )

    def test_coverage_separates_verified_empty_not_reached_and_outside_scope(self):
        root = split(self.root / "files", chosen=["fabricNode", "fvCEp", "fvIp"])
        (root / "fvIp.json").write_bytes(envelope([]))
        selection = scope(
            ["fabricNode", "fvCEp", "fvIp", "fvTenant", "fvRsCEpToPathEp"]
        )
        snap = capture.collect(selection, Responses(root), self.out)
        self.assertEqual(snap, verify(self.out))
        rows = {v["class"]: v for v in snap["apic"]["coverage"]}
        self.assertEqual(len(rows), 30)
        self.assertEqual(rows["fabricNode"]["objects"], 5)
        self.assertEqual(rows["fvIp"]["objects"], 0)
        self.assertEqual(rows["fvIp"]["state"], "verified_empty")
        self.assertEqual(rows["fvTenant"]["state"], "rejected")
        self.assertEqual(rows["fvRsCEpToPathEp"]["state"], "not_reached")
        self.assertEqual(rows["fvRsCEpToPathEp"]["step"], 5)
        self.assertIsNone(rows["fvRsCEpToPathEp"]["receipt"])
        self.assertEqual(rows["topSystem"]["state"], "not_selected")
        self.assertEqual(rows["fvRsBd"]["state"], "export_only")
        for key in ("fvTenant", "fvRsCEpToPathEp", "topSystem", "fvRsBd"):
            self.assertIsNone(rows[key]["objects"])
        self.assertEqual(
            {e["assessment"] for e in snap["apic"]["endpoints"]}, {"unavailable"}
        )
        self.assertEqual(
            cli("apic", "evidence", self.out, "--table", "coverage")[1]["rows"],
            list(rows.values()),
        )
        other = scope(["fabricNode", "fvCEp"])
        no_path = capture.collect(other, Responses(root), self.root / "outside")
        self.assertEqual(
            {e["assessment"] for e in no_path["apic"]["endpoints"]}, {"not_selected"}
        )
        saved = capture.collect(
            None, Export(root / "fabricNode.json"), self.root / "export"
        )
        self.assertEqual(
            summary(saved)["class_status"]["fvIp"], "not_observed_in_export"
        )
        self.assertEqual(
            sum(row["objects"] == 0 for row in saved["apic"]["coverage"]), 0
        )

    def test_ambiguous_path_object_withholds_otherwise_matching_pair(self):
        path = kind_rows(self.items, "fvRsCEpToPathEp")[0]
        self.items.append({"fvRsCEpToPathEp": copy.deepcopy(path)})
        data = self.from_export()
        self.assertEqual(summary(data)["matched_bindings"], 1)
        self.assertEqual(data["apic"]["endpoints"][0]["assessment"], "ambiguous_path")
        self.assertIsNone(data["apic"]["endpoints"][0]["path"])

    def test_relative_names_and_duplicate_relationships_cannot_create_false_joins(self):
        members = kind_rows(self.items, "fabricNodeIdentP")
        members[0]["attributes"]["dn"] = members[1]["attributes"]["dn"]
        self.items.remove({"fabricNodeIdentP": members[1]})
        tenant = kind_rows(self.items, "fvTenant")[0]["children"]
        apps = kind_rows(tenant, "fvAp")
        web, app = kind_rows(apps[0]["children"], "fvAEPg")
        provider = kind_rows(app["children"], "fvRsProv")[0]["attributes"]
        consumer = kind_rows(web["children"], "fvRsCons")[0]
        provider["rn"] = consumer["attributes"]["rn"]
        web["children"].append({"fvRsCons": copy.deepcopy(consumer)})
        subject = kind_rows(kind_rows(tenant, "vzBrCP")[0]["children"], "vzSubj")[0]
        kind_rows(subject["children"], "vzRsSubjFiltAtt")[0]["attributes"]["rn"] = (
            provider["rn"]
        )
        data = self.from_export()
        meta = data["apic"]
        self.assertEqual(meta["nodes"][0]["evidence"], [1, 9])
        self.assertFalse(meta["groups"][0]["consumes"])
        self.assertFalse(meta["groups"][1]["provides"])
        self.assertEqual(
            meta["contracts"][0]["consumed_by"], [meta["groups"][2]["group"]]
        )
        self.assertEqual(meta["contracts"][0]["provided_by"], [])
        self.assertEqual(meta["contracts"][0]["filters"], [])
        self.assertTrue(
            {
                "membership_conflict",
                "inconsistent_fvRsProv",
                "inconsistent_fvRsCons",
                "inconsistent_vzRsSubjFiltAtt",
            }
            <= {r["reason"] for r in meta["review"]}
        )
        self.assertEqual(meta["counts"]["fvRsCons"], 3)
        self.assertEqual(summary(data)["matched_bindings"], 2)
