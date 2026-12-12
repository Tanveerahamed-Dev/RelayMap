"""Source replay, column-level lineage and uncertainty in offline controller captures."""

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import catalyst_contract as api
from relaymap import history
from relaymap.analysis import compare
from relaymap.catalyst_capture import collect
from relaymap.catalyst_cli import evidence
from relaymap.catalyst_input import Responses
from relaymap.changes import changes
from relaymap.engine import digest, encode, verify
from relaymap.facts import inventory_facts
from relaymap.jobs import inspect_result, job_status
from relaymap.topology import circuits
from relaymap.workspace import build_catalyst_demo, build_workspace
from tests.catalyst_samples import HERE, ORDER, PIN, PLAN, SCOPE, alter, bodies, pages
from tests.test_scheduling import cli


def replace_response(values, file, value):
    content = json.loads(values[file])
    content["response"] = value
    values[file] = encode(content)


class Offline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        cls.output = Path(cls.enterClassContext(tempfile.TemporaryDirectory())) / "demo"
        cls.snap = build_catalyst_demo(cls.output)
        cls.pin = digest(encode(cls.snap))
        cls.ids = [d["name"] for d in cls.snap["devices"]]
        cls.original = pages()

    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.base / "capture"
        self.source = self.base / "responses"
        self.files = pages()

    def acquire(self, scope=SCOPE):
        folder = bodies(self.source, self.files)
        run = collect(
            scope, Responses(folder), self.path, expected=api.plan(scope)["plan_sha256"]
        )
        self.assertEqual(verify(self.path), run)
        return run

    def test_offline_collection_traces_each_row_to_the_exact_response(self):
        self.assertEqual(verify(self.output, expected=self.pin), self.snap)
        self.assertEqual(job_status(self.output)["receipts"], 10)
        meta = self.snap["catalyst"]
        self.assertIsNone(meta["halt"])
        self.assertEqual(meta["review"], 4)
        self.assertTrue(meta["incomplete"])
        self.assertEqual(meta["stored_bytes"], sum(map(len, self.original.values())))
        self.assertEqual(len(self.snap["links"]), 2)
        self.assertEqual(
            [c["state"] for c in meta["link_checks"]],
            ["corroborated", "corroborated", "uncorroborated"],
        )
        self.assertEqual(
            meta["link_checks"][2]["right"]["state"], "different_interface_owner"
        )
        self.assertEqual(meta["unbound_nodes"], [4])
        self.assertEqual(meta["orphan_interfaces"][0]["request"], 8)
        self.assertEqual(
            meta["count_differences"],
            [{"device": self.ids[2], "reported": "2", "observed": 1}],
        )
        for dev in self.snap["devices"]:
            for table in dev["results"]:
                for row, at in zip(table["rows"], table["source_rows"], strict=True):
                    source = meta["receipts"][at["request"] - 1]
                    n = source["ordinal"]
                    value = evidence(self.output, self.pin, n)["projection"]
                    if table["dataset"] == "catalyst_links":
                        value = value["links"]
                    self.assertEqual(row, value[at["row"] - 1])
                    self.assertIsNone(source["http_status"])
                    self.assertEqual(
                        digest(self.original[ORDER[n - 1][1]]),
                        source["response_sha256"],
                    )
        self.assertTrue(
            all(not item["both_ends"] for item in circuits(self.snap["links"]))
        )

    def test_normalized_names_addresses_and_ports_never_become_access_targets(self):
        facts = inventory_facts(self.snap)
        self.assertEqual(len(facts["addresses"]), 7)
        self.assertEqual(len(facts["interfaces"]), 4)
        self.assertEqual(
            [
                f["prefix_length"]
                for f in facts["addresses"]
                if f["field"] == "ipv4Address"
            ],
            [30] * 4,
        )
        self.assertTrue(all(r["login_ip"] is None for r in facts["devices"]))
        self.assertEqual(facts["devices"][0]["reported_names"], ["atrium-01"])
        self.assertEqual(facts["devices"][0]["serials"], ["SIM-1-LAB"])
        self.assertTrue(
            all(not d["session"]["attempted"] for d in self.snap["devices"])
        )
        alter(
            self.files,
            "devices-1.json",
            lambda data: data[0].update(serialNumber="A, B"),
        )
        self.assertFalse(inventory_facts(self.acquire())["devices"][0]["serials"])

    def test_paged_projection_does_not_mislabel_one_response_as_complete(self):
        result = inspect_result(
            self.output, self.ids[0], "interfaces", offset=1, limit=1
        )
        self.assertEqual(result["digest_kind"], "projection")
        self.assertIsNone(result["request"])
        self.assertIsNone(result["command"])
        self.assertEqual(result["source_rows"], [{"request": 7, "row": 1}])
        self.assertEqual(result["rows"][0]["portName"], "lab-port-13")
        self.assertNotIn(
            result["sha256"],
            [row["response_sha256"] for row in self.snap["catalyst"]["receipts"]],
        )
        with self.assertRaisesRegex(ValueError, "source_rows"):
            inspect_result(
                self.output, self.ids[0], "interfaces", raw_out=self.base / "raw"
            )
        self.assertFalse((self.base / "raw").exists())
        for argument in (0, 11, True):
            with self.assertRaises(ValueError):
                evidence(self.output, request=argument)

    def test_offline_cli_analysis_and_trusted_digest_round_trip(self):
        self.assertEqual(cli("catalyst", "plan", PLAN), (0, api.plan(SCOPE)))
        rc, s = cli(
            "catalyst", "files", PLAN, HERE, "--plan-sha256", PIN, "--out", self.path
        )
        self.assertEqual(
            (rc, s["review_items"], s["stored_bytes"]),
            (2, 4, sum(map(len, self.original.values()))),
        )
        rc, info = cli("catalyst", "evidence", self.path, "--expected", s["sha256"])
        self.assertEqual((rc, info["corroborated"], len(info["receipts"])), (2, 2, 10))
        rc, entry = cli("catalyst", "evidence", self.path, "--request", "7")
        self.assertEqual((rc, entry["projection"][0]["portName"]), (2, "lab-port-13"))
        self.assertEqual(
            cli("catalyst", "evidence", self.path, "--expected", "0" * 64)[0], 1
        )
        self.assertEqual(
            cli(
                "catalyst",
                "files",
                PLAN,
                HERE,
                "--plan-sha256",
                "0" * 64,
                "--out",
                self.base / "bad",
            )[0],
            1,
        )
        self.assertFalse((self.base / "bad").exists())
        rc, s = cli("catalyst", "demo", "--out", self.base / "demo")
        self.assertEqual((rc, s["observations"], s["receipts"]), (2, 2, 10))

    def test_lost_inventory_counts_never_publish_a_convenient_subset(self):
        for name, size, reason, requests in (
            ("device_count-before.json", 5, "count_exceeds_scope", 1),
            ("device_count-after.json", 4, "inventory_count_changed", 4),
            ("interface_count-before.json", 7, "count_exceeds_scope", 5),
            ("interface_count-after.json", 6, "interface_count_changed", 9),
        ):
            with self.subTest(name=name):
                data = pages()
                replace_response(data, name, size)
                folder = bodies(self.base / ("input-" + name), data)
                out = self.base / ("result-" + name)
                result = collect(SCOPE, Responses(folder), out)
                self.assertEqual(verify(out), result)
                meta = result["catalyst"]
                self.assertEqual(
                    (meta["halt"], len(meta["receipts"])), (reason, requests)
                )
                self.assertFalse(result["links"])
                self.assertFalse(meta["topology"])
                if requests <= 4:
                    self.assertFalse(result["devices"])
                else:
                    self.assertEqual(len(result["devices"]), 3)
                    self.assertTrue(
                        all(
                            d["results"][1]["error"] == "unverified_interface_pages"
                            for d in result["devices"]
                        )
                    )
                self.assertTrue(meta["incomplete"])

    def test_short_page_duplicate_later_page_and_in_page_collision(self):
        duplicate = json.loads(self.files["devices-1.json"])["response"][0]
        for i, (file, rows, n, code) in enumerate(
            (
                ("devices-1.json", [duplicate], 2, "unexpected_page_length"),
                ("devices-1.json", [duplicate, duplicate], 2, "duplicate_page_id"),
                ("devices-3.json", [duplicate], 3, "duplicate_page_id"),
                ("devices-3.json", [], 3, "unexpected_page_length"),
                ("interfaces-5.json", [], 8, "unexpected_page_length"),
            )
        ):
            with self.subTest(file=file, code=code):
                data = pages()
                replace_response(data, file, rows)
                folder = bodies(self.base / f"in{i}", data)
                out = self.base / f"run{i}"
                run = collect(SCOPE, Responses(folder), out)
                self.assertEqual(verify(out), run)
                self.assertEqual(
                    (run["catalyst"]["halt"], len(run["catalyst"]["receipts"])),
                    (code, n),
                )
                self.assertEqual(
                    len(run["devices"]), 3 if file.startswith("interfaces") else 0
                )
                self.assertEqual(evidence(out, request=n)["projection"], rows)

    def test_missing_or_corrupt_input_records_a_single_gap_without_a_body(self):
        for n, (file, body, reason) in enumerate(
            (
                ("devices-1.json", None, "missing_response"),
                ("devices-3.json", b"not JSON", "invalid_json"),
                ("interfaces-1.json", b'{"response":[{}]}', "invalid_id"),
                ("topology.json", b'{"response":null}', "invalid_topology"),
            )
        ):
            with self.subTest(file=file):
                data = pages()
                if body is None:
                    del data[file]
                else:
                    data[file] = body
                out = self.base / str(n)
                run = collect(
                    SCOPE, Responses(bodies(self.base / f"files{n}", data)), out
                )
                self.assertEqual(verify(out), run)
                meta = run["catalyst"]
                entry = meta["receipts"][-1]
                self.assertEqual(
                    (meta["halt"], entry["file"], entry["stored_bytes"]),
                    (reason, file, 0),
                )
                self.assertIsNone(evidence(out, request=entry["ordinal"])["projection"])
                self.assertFalse(
                    (out / "responses" / f"{entry['ordinal']}.json").exists()
                )

    def test_combined_and_per_response_budget_is_enforced_at_replay(self):
        with patch.object(
            api, "MAX_TOTAL", len(self.original["device_count-before.json"])
        ):
            partial = self.acquire()
            self.assertEqual(partial["catalyst"]["halt"], "response_limit")
            self.assertFalse((self.path / "responses/2.json").exists())
        with self.assertRaises(ValueError):
            verify(self.path)

    def test_empty_network_and_no_interface_evidence_never_create_joins(self):
        for key in ("before", "after"):
            replace_response(self.files, "device_count-" + key + ".json", 0)
        empty = self.acquire()
        self.assertEqual(
            (empty["catalyst"]["halt"], len(empty["catalyst"]["receipts"])),
            ("no_inventory", 2),
        )
        self.assertFalse(empty["devices"])
        inputs = replace(SCOPE, max_interfaces=0)
        result = collect(inputs, Responses(HERE), self.base / "no-ports")
        self.assertFalse(result["links"])
        self.assertEqual(
            result["catalyst"]["link_checks"][0]["right"]["state"],
            "interfaces_unavailable",
        )

    def test_coverage_and_stability_are_separate(self):
        clean = collect(
            replace(SCOPE, max_interfaces=0, topology=False), Responses(HERE), self.path
        )
        self.assertFalse(clean["catalyst"]["incomplete"])
        self.assertTrue(self.snap["catalyst"]["incomplete"])
        self.assertEqual(compare(clean, self.snap)["unchanged_datasets"], 3)
        change = changes(clean, self.snap)
        self.assertIn("incomplete_controller_scope", change["caveats"])
        self.assertEqual(change["summary"], {"unchanged": 3, "coverage_gained": 4})

    def test_origin_and_serial_changes_are_withheld_even_with_matching_ids(self):
        other = collect(
            replace(SCOPE, controller="192.0.2.202"),
            Responses(HERE),
            self.base / "other",
        )
        self.assertEqual(
            compare(self.snap, other)["not_comparable"],
            [{"device": None, "reason": "controller_source_changed"}],
        )
        self.assertEqual(
            changes(self.snap, other)["caveats"], ["controller_source_changed"]
        )
        alter(
            self.files,
            "devices-1.json",
            lambda data: data[0].update(serialNumber="OTHER-SIM"),
        )
        changed = self.acquire()
        self.assertEqual(
            changes(self.snap, changed)["inventory"][0]["kind"], "serial_set_changed"
        )
        self.assertIn(
            {"device": self.ids[0], "reason": "serial_set_changed"},
            compare(self.snap, changed)["not_comparable"],
        )
        review = self.base / "history"
        model = history.build(self.base, review)
        self.assertEqual(model["endpoints"], 6)
        trace = history.trace(model, "atrium-01")
        self.assertEqual(trace["matches"], 2)
        self.assertTrue(all(len(r["observations"]) == 1 for r in trace["series"]))
        self.assertEqual(
            {r["catalyst_origin"][0] for r in trace["series"]},
            {"192.0.2.201", "192.0.2.202"},
        )
        self.assertEqual(history.verify_history(review, source=self.base), model)

    def test_same_or_missing_address_never_collapses_ids(self):
        def change(rows):
            for row in rows:
                row.pop("managementIpAddress")

        alter(self.files, "devices-1.json", change)
        missing = self.acquire()
        self.assertEqual(len(missing["devices"]), 3)
        self.assertEqual(changes(missing, missing)["summary"], {"unchanged": 7})
        book = history.build(self.path, self.base / "book")
        self.assertEqual(
            history.verify_history(self.base / "book", source=self.path), book
        )
        self.assertEqual(book["endpoints"], 3)
        combined = build_workspace(self.path, self.base / "compare", before=self.output)
        self.assertTrue(combined["incomplete"])

    def test_assurance_and_check_never_imply_complete_controller_coverage(self):
        condition = {
            "name": "lab location",
            "platform": api.PROFILE,
            "dataset": "devices",
            "column": "locationName",
            "test": "equals",
            "expect": "Example campus",
        }
        rules = self.base / "conditions.json"
        rules.write_bytes(encode({"checks": [condition]}))
        rc, report = cli("check", self.output, rules)
        self.assertEqual((rc, report["summary"]), (2, {"pass": 3}))
        self.assertEqual(
            cli("fields", api.PROFILE, "devices"), (0, api.FIELDS["devices"])
        )
        self.assertEqual(cli("assurance", self.output)[0], 2)
        del self.files["device_count-before.json"]
        self.assertTrue(self.acquire()["catalyst"]["incomplete"])
        self.assertEqual(cli("assurance", self.path)[0], 2)
        self.assertEqual(cli("inventory", self.path)[0], 2)
        self.assertEqual(cli("connections", self.path)[0], 2)
        self.assertEqual(cli("check", self.path, rules)[1]["summary"], {"unknown": 1})

    def test_paths_distinguish_controller_records_from_direct_advertisements(self):
        rc, missing = cli("path", self.output, self.ids[1], self.ids[2])
        self.assertEqual((rc, missing["status"]), (2, "no_observed_chain"))
        rc, report = cli("path", self.output, self.ids[1], self.ids[2], "--one-sided")
        self.assertEqual((rc, report["status"]), (2, "reported_controller_chain"))
        self.assertIn("Catalyst Center", report["scope"])
        self.assertNotIn("LLDP", report["scope"])
        self.assertEqual(report["devices"], [self.ids[1], self.ids[0], self.ids[2]])
        self.assertTrue(all(not edge["both_ends"] for edge in report["hops"]))
