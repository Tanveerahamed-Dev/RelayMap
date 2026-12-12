"""Exercise controller inputs, correlation, evidence and interruption without a socket."""

import io
import json
import os
import shutil
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from relaymap import __version__
from relaymap.analysis import compare, find
from relaymap.changes import changes
from relaymap.checks import assurance, evaluate
from relaymap.cli import main
from relaymap.connections import connections
from relaymap.engine import digest, encode, recover, verify
from relaymap.facts import inventory_facts
from relaymap.jobs import inspect_result, job_status
from relaymap.meraki_capture import collect
from relaymap.meraki_contract import (
    AVAILABILITY,
    DEVICES,
    HOST,
    NEIGHBORS,
    PORTS,
    PROFILE,
    STACKS,
    STATUSES,
    UPLINKS,
    Request,
    parse_scope,
)
from relaymap.meraki_input import Dashboard, Responses
from relaymap.paths import adjacency
from relaymap.workspace import build_workspace
from tests.test_meraki_contract import BASE_OPERATIONS, DEMO

NORTH, SOUTH = "DEMO-NORTH", "DEMO-SOUTH"
CORE, LEAF, WIFI, SOUTH_CORE = (
    "DEMO-CORE-0001",
    "DEMO-LEAF-0002",
    "DEMO-WIFI-0003",
    "DEMO-CORE-0011",
)


def scope(*operations, networks=(NORTH, SOUTH)):
    return parse_scope(
        {
            "organizationId": "DEMO-ORG",
            "networkIds": list(networks),
            "operations": list(operations) or list(BASE_OPERATIONS),
        }
    )


def table(snapshot, serial, operation):
    device = next(d for d in snapshot["devices"] if d["name"] == serial)
    return next(t for t in device["results"] if t["operation"] == operation)


def row(snapshot, serial, op):
    return table(snapshot, serial, op)["rows"][0]


class ControllerCollectionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.input = self.folder / "responses"
        self.run_dir = self.folder / "demo"
        shutil.copytree(DEMO / "responses", self.input)
        self.enterContext(
            patch(
                "socket.socket", side_effect=AssertionError("no connections permitted")
            )
        )

    def read(self, *parts):
        return json.loads((self.input.joinpath(*parts) / "1.json").read_bytes())

    def save(self, data, *parts, page=1):
        (self.input.joinpath(*parts) / f"{page}.json").write_bytes(encode(data))

    def capture(self, spec=None, out=None):
        folder = out or self.run_dir
        captured = collect(spec or scope(), Responses(self.input), folder)
        checked = verify(folder, expected=digest(encode(captured)))
        self.assertEqual(checked, captured)
        return checked

    def cli(self, *args, status=2):
        with (
            redirect_stdout(io.StringIO()) as stdout,
            redirect_stderr(io.StringIO()) as stderr,
        ):
            self.assertEqual(main([str(x) for x in args]), status, stderr.getvalue())
        return json.loads(stdout.getvalue()) if stdout.getvalue() else None

    def test_demo_replayed_with_scope_and_exact_request_and_row_references(self):
        data = self.capture()
        self.assertEqual(data["scope"], scope().record())
        self.assertEqual(data["collector"],__version__)
        ctrl = data["controller"]
        self.assertEqual(len(ctrl["requests"]), 18)
        self.assertEqual(
            {issue["code"] for issue in ctrl["issues"]},
            {"source_port_conflict", "port_id_missing", "neighbor_and_down_port"},
        )
        self.assertEqual(len(ctrl["ports"]), 6)
        self.assertEqual(len(ctrl["stacks"]), 1)
        self.assertTrue(ctrl["incomplete"])
        self.assertEqual(
            [d["name"] for d in data["devices"]], [CORE, LEAF, WIFI, SOUTH_CORE]
        )
        for device in data["devices"]:
            for result in device["results"]:
                if result["status"] != "ok":
                    continue
                req = ctrl["requests"][result["request"] - 1]
                self.assertEqual(req["networkId"], device["networkId"])
                self.assertEqual(req["operation"], result["operation"])
                self.assertEqual(req["response_sha256"], result["sha256"])
                projection = json.loads(
                    (self.run_dir / "responses" / f"{req['ordinal']}.json").read_bytes()
                )
                if isinstance(projection, dict):
                    projection = [projection]
                self.assertEqual(
                    [projection[i - 1] for i in result["source_rows"]], result["rows"]
                )
        self.assertEqual(
            row(data, CORE, DEVICES)["lanIp"], row(data, SOUTH_CORE, DEVICES)["lanIp"]
        )
        self.assertEqual(len(data["links"]), 4)
        self.assertNotIn(SOUTH_CORE, {link["target"] for link in data["links"]})
        (disputed,) = [link for link in data["links"] if link["match"] == "conflict"]
        self.assertIsNone(disputed["target"])
        self.assertEqual(disputed["reported_source"], "12")
        self.assertEqual(disputed["local_port"], "22")
        self.assertEqual(
            adjacency(data, CORE, LEAF)["status"], "historical_controller_chain"
        )
        self.assertEqual(connections(data)["attempted"], 0)
        facts = inventory_facts(data)
        self.assertEqual(len(facts["addresses"]), 8)
        self.assertTrue(all(asset["login_ip"] is None for asset in facts["devices"]))
        self.assertEqual(len(facts["interfaces"]), 6)
        self.assertEqual(len(assurance(data)["gaps"]), 2)
        self.assertGreaterEqual(find(data, "192.0.2.10")["total"], 2)
        with self.assertRaisesRegex(ValueError, "controller runs"):
            inspect_result(self.run_dir, CORE, "assigned", raw_out=self.folder / "raw")
        self.assertFalse((self.folder / "raw").exists())

    def test_changed_lan_ip_is_a_row_change_and_shared_ip_does_not_collapse_scope(self):
        before = self.capture()
        devices = self.read(NORTH, DEVICES)
        devices[0]["lanIp"] = "192.0.2.88"
        self.save(devices, NORTH, DEVICES)
        after_dir = self.folder / "after"
        after = self.capture(out=after_dir)
        report = changes(before, after)
        self.assertFalse(report["inventory"])
        self.assertEqual(report["summary"]["rows_changed"], 1)
        self.assertEqual(sum(report["summary"].values()), 22)
        self.assertIn("incomplete_controller_scope", report["caveats"])
        self.assertEqual(compare(before, after)["changed"][0]["device"], CORE)
        rules = {
            "checks": [
                {
                    "name": "Administratively enabled",
                    "platform": PROFILE,
                    "dataset": "port_config",
                    "column": "enabled",
                    "test": "equals",
                    "expect": True,
                    "devices": [CORE],
                },
                {
                    "name": "Recorded status",
                    "platform": PROFILE,
                    "dataset": "availability",
                    "column": "status",
                    "test": "equals",
                    "expect": "online",
                    "devices": [CORE, SOUTH_CORE],
                },
                {
                    "name": "Unrequested",
                    "platform": PROFILE,
                    "dataset": "port_status",
                    "column": "isUplink",
                    "test": "equals",
                    "expect": True,
                    "devices": [WIFI],
                },
            ]
        }
        counts = evaluate(after, rules)["summary"]
        self.assertGreaterEqual(counts["pass"], 1)
        self.assertGreaterEqual(counts["unknown"], 1)
        path = self.folder / "checks.json"
        path.write_bytes(encode(rules))
        info = build_workspace(
            after_dir, self.folder / "workspace", before=self.run_dir, rules=path
        )
        self.assertEqual(info["changes"], report["summary"])
        self.assertEqual(info["checks"], counts)
        self.assertTrue(info["incomplete"])

    def test_duplicate_serial_across_scopes_never_drives_individual_requests(self):
        south = self.read(SOUTH, DEVICES)
        south[0]["serial"] = CORE
        self.save(south, SOUTH, DEVICES)
        data = self.capture()
        self.assertEqual([d["name"] for d in data["devices"]], [LEAF, WIFI])
        ctrl = data["controller"]
        self.assertEqual(
            sum(i["code"] == "ambiguous_serial" for i in ctrl["issues"]), 2
        )
        self.assertNotIn(CORE, {r["serial"] for r in ctrl["requests"]})
        self.assertEqual(
            [r["operation"] for r in ctrl["requests"] if r["networkId"] == SOUTH],
            [DEVICES],
        )

    def test_conflicting_native_identities_and_unmatched_stack_members_are_not_merged(
        self,
    ):
        availability = self.read(NORTH, AVAILABILITY)
        availability[0]["productType"] = "wireless"
        availability[1]["mac"] = "02:00:00:00:ff:02"
        availability.append({**availability[2], "serial": "UNASSIGNED"})
        self.save(availability, NORTH, AVAILABILITY)
        neighbor = self.read(NORTH, CORE, NEIGHBORS)
        neighbor["sourceMac"] = "02:00:00:00:ff:01"
        self.save(neighbor, NORTH, CORE, NEIGHBORS)
        stack = self.read(NORTH, STACKS)
        stack[0]["serials"].append("UNASSIGNED")
        self.save(stack, NORTH, STACKS)
        data = self.capture()
        self.assertEqual(table(data, CORE, AVAILABILITY)["error"], "product_conflict")
        self.assertEqual(table(data, LEAF, AVAILABILITY)["error"], "mac_conflict")
        codes = {r["code"] for r in data["controller"]["issues"]}
        self.assertTrue(
            {"unresolved_stack_members", "source_mac_conflict", "unmatched_serial"}
            <= codes
        )
        self.assertNotIn(CORE, {link["source"] for link in data["links"]})
        self.assertNotIn(
            "UNASSIGNED", {r["serial"] for r in data["controller"]["requests"]}
        )

    def test_pages_close_on_cycle_without_using_partial_inventory_for_more_calls(self):
        spec = scope(DEVICES, UPLINKS, PORTS, networks=(NORTH,))
        request = Request(spec, DEVICES, NORTH)
        records = self.read(NORTH, DEVICES)
        self.save(records[:1], NORTH, DEVICES)
        self.save(records[1:], NORTH, DEVICES, page=2)
        for i in (1, 2):
            path = self.input / NORTH / DEVICES / f"{i}.link"
            path.write_text(
                "<https://" + HOST + request.relative("SAMPLE-PAGE") + '>; rel="next"',
                encoding="ascii",
            )
        data = self.capture(spec)
        self.assertEqual(len(data["controller"]["requests"]), 2)
        self.assertIn(
            "pagination_cycle", {r["code"] for r in data["controller"]["issues"]}
        )
        self.assertTrue(
            all(
                t["error"] == "inventory_incomplete"
                for d in data["devices"]
                for t in d["results"]
                if t["dataset"] != "assigned"
            )
        )
        self.assertNotIn(b"SAMPLE-PAGE", encode(data))

    def test_empty_missing_and_unsafe_input_are_different_gaps(self):
        os.link(self.input / NORTH / DEVICES / "1.json", self.folder / "link.json")
        self.save([], SOUTH, DEVICES)
        data = self.capture()
        self.assertEqual(
            {i["code"] for i in data["controller"]["issues"]},
            {"no_assigned_devices", "unsafe_response"},
        )
        self.assertTrue(data["controller"]["incomplete"])
        self.assertEqual(data["devices"], [])
        data = self.capture(
            scope(DEVICES, networks=("NOT-SUPPLIED",)), out=self.folder / "missing"
        )
        self.assertEqual(data["controller"]["requests"][0]["error"], "missing_response")
        self.assertIsNone(data["controller"]["requests"][0]["received_sha256"])

    def test_port_join_excludes_duplicates_and_keeps_missing_data_unknown(self):
        config = self.read(NORTH, CORE, PORTS)
        config.append(config[0])
        self.save(config, NORTH, CORE, PORTS)
        state = self.read(NORTH, CORE, STATUSES)
        state[1].pop("status")
        self.save(state, NORTH, CORE, STATUSES)
        data = self.capture()
        ports = {
            p["portId"]: p for p in data["controller"]["ports"] if p["device"] == CORE
        }
        self.assertIsNone(ports[config[0]["portId"]]["config"])
        self.assertIsNone(ports[state[1]["portId"]]["status"])
        self.assertTrue(
            {"duplicate_port_id", "port_status_unknown"}
            <= {i["code"] for i in data["controller"]["issues"]}
        )

    def test_output_does_not_retain_unused_fields_and_escapes_selected_text_in_html(
        self,
    ):
        devices = self.read(NORTH, DEVICES)
        devices[0]["notes"] = "SIMULATION-DROP-TEXT"
        devices[0]["name"] = "</script><i>simulation</i>"
        self.save(devices, NORTH, DEVICES)
        data = self.capture()
        self.assertEqual(row(data, CORE, DEVICES)["name"], devices[0]["name"])
        self.assertNotIn(b"</script><i>", (self.run_dir / "report.html").read_bytes())
        for item in self.run_dir.rglob("*"):
            if item.is_file():
                self.assertNotIn(b"SIMULATION-DROP-TEXT", item.read_bytes(), item.name)

    def test_snapshot_replay_rejects_changed_projection_receipt_report_and_scope(self):
        self.capture()
        for item in (
            "responses/1.json",
            "requests/1.json",
            "plan.json",
            "snapshot.json",
            "report.html",
        ):
            path = self.run_dir / item
            original = path.read_bytes()
            path.write_bytes(b"{}")
            with self.subTest(file=item), self.assertRaises(ValueError):
                verify(self.run_dir)
            path.write_bytes(original)
        (self.run_dir / "requests" / "99.json").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            verify(self.run_dir)

    def test_recover_every_committed_request_prefix_never_contacts_controller(self):
        for limit in range(1, 19):
            with self.subTest(receipts=limit):
                stop = threading.Event()

                def interrupt(n, operation, limit=limit, stop=stop):
                    if n == limit:
                        stop.set()

                original = self.folder / str(limit)
                recovered = self.folder / f"recovered-{limit}"
                with self.assertRaises(InterruptedError):
                    collect(
                        scope(),
                        Responses(self.input),
                        original,
                        stop=stop,
                        progress=interrupt,
                    )
                self.assertFalse((original / "snapshot.sha256").exists())
                if limit == 2:
                    (original / "responses" / "3.json").write_bytes(
                        b"PARTIAL-UNCOMMITTED"
                    )
                    (original / "requests" / "3.pending").write_bytes(
                        b"PARTIAL-UNCOMMITTED"
                    )
                self.assertEqual(job_status(original)["committed_requests"], limit)
                receipts = {
                    p.relative_to(original): p.read_bytes()
                    for p in original.rglob("*")
                    if p.is_file()
                }
                data = recover(original, recovered)
                self.assertEqual(verify(recovered), data)
                self.assertTrue(data["controller"]["incomplete"])
                self.assertEqual(data["source"], "recovery")
                self.assertEqual(data["original_source"], "meraki_files")
                self.assertEqual(len(data["controller"]["requests"]), limit)
                self.assertEqual(
                    data["controller"]["halt"], "interrupted" if limit < 18 else None
                )
                self.assertEqual(
                    {
                        p.relative_to(original): p.read_bytes()
                        for p in original.rglob("*")
                        if p.is_file()
                    },
                    receipts,
                )
                self.assertEqual(len(list((recovered / "responses").iterdir())), limit)
                with self.assertRaises(ValueError):
                    recover(recovered, self.folder / "nested")

    def test_damaged_unsealed_work_cannot_be_promoted(self):
        def fail(n, operation):
            if n == 3:
                raise InterruptedError

        with self.assertRaises(InterruptedError):
            collect(scope(), Responses(self.input), self.run_dir, progress=fail)
        receipt = self.run_dir / "requests" / "2.json"
        original = receipt.read_bytes()
        receipt.rename(self.folder / "original-receipt")
        with self.assertRaises(ValueError):
            recover(self.run_dir, self.folder / "gap")
        receipt.write_bytes(encode({**json.loads(original), "page": True}))
        with self.assertRaises(ValueError):
            recover(self.run_dir, self.folder / "wrong-type")
        receipt.write_bytes(original)
        (self.run_dir / "responses" / "3.json").write_bytes(b"[]")
        with self.assertRaises(ValueError):
            recover(self.run_dir, self.folder / "changed-response")

    def test_cli_scope_plan_import_check_evidence_and_offline_only_guard(self):
        scope_file = DEMO / "scope.json"
        self.assertEqual(
            self.cli("meraki", "plan", scope_file, status=0)["scope"], scope().record()
        )
        with patch("getpass.getpass", side_effect=AssertionError("must not prompt")):
            self.cli("meraki", "collect", scope_file, "--out", self.run_dir, status=1)
        self.assertFalse(self.run_dir.exists())
        result = self.cli(
            "meraki", "import", scope_file, self.input, "--out", self.run_dir
        )
        self.assertEqual(
            (result["requested"], result["parsed"], result["gaps"]), (22, 20, 2)
        )
        self.assertEqual(
            self.cli("meraki", "evidence", self.run_dir, "--table", "issues")["id"],
            result["snapshot"],
        )
        self.assertEqual(
            self.cli("replay", self.run_dir, "--expected", result["sha256"]), result
        )
        self.assertEqual(self.cli("status", self.run_dir)["state"], "verified")
        self.assertIn("portId", self.cli("fields", PROFILE, "port_config", status=0))
        with patch("relaymap.meraki_input.tls_context", return_value=None):
            source = Dashboard("simulation")
            with self.assertRaises(FileExistsError):
                collect(
                    parse_scope({**scope().record(), "organizationId": "LOCAL"}),
                    source,
                    self.run_dir,
                )
            self.assertIsNone(source._token)
