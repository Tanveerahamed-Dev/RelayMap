"""Validate public Cisco access layouts and narrowly scoped evidence joins."""

import copy
import csv
import gc
import io
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import access_tables as access
from relaymap import campus_access as review
from relaymap import (
    collection_scope,
    desktop,
    operation_sources,
)
from relaymap.catalog import COMMANDS, DEFAULT_DATASETS, parse
from relaymap.checks import columns
from relaymap.editor import read_inventory
from relaymap.engine import Files, _validate_plan, run, verify
from relaymap.inventory import read_json
from relaymap.workspace import build_access_demo
from tests.test_site_jobs import invoke

BASE = Path(__file__).resolve().parents[1] / "examples" / "campus-access"
PATH = BASE / "inventory.json"
FILES = BASE / "responses"
FLEET = read_inventory(PATH)
AIR, EDGE, CORE, HELD = FLEET
APS, CDP, LEASE, OFF = access.APS, access.CDP, access.BINDINGS, access.DISABLED


def raw(device, key):
    return (FILES / device.name / (key + ".txt")).read_bytes()


def result(snapshot, device, key):
    d = next(r for r in snapshot["devices"] if r["name"] == device.name)
    return next(r for r in d["results"] if r["dataset"] == key)


def compact():
    # Use Cisco's five-column layout with local example values. The two
    # account headings are part of the published display and are never projected.
    row = parse(AIR.platform, APS, raw(AIR, APS))[0]
    return (
        "\n".join(
            [
                "Number of APs: 1",
                "Global AP User Name: synthetic-hidden-label",
                "Global AP Dot1x User Name: Not configured",
                access.COMPACT_HEADER,
                "-" * 84,
                " ".join(row[k] for k in access.COMPACT),
            ]
        )
        + "\n"
    ).encode()


class AccessParsers(unittest.TestCase):
    def test_five_additions_are_opt_in_only(self):
        sources = operation_sources.catalog()
        items = [
            r
            for r in sources["fixed"]
            if r["dataset"] in access.COMMANDS.get(r["profile"], {})
        ]
        self.assertEqual(len(items), 5)
        self.assertTrue(all(r["index_full_match"] and not r["default"] for r in items))
        self.assertEqual(sum(bool(r["matrix"]) for r in items), 4)
        self.assertEqual(sum(len(r["fields"]) for r in items), 29)
        self.assertEqual(sum(f["rows"] for r in items for f in r["fixtures"]), 45)
        self.assertEqual(sum(len(r["fixtures"]) for r in items), 6)
        for p, choices in access.COMMANDS.items():
            self.assertTrue(set(DEFAULT_DATASETS[p]).isdisjoint(choices))
            for k, cmd in choices.items():
                self.assertEqual(cmd, COMMANDS[p][k])
        self.assertNotEqual(EDGE.commands[OFF], CORE.commands[OFF])
        self.assertNotIn(LEASE, COMMANDS[CORE.platform])

    def test_index_prefix_is_distinct_from_literal_matrix_result_in_csv(self):
        data = operation_sources.catalog()
        items = [i for i in data["fixed"] if not i["index_full_match"]]
        expected = {
            ("cisco_ios", "vlans"),
            ("cisco_ios", "mac"),
            ("cisco_nxos", "vlans"),
            ("juniper_junos", "inventory"),
        }
        self.assertEqual({(i["profile"], i["dataset"]) for i in items}, expected)
        records = list(
            csv.DictReader(
                io.StringIO(operation_sources._csv(data).decode("utf-8-sig"))
            )
        )
        self.assertEqual(
            {
                (i["profile"], i["dataset"])
                for i in records
                if i["ntc_index_match"] == "prefix"
            },
            expected,
        )
        self.assertTrue(
            all(
                i["ntc_index_line"].isdigit()
                for i in records
                if i["section"] == "fixed"
            )
        )

    def test_compact_layout_keeps_only_five_supported_columns(self):
        payload = compact()
        (row,) = parse(AIR.platform, APS, payload)
        self.assertEqual(set(row), set(access.COMPACT))
        self.assertTrue(set(row) < set(columns(AIR.platform, APS)))
        self.assertNotIn("ip_address", row)
        self.assertNotIn("synthetic-hidden", str(row))
        self.assertEqual(row["ap_name"], "AP-Lobby")
        for broken in (
            payload.replace(b"APs: 1", b"APs: 2"),
            payload.replace(b" Name:", b":"),
            payload.replace(b"AP Model", b"AP"),
            payload + b"unexpected",
            payload + payload,
            payload.replace(b"0200.0000.0041", b"missing"),
        ):
            with self.assertRaises(ValueError):
                parse(AIR.platform, APS, broken)

    def test_count_mismatch_truncation_repeated_headers_and_extra_columns_stop_import(
        self,
    ):
        for d, key, before, after in (
            (AIR, APS, b"APs: 5", b"APs: 6"),
            (AIR, CDP, b"neighbors: 4", b"neighbors: 5"),
            (EDGE, LEASE, b"bindings: 3", b"bindings: 2"),
        ):
            data = raw(d, key)
            for damaged in (
                data.replace(before, after),
                data + data,
                b"\n".join(data.splitlines()[:-1]),
                data + b"unexpected\n",
                data.replace(b"192.0.2.41", b"999.0.2.41"),
                data.replace(b"192.0.2.41", b"192.0.2.41\x00"),
            ):
                with (
                    self.subTest(key=key, size=len(damaged)),
                    self.assertRaises(ValueError),
                ):
                    parse(d.platform, key, damaged)
        with self.assertRaises(ValueError):
            parse(AIR.platform, CDP, b"Number of neighbors: 0\n")
        for bad in (
            raw(EDGE, LEASE).replace(b"1512", b"x"),
            raw(EDGE, LEASE).replace(b"  20 ", b"  4095 "),
            raw(EDGE, LEASE).replace(b"/2\n", b"/2 additional\n"),
        ):
            with self.assertRaises(ValueError):
                parse(EDGE.platform, LEASE, bad)

    def test_port_layouts_do_not_cross_or_consume_blank_tables(self):
        for d, other in ((EDGE, CORE), (CORE, EDGE)):
            payload = raw(d, OFF)
            self.assertEqual(len(parse(d.platform, OFF, payload)), 1)
            for broken in (
                raw(other, OFF),
                payload + payload,
                b"\n".join(payload.splitlines()[:-1]),
                payload + b"x\n",
                b"",
            ):
                with self.assertRaises(ValueError):
                    parse(d.platform, OFF, broken)

    def test_other_access_formats_rejected_under_wrong_key(self):
        for d in (AIR, EDGE, CORE):
            for key in d.datasets:
                for choice in access.COMMANDS[d.platform]:
                    if key != choice:
                        with self.assertRaises(ValueError):
                            parse(d.platform, choice, raw(d, key))


class Evidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.work.cleanup)
        cls.base = Path(cls.work.name)
        cls.folder = cls.base / "source"
        cls.original = build_access_demo(cls.folder)

    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        self.snapshot = copy.deepcopy(self.original)

    def test_original_replay_five_aps_duplicates_and_input_coordinates(self):
        snap = verify(self.folder)
        view = review.observations(snap)
        self.assertEqual(
            view["counts"],
            {"aps": 5, "neighbors": 4, "bindings": 3, "disabled": 2, "coverage": 5},
        )
        self.assertEqual(
            (
                view["aligned"],
                view["review"],
                view["unavailable"],
                view["context_gaps"],
            ),
            (1, 11, 0, 5),
        )
        self.assertTrue(view["incomplete"])
        rows = view["aps"]
        self.assertEqual(
            [x["status"] for x in rows],
            ["aligned", "conflict", "conflict", "review", "review"],
        )
        self.assertEqual([len(x["evidence"]) for x in rows], [6, 7, 5, 2, 1])
        self.assertIn("binding_table_unavailable", rows[2]["reasons"])
        self.assertIn("position_unobserved", rows[3]["reasons"])
        self.assertIsNone(snap["devices"][3]["depth"])
        self.assertFalse(snap["devices"][3]["session"]["attempted"])
        self.assertEqual(
            [p["dataset"] for p in rows[0]["evidence"]],
            [APS, CDP, "version", "ports", LEASE, "mac"],
        )
        for key in review.TABLES[:-1]:
            for link in view[key]:
                for n, e in enumerate(link["evidence"]):
                    d = next(d for d in FLEET if d.name == e["device"])
                    r = result(snap, d, e["dataset"])
                    self.assertEqual(e["sha256"], r["sha256"])
                    self.assertGreaterEqual(e["row"], 1)
                    self.assertLessEqual(e["row"], len(r["rows"]))
                    if not n:
                        self.assertEqual(link["native"], r["rows"][e["row"] - 1])

    def test_duplicates_never_allow_an_arbitrary_first_match(self):
        for device, key, position, reason in (
            (AIR, APS, 0, "duplicate_ap_name"),
            (AIR, CDP, 0, "duplicate_peer"),
            (EDGE, LEASE, 0, "duplicate_binding"),
            (EDGE, "mac", 1, "multiple_table_matches"),
            (EDGE, "ports", 1, "multiple_port_states"),
        ):
            snap = copy.deepcopy(self.original)
            records = result(snap, device, key)["rows"]
            records.append(copy.deepcopy(records[position]))
            with self.subTest(key=key):
                view = review.observations(snap)
                self.assertIn(reason, view["aps"][0]["reasons"])
                self.assertEqual(view["aligned"], 0)

    def test_mismatch_on_the_same_layer_or_another_is_retained(self):
        cases = (
            (AIR, CDP, 0, "neighbor_name", "different-switch", "peer_name_differs"),
            (AIR, CDP, 0, "neighbor_ip", "192.0.2.207", "neighbor_address_unmatched"),
            (AIR, CDP, 0, "ap_ip", "192.0.2.208", "neighbor_address_differs"),
            (
                AIR,
                CDP,
                0,
                "neighbor_port",
                "GigabitEthernet1/0/24",
                "peer_port_differs",
            ),
            (AIR, APS, 0, "mac_address", "0200.0300.0041", "binding_mac_differs"),
            (AIR, APS, 0, "ip_address", "0.0.0.0", "ap_address_missing"),
            (AIR, APS, 0, "mac_address", "0000.0000.0000", "ap_mac_missing"),
            (EDGE, LEASE, 0, "ip_address", "192.0.2.67", "binding_address_differs"),
            (EDGE, LEASE, 0, "vlan_id", "21", "mac_vlan_differs"),
            (EDGE, LEASE, 0, "lease", "0", "zero_lease"),
            (EDGE, "ports", 1, "status", "notconnect", "port_not_connected"),
            (EDGE, "ports", 1, "vlan_id", "trunk", "port_vlan_unresolved"),
            (EDGE, "ports", 1, "vlan_id", "101", "port_vlan_differs"),
            (EDGE, "mac", 1, "destination_port", ["Gi1/0/17"], "learned_port_differs"),
            (
                EDGE,
                "mac",
                1,
                "destination_port",
                ["Gi1/0/2", "Gi1/0/7"],
                "multiple_destinations",
            ),
            (EDGE, "mac", 1, "type", "STATIC", "dynamic_learning_unconfirmed"),
        )
        for device, key, n, field, value, reason in cases:
            with self.subTest(table=key, column=field, value=value):
                snap = copy.deepcopy(self.original)
                result(snap, device, key)["rows"][n][field] = value
                view = review.observations(snap)
                self.assertIn(reason, view["aps"][0]["reasons"])
                self.assertEqual(view["aligned"], 0)

    def test_truncated_join_withholds_every_conclusion_but_keeps_coverage(self):
        for limit in (12, 25):
            with patch.object(review, "HTML_LIMIT", limit):
                view = review.observations(self.snapshot, compact=True)
                self.assertTrue(view["truncated"] and view["incomplete"])
                self.assertFalse(view["aligned"])
                for table in review.TABLES[:-1]:
                    self.assertFalse(view[table])
                self.assertEqual(view["counts"]["coverage"], 5)

    def test_empty_port_table_and_unobserved_switch_remain_unknown(self):
        files = self.temp / "inputs"
        shutil.copytree(FILES, files)
        payload = raw(EDGE, OFF).splitlines()[0]
        (files / EDGE.name / (OFF + ".txt")).write_bytes(payload)
        folder = self.temp / "run"
        snap = run(FLEET, Files(files), folder)
        self.assertEqual(verify(folder), snap)
        view = review.observations(snap)
        self.assertEqual((view["aligned"], view["unavailable"]), (0, 1))
        self.assertIn("disabled_evidence_missing", view["aps"][0]["reasons"])
        self.assertTrue(view["incomplete"])
        self.assertIsNotNone(result(snap, EDGE, OFF)["sha256"])

    def test_compact_table_and_incomplete_coverage_never_supply_an_ip(self):
        files = self.temp / "inputs"
        shutil.copytree(FILES, files)
        (files / AIR.name / (APS + ".txt")).write_bytes(compact())
        folder = self.temp / "run"
        snap = run(FLEET, Files(files), folder)
        self.assertEqual(verify(folder), snap)
        view = review.observations(snap)
        self.assertEqual(view["aligned"], 0)
        self.assertIsNone(view["aps"][0]["ip"])
        self.assertIn("ap_address_missing", view["aps"][0]["reasons"])
        for path in folder.rglob("*"):
            if not path.is_file() or "raw" in path.parts:
                continue
            self.assertNotIn(b"synthetic-hidden-label", path.read_bytes(), path.name)

    def test_replay_rejects_changed_raw_content_and_earlier_plan_generation(self):
        folder = self.temp / "copy"
        shutil.copytree(self.folder, folder)
        row = folder / "raw" / "0-ap_cdp.bin"
        row.write_bytes(row.read_bytes().replace(b".101", b".205"))
        with self.assertRaises(ValueError):
            verify(folder)
        plan = read_json(folder / "plan.json")
        plan["versions"]["relaymap"] = "0.27.0"
        with self.assertRaisesRegex(ValueError, "Cisco access"):
            _validate_plan(plan)
        sample = copy.deepcopy(plan["inventory"][0])
        sample.update(
            platform="auto",
            datasets=["version"],
            branches={"cisco_ios": [CDP], "cisco_nxos": ["ports"]},
        )
        plan["inventory"] = [sample]
        with self.assertRaisesRegex(ValueError, "Cisco access"):
            _validate_plan(plan)

    def test_projected_scope_omits_disabled_table_without_authorizing_a_join(self):
        scope = collection_scope.prepare(
            FLEET,
            {"rules": [{"name": "Narrow", "devices": [EDGE.name], "omit": [OFF]}]},
        )
        self.assertNotIn(OFF, scope[1].datasets)
        folder = self.temp / "reduced"
        snap = run(scope, Files(FILES), folder)
        self.assertEqual(verify(folder), snap)
        self.assertNotIn(OFF, [r["dataset"] for r in snap["devices"][1]["results"]])
        self.assertEqual(review.observations(snap)["aligned"], 0)
        self.assertFalse((folder / "raw" / "1-disabled_ports.bin").exists())

    def test_refresh_mix_and_recovery_never_promote_stale_records(self):
        for index, name in enumerate((AIR.name, EDGE.name)):
            folder = self.temp / f"refresh-{index}"
            snap = run(
                FLEET, Files(FILES), folder, refresh=self.folder, selected=[name]
            )
            self.assertEqual(verify(folder), snap)
            view = review.observations(snap)
            self.assertEqual(view["aligned"], 0)
            self.assertIn("earlier_or_recovered", view["aps"][0]["reasons"])
        snap = self.snapshot
        snap["source"] = "recovery"
        self.assertEqual(review.observations(snap)["aligned"], 0)

    def test_cli_sources_cli_evidence_and_changed_digest(self):
        out = self.temp / "cli"
        result = invoke("access", "demo", "--out", out, status=2)
        self.assertEqual(
            (result["devices"], result["requested"], result["parsed"], result["gaps"]),
            (4, 12, 10, 2),
        )
        self.assertTrue(result["access"]["incomplete"])
        data = invoke(
            "access",
            "evidence",
            out,
            "--expected",
            result["sha256"],
            "--table",
            "aps",
            status=2,
        )
        self.assertNotIn("bindings", data)
        self.assertEqual(data["aligned"], 1)
        self.assertEqual(len(data["aps"]), 5)
        invoke("access", "evidence", out, "--expected", "0" * 64, status=1)
        plan = invoke("plan", PATH)
        self.assertEqual(plan[0]["commands"], AIR.commands)
        self.assertEqual(plan[3]["via"], ["cdp"])

    def test_unobserved_site_has_no_automatic_target_even_with_cdp_listing(self):
        calls = []

        class Selected:
            mode = "files"

            def collect(self, device, limit, stop):
                calls.append(device.host)
                if device.host == HELD.host:
                    raise AssertionError("inactive target")
                yield from Files(FILES).collect(device, limit, stop)

        snap = run(FLEET, Selected(), self.temp / "held")
        self.assertNotIn(HELD.host, calls)
        self.assertEqual(set(calls), {d.host for d in FLEET[:3]})
        self.assertIsNone(snap["devices"][-1]["depth"])


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class Window(unittest.TestCase):
    def test_offline_access_example_has_only_an_output_choice(self):
        root = desktop.tk.Tk()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        root.attributes("-alpha", 0.0)
        app = desktop.Desktop(root)
        app.tabs[desktop.ACCESS_DEMO].invoke()
        self.assertEqual([i for i, w in enumerate(app.fields) if w[0].grid_info()], [4])
        self.assertEqual(app.action.cget("text"), "Run example")
        with patch.object(app, "launch") as launch:
            app.start()
        self.assertEqual(launch.call_args.kwargs["request"][0], desktop.ACCESS_DEMO)
        app.finish("done")
        self.assertEqual(app.action.cget("text"), "Run example")
