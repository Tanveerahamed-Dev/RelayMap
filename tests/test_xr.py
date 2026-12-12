"""Evidence checks for the IOS XR scoped routing simulation."""

import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import history, xr, xr_tables
from relaymap.analysis import compare, lookup
from relaymap.catalog import parse, template_files
from relaymap.changes import changes
from relaymap.checks import columns
from relaymap.connections import connections
from relaymap.endpoint import locate
from relaymap.engine import Files, digest, encode, run, verify
from relaymap.facts import inventory_facts
from relaymap.inventory import inventory, read_json
from relaymap.jobs import inspect_result
from relaymap.paths import route_candidates
from relaymap.workspace import build_xr_demo
from tests.test_scheduling import cli

ASSETS = Path(__file__).resolve().parents[1] / "examples" / "xr"
SOURCE = ASSETS / "responses"
HUB = "metro-01"
DEST = "203.0.113.77"
RED = "routes.red"
BLUE = "routes.blue"
GOLD = "routes.gold"
FLEET = inventory(read_json(ASSETS / "inventory.json"))
PROFILE = "cisco_xr"


def text(key, device=HUB):
    return (SOURCE / device / (key + ".txt")).read_bytes()


def result(data, key=RED, node=0):
    return next(r for r in data["devices"][node]["results"] if r["dataset"] == key)


class IOSXR(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        cls.root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.demo = cls.root / "example"
        cls.record = build_xr_demo(cls.demo)
        cls.pin = digest(encode(cls.record))

    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.fresh = self.temp / "capture"
        self.input = self.temp / "inputs"

    def take(self, mutations, *, fleet=FLEET, dir=None):
        base = dir or self.temp
        path = shutil.copytree(SOURCE, base / "inputs")
        for key, data in mutations.items():
            (path / HUB / (key + ".txt")).write_bytes(data)
        dest = base / "capture"
        state = run(fleet, Files(path), dest)
        self.assertEqual(verify(dest), state)
        return state

    def test_original_inventory_order_three_later_entries_and_unobserved_backup(self):
        self.assertEqual(self.record, verify(self.demo, expected=self.pin))
        self.assertEqual(
            [r["round"] for r in self.record["discovery"]], [1, 2, 2, 2, None]
        )
        self.assertEqual(connections(self.record)["attempted"], 0)
        self.assertFalse((self.demo / "raw/0-routes.gold.bin").exists())
        self.assertEqual(result(self.record, GOLD)["error"], "vrf_not_observed")
        self.assertEqual(
            result(self.record, "ip_interfaces", 4)["error"], "not_observed"
        )
        self.assertEqual(result(self.record)["backup_rows"], [2])
        present = [p for p in (self.demo / "raw").iterdir()]
        self.assertEqual(len(present), 15)
        receipts = [r["evidence"][0] for r in self.record["discovery"][1:4]]
        self.assertEqual(
            [r["via"] for r in receipts], ["ospf.red", "route_next_hop.blue", "bgp.red"]
        )
        self.assertEqual(
            [r["field"] for r in receipts], ["ip_address", "next_hop", "bgp_neighbor"]
        )
        for peer in (receipts[0], receipts[2]):
            self.assertEqual(peer["vrf_sha256"], result(self.record, "vrfs")["sha256"])
            self.assertEqual(peer["vrf_row"], 1)
            self.assertEqual(peer["vrf"], "red")
        self.assertEqual(receipts[2]["peer_position"], 2)
        self.assertEqual(receipts[0]["process"], "1")

    def test_native_fields_remain_unchanged_and_route_proof_is_separate(self):
        body = text(RED)
        ordinary = parse(PROFILE, RED, body)
        self.assertEqual(set(ordinary[0]), set(columns(PROFILE, RED)))
        self.assertNotIn("backup_rows", ordinary[1])
        self.assertEqual(
            template_files(PROFILE, RED), template_files(PROFILE, "routes")
        )
        self.assertEqual(xr_tables.backups(body), [2])
        table = inspect_result(self.demo, HUB, RED, offset=1, limit=1)
        self.assertEqual(table["backup_rows"], [2])
        self.assertEqual(table["routing_scope"]["row"], 1)
        self.assertEqual(table["rows"], ordinary[1:2])
        self.assertEqual(table["sha256"], digest(body))
        self.assertEqual((self.demo / "raw/0-routes.red.bin").read_bytes(), body)

    def test_longest_prefix_is_per_vrf_and_backup_rows_do_not_drive_traces(self):
        default = lookup(self.record, HUB, DEST)
        self.assertEqual(default["reason"], "select_vrf")
        self.assertEqual(set(default["choices"]), {"red", "blue", "gold"})
        self.assertEqual(
            lookup(self.record, HUB, DEST, "gold")["reason"], "vrf_not_observed"
        )
        for name, hop, owner, position in [
            ("red", "192.0.2.2", "red-01", 3),
            ("blue", "192.0.2.12", "blue-01", 2),
        ]:
            query = lookup(self.record, HUB, DEST, name)
            self.assertEqual(query["status"], "matched")
            self.assertEqual([row["next_hop"] for row in query["rows"]], [hop])
            self.assertEqual(query.get("backup_rows", []), [2] if name == "red" else [])
            (trace,) = route_candidates(self.record, HUB, DEST, name)["branches"]
            self.assertEqual(
                (trace["stop"], trace["device"]), ("connected_route", owner)
            )
            self.assertEqual(trace["steps"][0]["row"], position)
            self.assertEqual(trace["steps"][0]["sha256"], query["sha256"])
            self.assertEqual(trace["steps"][0]["via"], hop)

    def test_backup_only_is_unknown_even_with_a_less_specific_default(self):
        source = text(RED)
        body = source[: source.index(b"                [110/9164]")]
        data = self.take({RED: body})
        item = lookup(data, HUB, DEST, "red")
        self.assertEqual(
            (
                item["status"],
                item["reason"],
                item["prefix_length"],
                item["backup_rows"],
            ),
            ("unknown", "backup_only", 24, [2]),
        )
        self.assertFalse(item["rows"])
        chain = route_candidates(data, HUB, DEST, "red")
        self.assertEqual([b["stop"] for b in chain["branches"]], ["backup_only"])
        self.assertEqual(lookup(data, HUB, "198.51.100.89", "red")["prefix_length"], 0)
        self.assertIsNone(data["discovery"][4]["round"])

    def test_replay_and_history_cannot_ignore_changed_backup_classification(self):
        raw = text(RED).replace(b" (!)\n", b"\n")
        self.assertNotEqual(raw, text(RED))
        data = self.take({RED: raw})
        self.assertEqual(result(data)["rows"], result(self.record)["rows"])
        self.assertFalse(result(data)["backup_rows"])
        held = data["discovery"][4]
        self.assertEqual(held["round"], 2)
        self.assertEqual(held["evidence"][0]["via"], "route_next_hop.red")
        delta = changes(self.record, data)
        match = next(
            d for d in delta["datasets"] if d["dataset"] == RED and d["device"] == HUB
        )
        self.assertEqual(match["kind"], "rows_changed")
        self.assertEqual(
            (match["before_backup_rows"], match["after_backup_rows"]), ([2], [])
        )
        plain = compare(self.record, data)
        self.assertEqual(plain["changed"][0]["before_backup_rows"], [2])
        self.assertNotEqual(
            history._table(result(self.record))["rows_sha256"],
            history._table(result(data))["rows_sha256"],
        )
        self.assertNotEqual(
            history._table(result(self.record))["response_sha256"],
            history._table(result(data))["response_sha256"],
        )
        self.assertEqual(xr.observations(data)["outcomes"]["recorded_trigger"], 4)

    def test_unqualified_or_reversed_selectors_never_consume_scoped_peers(self):
        fleet = [
            FLEET[0],
            replace(FLEET[1], via=("ospf",)),
            replace(FLEET[2], via=("route_next_hop",)),
            replace(FLEET[3], via=("bgp",)),
            replace(FLEET[4], via=("bgp.red",)),
        ]
        state = self.take({}, fleet=fleet)
        self.assertEqual(
            [r["round"] for r in state["discovery"]], [1, None, None, None, None]
        )
        alt = [
            fleet[0],
            replace(fleet[1], via=("ospf.blue",)),
            replace(fleet[2], via=("route_next_hop.red",)),
            replace(fleet[3], via=("bgp.blue",)),
            replace(fleet[4], via=("ospf.green",)),
        ]
        state = self.take({}, fleet=alt, dir=self.temp / "reversed")
        self.assertEqual(
            [r["round"] for r in state["discovery"]], [1, None, None, None, 2]
        )

    def test_vrf_missing_case_conflict_or_duplicates_do_not_activate_scoped_sources(
        self,
    ):
        raw = text("vrfs")
        for i, (bad, reason) in enumerate(
            (
                (raw + raw, "vrf_ambiguous"),
                (raw.replace(b"VRF red;", b"VRF RED;"), "vrf_spelling_mismatch"),
                (raw.replace(b"VRF red;", b"VRF other;"), "vrf_not_observed"),
                (b"", "vrf_inventory_unavailable"),
            )
        ):
            with self.subTest(reason=reason):
                state = self.take({"vrfs": bad}, dir=self.temp / str(i))
                self.assertEqual(result(state)["error"], reason)
                self.assertIsNone(result(state)["sha256"])
                self.assertEqual(
                    [state["discovery"][j]["round"] for j in (1, 3, 4)], [None] * 3
                )
                self.assertFalse(
                    (self.temp / str(i) / "capture/raw/0-routes.red.bin").exists()
                )

    def test_result_fields_match_peer_array_and_ospf_interfaces_by_exact_name(self):
        facts = inventory_facts(self.record)
        self.assertEqual(len(facts["peers"]), 8)
        bgp = [r for r in facts["peers"] if r["protocol"] == "BGP"]
        self.assertEqual(
            [(r["peer"], r["peer_position"], r["state"], r["prefixes"]) for r in bgp],
            [("192.0.2.8", 1, "Active", None), ("192.0.2.14", 2, None, "19")],
        )
        analysis = xr.observations(self.record)
        self.assertEqual([r["observed_peers"] for r in analysis["groups"]], [2, 0])
        self.assertEqual(
            analysis["counts"],
            {"routes": 9, "neighbors": 8, "groups": 2, "coverage": 17, "encounters": 8},
        )
        self.assertEqual(analysis["outcomes"]["same_interface"], 5)
        self.assertEqual(analysis["outcomes"]["no_exact_interface"], 1)
        self.assertEqual(analysis["outcomes"]["recorded_trigger"], 3)
        self.assertEqual(
            {r["reason"] for r in analysis["encounters"] if r["target"] == "held-01"},
            {"backup_path", "no_prefix_count", "different_selection"},
        )
        for item in analysis["neighbors"]:
            if item.get("interface_evidence"):
                ref = item["interface_evidence"]
                table = result(self.record, ref["dataset"])
                proof = table["rows"][ref["row"] - 1]
                self.assertEqual(table["sha256"], ref["sha256"])
                self.assertEqual(
                    [item[k] for k in ("process", "vrf", "interface")],
                    [proof[k] for k in ("process", "vrf", "interface")],
                )

    def test_programmatic_filters_refuse_oversize_or_malformed_peer_scope_names(self):
        values = read_json(ASSETS / "inventory.json")
        for bad in (
            ["bgp.all"],
            ["ospf."],
            ["ospf.VLAN 1"],
            ["bgp.red", "bgp.RED"],
            ["bgp.red;"],
            ["ospf.red\n"],
            ["bgp." + "A" * 33],
            ["bgp.v" + str(n) for n in range(33)],
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                values["devices"][1]["via"] = bad
                inventory(values)

    def test_incomplete_interface_or_zero_arp_entries_are_never_remote_hosts(self):
        for ip in ("192.0.2.1", "192.0.2.8"):
            findings = locate(self.record, ip)
            self.assertFalse(findings["arp"])
            self.assertIn(
                "unconfirmed_arp", {r["reason"] for r in findings["coverage_gaps"]}
            )
        self.assertEqual(
            locate(self.record, "192.0.2.2")["arp"][0]["mac"], "02:00:00:00:00:02"
        )
        selected = [
            FLEET[0],
            replace(FLEET[1], via=("arp",)),
            replace(FLEET[4], via=("arp",)),
        ]
        run_ = self.take({}, fleet=selected)
        self.assertEqual([d["round"] for d in run_["discovery"]], [1, 2, None])

    def test_cli_outputs_from_verified_source_and_bounded_projection(self):
        code, summary = cli("xr", "demo", "--out", self.fresh)
        self.assertEqual(
            (
                code,
                summary["devices"],
                summary["requested"],
                summary["parsed"],
                summary["rows"],
            ),
            (2, 5, 17, 15, 37),
        )
        full = xr.observations(verify(self.fresh))
        for key in xr.TABLES:
            rc, info = cli(
                "xr",
                "evidence",
                self.fresh,
                "--table",
                key,
                "--expected",
                summary["sha256"],
            )
            self.assertEqual(rc, 2)
            self.assertEqual(info[key], full[key])
            self.assertEqual(set(info).intersection(xr.TABLES), {key})
        self.assertEqual(
            cli("xr", "evidence", self.fresh, "--expected", "f" * 64)[0], 1
        )
        with patch("relaymap.xr.MAX_PREVIEW", 2):
            short = xr.observations(self.record, compact=True)
            self.assertTrue(short["incomplete"])
            self.assertEqual(short["counts"], full["counts"])
            self.assertIn("routes", short["limited"])
            self.assertEqual(len(short["routes"]), 2)
