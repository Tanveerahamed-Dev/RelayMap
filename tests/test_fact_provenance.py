"""Offline gauntlet for saved direct-fact receipts. No remote collector."""

import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from relaymap import facts
from relaymap.engine import Files, digest, encode, recover, run, verify
from relaymap.fact_provenance import TABLES, explain_fact_rows
from relaymap.inventory import Device, inventory, read_json


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
LAB = EXAMPLES / "lab"
FLOOR = "floor-01"


def _capture(folder, devices, source=LAB / "before", **options):
    saved = run(devices, Files(source), folder, **options)
    return verify(folder, expected=digest(encode(saved)))


def _example(folder, name):
    source = EXAMPLES / name
    devices = inventory(read_json(source / "inventory.json"))
    return _capture(folder, devices, source / ("before" if name == "lab" else "responses"))


def _floor(n=1, *datasets):
    return Device(f"floor-{n:02}", f"192.0.2.{n + 10}", "cisco_ios", datasets or ("interfaces",))


class FactProvenance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        cls.root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.lab = _example(cls.root / "lab", "lab")
        cls.brief = _capture(cls.root / "brief", [_floor()])

    def test_exact_existing_projections_and_receipts_across_lab(self):
        before = encode(self.lab)
        baseline = facts.inventory_facts(self.lab)
        counts = dict.fromkeys(TABLES, 0)
        for device in self.lab["devices"]:
            name = device["name"]
            results = {r["dataset"]: r for r in device["results"]}
            for table in TABLES:
                with self.subTest(name=name, table=table):
                    report = explain_fact_rows(self.lab, name, table)
                    self.assertEqual(report, json.loads(json.dumps(report, allow_nan=False)))
                    expected = [r for r in baseline[table] if r["device"] == name]
                    self.assertEqual([r["value"] for r in report["rows"]], expected)
                    self.assertEqual(report["total"], len(expected))
                    counts[table] += report["total"]
                    self.assertEqual(report["snapshot"], self.lab["id"])
                    self.assertEqual(report["snapshot_source"], "files")
                    self.assertIn("not raw lines", report["scope"])
                    self.assertEqual(report["basis"], "current")
                    self.assertEqual(report["status"], "qualified" if expected else "inconclusive")
                    for pos, item in enumerate(report["rows"], 1):
                        self.assertEqual(item["position"], pos)
                        self.assertTrue(item["qualifies"])
                        value = item["value"]
                        source = results[value["dataset"]]
                        self.assertEqual(item["receipt"], {
                            "device": name, "dataset": source["dataset"], "row": value["row"],
                            "sha256": source["sha256"], "captured": source["captured"],
                            "binding": "bound", "basis": "current", "origin_snapshot": self.lab["id"],
                            "origin_snapshot_sha256": None,
                        })
                        self.assertTrue(1 <= value["row"] <= len(source["rows"]))
        self.assertEqual(counts, {"interfaces": 32, "addresses": 8, "components": 6, "peers": 4})
        self.assertEqual(encode(self.lab), before)
        self.assertEqual(facts.inventory_facts(self.lab), baseline)

    def test_optional_unrequested_inputs_and_unreported_scope(self):
        report = explain_fact_rows(self.brief, FLOOR, "addresses")
        self.assertEqual(report["requested_datasets"], ["interfaces"])
        self.assertIn("ip_interfaces", report["applicable_datasets"])
        self.assertNotIn("ports", report["applicable_datasets"])
        self.assertEqual(report["coverage"][0]["parsed_rows"], 3)
        self.assertEqual(report["total"], 1)
        self.assertEqual(report["status"], "qualified")
        self.assertIsNone(report["rows"][0]["value"]["vrf"])
        self.assertIsNone(report["rows"][0]["value"]["prefix_length"])
        peers = explain_fact_rows(self.brief, FLOOR, "peers")
        self.assertEqual(peers["status"], "inconclusive")
        self.assertEqual(peers["evidence_gaps"], ["no_relevant_dataset_requested"])
        self.assertEqual(peers["coverage"], [])

    def test_primary_secondary_and_sparse_vrf_survive_window_boundaries(self):
        snap = _example(self.root / "ip", "ip-interfaces")
        report = explain_fact_rows(snap, "gateway", "addresses")
        self.assertEqual(report["status"], "qualified")
        self.assertEqual(report["total"], 6)
        stitched = []
        offset = 0
        while offset is not None:
            page = explain_fact_rows(snap, "gateway", "addresses", offset=offset, limit=1)
            self.assertEqual(page["status"], "qualified")
            self.assertEqual(page["total"], 6)
            stitched.extend(page["rows"])
            offset = page["next_offset"]
        self.assertEqual(stitched, report["rows"])
        self.assertEqual(stitched[0]["receipt"], stitched[1]["receipt"])
        self.assertEqual(stitched[0]["receipt"]["row"], 1)
        self.assertEqual([r["value"]["address"] for r in stitched[:2]], ["198.51.100.1", "192.0.2.1"])
        self.assertEqual([r["value"]["vrf"] for r in stitched[:4]], ["BLUE", "BLUE", "GREEN", None])
        self.assertEqual(stitched[4]["receipt"]["dataset"], "vrf_interfaces")
        self.assertNotEqual(stitched[4]["receipt"]["sha256"], stitched[0]["receipt"]["sha256"])

    def test_xr_multiple_peers_per_native_row_keep_their_positions(self):
        snap = _example(self.root / "xr", "xr")
        page = explain_fact_rows(snap, "metro-01", "peers", offset=6, limit=2)
        self.assertEqual(page["status"], "qualified")
        first, second = page["rows"]
        self.assertEqual([first["position"], second["position"]], [7, 8])
        self.assertEqual(first["receipt"], second["receipt"])
        self.assertEqual(first["receipt"]["dataset"], "bgp_vrf_summary")
        self.assertEqual(first["receipt"]["row"], 1)
        self.assertEqual([first["value"]["peer_position"], second["value"]["peer_position"]], [1, 2])
        self.assertEqual(first["value"]["state"], "Active")
        self.assertEqual(second["value"]["prefixes"], "19")
        self.assertIsNone(second["value"]["state"])

    def test_junos_member_projection_uses_actual_explicit_dataset(self):
        snap = _example(self.root / "junos", "junos-chassis")
        report = explain_fact_rows(snap, "edge-stack", "components")
        self.assertEqual(report["status"], "qualified")
        self.assertEqual(report["requested_datasets"], ["vc_members"])
        self.assertEqual([r["receipt"]["row"] for r in report["rows"]], [1, 2, 3])
        self.assertTrue(all(r["receipt"]["dataset"] == "vc_members" for r in report["rows"]))

    def test_successful_empty_projection_not_failed_or_past_last_page(self):
        source = self.root / "synthetic" / FLOOR
        source.mkdir(parents=True)
        lines = (LAB / "before" / FLOOR / "interfaces.txt").read_bytes().splitlines(keepends=True)
        (source / "interfaces.txt").write_bytes(lines[0] + lines[-1])
        snap = _capture(self.root / "unassigned", [_floor()], source.parent)
        empty = explain_fact_rows(snap, FLOOR, "addresses")
        self.assertEqual((empty["status"], empty["total"], empty["rows"]), ("empty", 0, []))
        self.assertEqual(empty["coverage"][0]["parsed_rows"], 1)
        for run_, offset, total in ((snap, 1, 0), (self.brief, 1, 1), (self.brief, 9999, 1)):
            page = explain_fact_rows(run_, FLOOR, "addresses", offset=offset)
            self.assertEqual(page["status"], "inconclusive")
            self.assertEqual(page["evidence_gaps"], ["offset_out_of_range"])
            self.assertEqual(page["total"], total)
            self.assertIsNone(page["next_offset"])

    def test_failed_requested_sibling_does_not_erase_bound_witness(self):
        snap = _capture(self.root / "missing", [_floor(1, "interfaces", "ip_interfaces")])
        report = explain_fact_rows(snap, FLOOR, "addresses")
        self.assertEqual(report["evidence_gaps"], ["dataset_unavailable"])
        self.assertEqual(report["status"], "inconclusive")
        self.assertEqual(report["coverage"][1]["error"], "missing_capture")
        self.assertEqual(report["coverage"][1]["binding"], "dataset_unavailable")
        self.assertEqual(report["rows"][0]["receipt"]["binding"], "bound")
        self.assertFalse(report["rows"][0]["qualifies"])

    def test_valid_subset_does_not_require_unrelated_failed_port_dataset(self):
        source = self.root / "brief-only" / FLOOR
        source.mkdir(parents=True)
        (source / "interfaces.txt").write_bytes((LAB / "before" / FLOOR / "interfaces.txt").read_bytes())
        snap = _capture(self.root / "blank", [_floor(1, "interfaces", "ports")], source.parent)
        self.assertEqual(explain_fact_rows(snap, FLOOR, "addresses")["status"], "qualified")
        self.assertEqual(explain_fact_rows(snap, FLOOR, "interfaces")["status"], "inconclusive")

    def test_duplicate_native_rows_are_not_collapsed_across_maximum_windows(self):
        source = self.root / "duplicates" / FLOOR
        source.mkdir(parents=True)
        lines = (LAB / "before" / FLOOR / "interfaces.txt").read_bytes().splitlines(keepends=True)
        body = lines[0] + lines[1] * 513
        (source / "interfaces.txt").write_bytes(body)
        snap = _capture(self.root / "many", [_floor()], source.parent)
        offset = 0
        for size, next_offset in ((256, 256), (256, 512), (1, None)):
            page = explain_fact_rows(snap, FLOOR, "addresses", offset=offset, limit=256)
            self.assertEqual(page["total"], 513)
            self.assertEqual(page["status"], "qualified")
            self.assertEqual(page["next_offset"], next_offset)
            self.assertEqual(len(page["rows"]), size)
            for n, item in enumerate(page["rows"], offset + 1):
                self.assertEqual(item["position"], n)
                self.assertEqual(item["receipt"]["row"], n)
                self.assertEqual(item["receipt"]["sha256"], digest(body))
            offset = next_offset

    def test_refresh_keeps_earlier_receipt_not_new_run_identity(self):
        devices = [_floor(), _floor(2)]
        previous = self.root / "parent"
        parent = _capture(previous, devices)
        sha = digest(encode(parent))
        refreshed = _capture(self.root / "child", devices, refresh=previous, selected=("floor-02",), expected=sha)
        older = explain_fact_rows(refreshed, FLOOR, "addresses")
        self.assertEqual(older["status"], "historical")
        self.assertEqual(older["evidence_gaps"], ["origin_retained"])
        witness = older["rows"][0]
        self.assertFalse(witness["qualifies"])
        self.assertEqual(witness["receipt"]["origin_snapshot"], parent["id"])
        self.assertEqual(witness["receipt"]["origin_snapshot_sha256"], sha)
        self.assertEqual(witness["receipt"]["captured"], parent["devices"][0]["results"][0]["captured"])
        current = explain_fact_rows(refreshed, "floor-02", "addresses")
        self.assertEqual(current["status"], "qualified")
        self.assertEqual(current["origin_snapshot"], refreshed["id"])

    def test_interrupted_recovery_and_continuation_are_never_fresh(self):
        class Cut(Files):
            def collect(self, device, limit, stop):
                if device.name != FLOOR:
                    raise RuntimeError("planned offline interruption")
                yield from super().collect(device, limit, stop)

        devices = [_floor(), _floor(2)]
        partial, saved = self.root / "partial", self.root / "recovery"
        with self.assertRaisesRegex(RuntimeError, "planned offline interruption"):
            run(devices, Cut(LAB / "before"), partial, workers=1)
        recover(partial, saved)
        recovery = verify(saved)
        earlier = explain_fact_rows(recovery, FLOOR, "addresses")
        self.assertEqual((earlier["status"], earlier["basis"]), ("historical", "recovery"))
        self.assertFalse(earlier["rows"][0]["qualifies"])
        continued = _capture(self.root / "continued", devices, resume=saved, workers=1)
        older = explain_fact_rows(continued, FLOOR, "addresses")
        self.assertEqual((older["status"], older["basis"]), ("historical", "continued"))
        self.assertEqual(older["origin_snapshot"], recovery["id"])
        self.assertEqual(older["origin_snapshot_sha256"], digest(encode(recovery)))
        self.assertFalse(older["rows"][0]["qualifies"])
        self.assertEqual(explain_fact_rows(continued, "floor-02", "interfaces")["status"], "qualified")

    def test_dataset_ambiguity_missing_or_unrequested_withhold(self):
        for reason in ("ambiguous", "missing", "unrequested"):
            snap = deepcopy(self.brief)
            device = snap["devices"][0]
            if reason == "ambiguous":
                device["results"] *= 2
            elif reason == "missing":
                device["results"].clear()
            else:
                device["datasets"] = []
            report = explain_fact_rows(snap, FLOOR, "interfaces")
            self.assertEqual(report["status"], "inconclusive")
            self.assertEqual(report["coverage"][0]["status"], reason)
            self.assertIn("dataset_mismatch", report["evidence_gaps"])
            self.assertFalse(report["rows"])

    def test_result_digest_and_time_required_even_with_no_projected_rows(self):
        for key, damaged, reason in (
            ("sha256", "invalid", "reference_mismatch"),
            ("sha256", None, "reference_mismatch"),
            ("captured", "not-a-time", "capture_time_missing"),
            ("captured", "2001-01-01T00:00:00", "capture_time_missing"),
            ("captured", None, "capture_time_missing"),
        ):
            snap = deepcopy(self.brief)
            source = snap["devices"][0]["results"][0]
            source[key] = damaged
            report = explain_fact_rows(snap, FLOOR, "interfaces")
            self.assertEqual(report["status"], "inconclusive")
            self.assertEqual(report["rows"][0]["receipt"]["binding"], reason)
            self.assertFalse(report["rows"][0]["qualifies"])
            source["rows"].clear()
            report = explain_fact_rows(snap, FLOOR, "addresses")
            self.assertEqual(report["status"], "inconclusive")
            self.assertIn(reason, report["evidence_gaps"])

    def test_in_range_but_wrong_native_ordinal_or_foreign_reference_after_page(self):
        real = facts.interfaces
        for key, wrong in (("row", 1), ("row", True), ("device", "floor-02"),
                           ("dataset", "ports"), ("sha256", "0" * 64), ("name", None)):
            def drift(device):
                for value in real(device):
                    yield {**value, key: wrong} if value["row"] == 3 else value

            with self.subTest(field=key, value=wrong), patch.object(facts, "interfaces", drift):
                page = explain_fact_rows(self.brief, FLOOR, "interfaces", limit=1)
                self.assertEqual(page["status"], "inconclusive")
                reason = "missing_fact_value" if key == "name" else "reference_mismatch"
                self.assertEqual(page["evidence_gaps"], [reason])
                self.assertEqual(page["total"], 3)
                self.assertEqual(page["rows"][0]["receipt"]["binding"], "bound")
                self.assertFalse(page["rows"][0]["qualifies"])
                late = explain_fact_rows(self.brief, FLOOR, "interfaces", offset=2)["rows"][0]
                self.assertEqual(late["value"][key], wrong)
                self.assertEqual(late["receipt"]["row"], 3)
                self.assertFalse(late["qualifies"])

    def test_api_and_controller_models_do_not_use_cli_projection(self):
        for kind in ("provider", "transport", "envelope", "unknown_source"):
            snap = deepcopy(self.brief)
            if kind == "provider":
                snap["provider"] = "catalyst"
            elif kind == "transport":
                snap["devices"][0]["transport"] = "nxapi"
            elif kind == "envelope":
                snap["devices"][0]["results"][0]["api"] = {}
            else:
                snap["source"] = "other"
            with patch.object(facts, "interfaces", side_effect=AssertionError("must not project")):
                report = explain_fact_rows(snap, FLOOR, "interfaces")
            self.assertEqual(report["status"], "unsupported")
            self.assertEqual(report["rows"], [])
            if kind == "provider":
                self.assertEqual(report["basis"], "controller")

    def test_unresolved_or_unsupported_platform_is_not_empty(self):
        for platform, status in (("auto", "inconclusive"), ("extreme_exos", "unsupported")):
            snap = deepcopy(self.brief)
            snap["devices"][0]["platform"] = platform
            result = explain_fact_rows(snap, FLOOR, "addresses")
            self.assertEqual(result["status"], status)
            self.assertFalse(result["rows"])

    def test_exact_device_and_strict_page_parameters(self):
        for name in ("", " ", "Floor-01", FLOOR + " ", None):
            with self.assertRaises(ValueError):
                explain_fact_rows(self.brief, name, "interfaces")
        duplicate = deepcopy(self.brief)
        duplicate["devices"] *= 2
        with self.assertRaises(ValueError):
            explain_fact_rows(duplicate, FLOOR, "interfaces")
        with self.assertRaises(ValueError):
            explain_fact_rows(self.brief, FLOOR, "routes")
        for offset, limit in ((-1, 1), (True, 1), (0.5, 1), (0, False), (0, 1.0), (0, 0), (0, 257)):
            with self.assertRaises(ValueError):
                explain_fact_rows(self.brief, FLOOR, "interfaces", offset=offset, limit=limit)
        self.assertEqual(explain_fact_rows(self.brief, FLOOR, "interfaces", limit=256)["limit"], 256)


if __name__ == "__main__":
    unittest.main()
