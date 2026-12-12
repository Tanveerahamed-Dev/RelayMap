"""Evidence-backed wireless relationships, ambiguity handling and replay."""

import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.checks import assurance, columns
from relaymap.cli import main
from relaymap.endpoint import locate
from relaymap.engine import verify
from relaymap.paths import adjacency, route_candidates
from relaymap.report import workspace
from relaymap.wireless import FIELDS, PROFILE, TABLES, wireless_facts
from relaymap.workspace import build_wireless_demo

DEMO = Path(__file__).resolve().parents[1] / "examples" / "wireless"


def result(snapshot, key, index=0):
    return next(r for r in snapshot["devices"][index]["results"] if r["dataset"] == key)


def cli(*args):
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(io.StringIO()):
        status = main(list(map(str, args)))
    return status, json.loads(out.getvalue() or "null")


class WirelessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(td.cleanup)
        cls.folder = Path(td.name) / "air"
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            cls.snap = build_wireless_demo(cls.folder)
        cls.data = wireless_facts(cls.snap)

    def test_source_fields_and_evidence(self):
        self.assertEqual(verify(self.folder), self.snap)
        for key, fields in FIELDS.items():
            self.assertLessEqual(set(fields.split()), set(columns(PROFILE, key)), key)
        self.assertEqual(
            [len(self.data[key]) for key in TABLES], [1, 4, 4, 3, 4, 7, 5, 8, 4]
        )
        refs = []

        def walk(value):
            if isinstance(value, dict):
                if {"device", "dataset", "row", "sha256"} <= value.keys():
                    refs.append(value)
                for child in value.values():
                    walk(child)
            if isinstance(value, list):
                for item in value:
                    walk(item)

        walk(self.data)
        self.assertGreater(len(refs), 50)
        for ref in refs:
            i = next(
                i
                for i, d in enumerate(self.snap["devices"])
                if d["name"] == ref["device"]
            )
            capture = result(self.snap, ref["dataset"], i)
            self.assertEqual(ref["sha256"], capture["sha256"])
            self.assertTrue(1 <= ref["row"] <= len(capture["rows"]))
        self.assertEqual([d["depth"] for d in self.snap["devices"]], [0, 0, 1])
        self.assertEqual(
            adjacency(self.snap, "access-east", "edge-west")["status"],
            "reciprocal_chain",
        )
        self.assertEqual(
            route_candidates(self.snap, "access-east", "192.0.2.33")["branches"][0][
                "stop"
            ],
            "connected_route",
        )
        self.assertEqual(len(locate(self.snap, "020000-000033")["mac"]), 2)
        self.assertEqual(
            {r["check"] for r in self.data["review"]},
            {
                "ap_without_image",
                "image_without_ap",
                "wlan_interface",
                "port_error_counters",
            },
        )
        for issue in self.data["review"]:
            self.assertIn(issue, assurance(self.snap)["review"])

    def test_controller_scoped_joins(self):
        data = self.data
        self.assertEqual(
            data["controllers"][0]["system"]["number_active_clients"], "46"
        )
        self.assertEqual(
            [r["image_match"] for r in data["access_points"]],
            ["exact"] * 3 + ["unmatched"],
        )
        self.assertEqual(
            [r["wired_matches"] for r in data["access_points"]], [2, 2, 3, 1]
        )
        self.assertEqual(data["wlans"][0]["logical"]["vlan_id"], "171")
        self.assertEqual(data["wlans"][1]["logical_match"], "unmatched")
        self.assertIsNone(data["wlans"][1]["logical"])
        self.assertEqual(data["ports"][3]["statistics"]["errors_in"], "4")
        self.assertIsNone(data["ports"][5]["statistics"])
        self.assertEqual(data["wired_summary"]["tables_examined"], 3)
        self.assertEqual([r["relation"] for r in data["wired"]].count("ip_and_mac"), 3)
        # Identical names on a second controller are never fallback sources.
        snap = copy.deepcopy(self.snap)
        clone = copy.deepcopy(snap["devices"][0])
        clone["name"] = "annex"
        snap["devices"].append(clone)
        result(snap, "ap_images", 3)["rows"][0]["ap_name"] = "garden-04"
        other = wireless_facts(snap)
        self.assertIsNone(other["access_points"][3]["image"])
        self.assertEqual(
            other["access_points"][7]["image"]["evidence"]["device"], "annex"
        )
        self.assertFalse(other["wired"])
        self.assertEqual(len([r for r in other["review"] if r["check"] == "ap_mac"]), 4)

    def test_missing_and_rejected_are_distinct_from_absent_matches(self):
        snap = copy.deepcopy(self.snap)
        result(snap, "ap_images").update(status="failed", rows=[])
        snap["devices"][0]["results"].remove(result(snap, "wlans"))
        data = wireless_facts(snap)
        c = data["controllers"][0]
        self.assertIsNone(c["observed_wlans"])
        self.assertEqual(c["coverage"]["wlans"], "not_requested")
        self.assertTrue(
            all(r["image_match"] == "unavailable" for r in data["access_points"])
        )
        self.assertFalse(any(r["check"] == "ap_without_image" for r in data["review"]))
        snap["devices"][0]["results"].remove(result(snap, "ap_images"))
        snap["devices"] = snap["devices"][:1]
        data = wireless_facts(snap)
        self.assertEqual(data["access_points"][0]["image_match"], "not_requested")
        self.assertIsNone(data["access_points"][0]["wired_matches"])

    def test_repeated_keys_and_case_are_not_fuzzy_matched(self):
        snap = copy.deepcopy(self.snap)
        for key in ("interfaces", "port_counters", "ap_images"):
            rows = result(snap, key)["rows"]
            rows.append(dict(rows[0]))
        result(snap, "ap_images")["rows"][1]["ap_name"] = "LIBRARY-02"
        wi = wireless_facts(snap)
        self.assertEqual(wi["wlans"][0]["logical_match"], "exact")
        self.assertEqual(wi["wlans"][2]["logical_match"], "ambiguous")
        self.assertIsNone(wi["wlans"][2]["logical"])
        self.assertEqual(wi["access_points"][0]["image_match"], "ambiguous")
        self.assertEqual(wi["access_points"][1]["image_match"], "unmatched")
        self.assertEqual(wi["ports"][0]["statistics_match"], "ambiguous")
        self.assertTrue(
            {"controller_counters", "controller_interface", "image_name"}
            <= {r["check"] for r in wi["review"]}
        )
        snap = copy.deepcopy(self.snap)
        for key in ("access_points", "port_summary", "wlans"):
            rows = result(snap, key)["rows"]
            rows.append(dict(rows[0]))
        wi = wireless_facts(snap)
        self.assertTrue(
            {"ap_name", "wlan_id", "controller_port", "wlan_count"}
            <= {r["check"] for r in wi["review"]}
        )
        self.assertEqual(wi["access_points"][0]["image_match"], "ambiguous")
        self.assertIsNone(wi["access_points"][0]["wired_matches"])

    def test_inconsistent_controller_holds_back_associations(self):
        snap = copy.deepcopy(self.snap)
        result(snap, "inventory")["rows"][0]["bia"] = "02:00:00:00:00:ff"
        wi = wireless_facts(snap)
        self.assertTrue(wi["controllers"][0]["associations_withheld"])
        for key, field in [
            ("access_points", "image"),
            ("wlans", "logical"),
            ("ports", "statistics"),
        ]:
            for row in wi[key]:
                self.assertEqual(row[field + "_match"], "identity_conflict")
                self.assertIsNone(row[field])
        self.assertFalse(wi["wired"])
        self.assertEqual(len(wi["images"]), 4)
        self.assertEqual(len(wi["counters"]), 5)

    def test_mixed_wired_refs_and_bounded_details(self):
        snap = copy.deepcopy(self.snap)
        result(snap, "arp", 1)["rows"][0]["ip_address"] = "192.0.2.222"
        result(snap, "port_counters")["rows"][0]["link_status"] = "Down"
        wi = wireless_facts(snap)
        self.assertEqual(wi["wired"][0]["relation"], "same_mac_other_ip")
        self.assertIn("port_state", {r["check"] for r in wi["review"]})
        with patch("relaymap.wireless.WIRED_LIMIT", 2):
            limited = wireless_facts(self.snap)
            self.assertEqual(
                limited["wired_summary"],
                {
                    "display_limit": 2,
                    "truncated": True,
                    "tables_examined": 3,
                    "matches": 8,
                },
            )
            self.assertEqual(len(limited["wired"]), 2)
            self.assertEqual(limited["access_points"][2]["wired_matches"], 3)
            # Changing the rendering limit invalidates the byte-identical old
            # report. Verify a second snapshot produced with this same limit.
            self.assertEqual(
                cli("wireless", self.folder, "--table", "wired"), (1, None)
            )
            folder = Path(self.enterContext(tempfile.TemporaryDirectory())) / "bounded"
            build_wireless_demo(folder)
            status, response = cli("wireless", folder, "--table", "wired")
            self.assertEqual(status, 2)
            self.assertEqual(len(response["wired"]), 2)
            self.assertEqual(response["wired_summary"], limited["wired_summary"])

    def test_total_consistency_and_rejections(self):
        sources = DEMO / "responses" / "campus-air"
        for key, before, after in [
            ("access_points", b".... 4", b".... 3"),
            ("ap_images", b".... 4", b".... 6"),
            ("interfaces", b".... 4", b".... 2"),
            ("wlans", b".... 3", b".... 0"),
            ("port_counters", b"15800", b"15801"),
            ("port_counters", b"25400", b"99999"),
        ]:
            with self.subTest(key=key, before=before):
                raw = (sources / (key + ".txt")).read_bytes()
                self.assertIn(before, raw)
                with self.assertRaisesRegex(ValueError, "^incomplete_output$"):
                    parse(PROFILE, key, raw.replace(before, after, 1))
        raw = (sources / "access_points.txt").read_bytes()
        with self.assertRaisesRegex(ValueError, "^invalid_value$"):
            parse(PROFILE, "access_points", raw.replace(b"192.0.2.31", b"999.0.2.31"))

    def test_only_verified_data_and_escaped_markup(self):
        status, payload = cli("wireless", self.folder, "--table", "access_points")
        self.assertEqual(status, 0)
        self.assertEqual(payload["access_points"], self.data["access_points"])
        snap = copy.deepcopy(self.snap)
        result(snap, "wlans")["rows"][0]["ssid"] = "</script><img onerror=alert(1)>"
        page = workspace(snap)
        self.assertNotIn("<img onerror", page)
        self.assertIn(r"\u003cimg onerror", page)
        other = Path(self.enterContext(tempfile.TemporaryDirectory())) / "other"
        self.assertEqual(cli("wireless-demo", "--out", other)[0], 0)
        (other / "report.html").write_text("changed", encoding="utf-8")
        self.assertEqual(cli("wireless", other), (1, None))


if __name__ == "__main__":
    unittest.main()
