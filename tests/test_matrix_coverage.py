"""Public family-table counts are different from counts of local selections."""

import copy
import csv
import hashlib
import io
import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from relaymap import matrix_coverage as matrix
from relaymap import operation_sources as sources
from tests.test_site_jobs import invoke


class Comparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = sources.catalog()
        cls.report = matrix.audit(cls.data)

    def test_distinct_commands_occurrences_and_transport_totals_are_independent(self):
        self.assertEqual(
            self.report["summary"],
            {
                "profiles": 22,
                "families": 23,
                "choices": 252,
                "profile_commands": 251,
                "matched_profile_commands": 195,
                "published_rows": 2875,
                "api_only_rows": 178,
                "dual_rows": 36,
                "cli_rows": 2697,
                "matching_rows": 499,
                "distinct_cli": 1719,
                "repeated_rows": 978,
                "exact_texts": 220,
                "without_exact_text": 1499,
                "marked_texts": 246,
            },
        )
        self.assertEqual(
            sum(f["counts"]["distinct_cli"] for f in self.report["families"]), 1719
        )
        known = sources.entries(self.data)
        for family in self.report["families"]:
            groups = family["groups"]
            positions = [n for g in groups for n in g["rows"]]
            counts = family["counts"]
            self.assertEqual(
                sorted(positions + family["api_only"]),
                list(range(1, counts["published_rows"] + 1)),
            )
            self.assertTrue(set(family["dual"]) <= set(positions))
            self.assertEqual(len(positions), counts["cli_rows"])
            self.assertEqual(len(groups), counts["distinct_cli"])
            self.assertEqual(len({g["sha256"] for g in groups}), len(groups))
            self.assertEqual(
                sum(len(g["rows"]) for g in groups if g["bindings"]),
                counts["matching_rows"],
            )
            for group in groups:
                self.assertEqual(
                    set(group), {"sha256", "angle", "square", "rows", "bindings"}
                )
                for row in group["bindings"]:
                    self.assertEqual(known[row["id"]]["command"], row["command"])
                    self.assertEqual(
                        hashlib.sha256(row["command"].encode()).hexdigest(),
                        group["sha256"],
                    )
                    self.assertIn(
                        {"family": family["family"], "rows": group["rows"]},
                        known[row["id"]]["matrix"],
                    )

    def test_lookup_joins_both_versions_to_one_in_family_command(self):
        known = matrix.lookup(self.data, family="juniper@junos", position=20)
        self.assertEqual(
            {entry["dataset"] for entry in known["group"]["bindings"]},
            {"version", "member_versions"},
        )
        self.assertEqual(known["group"]["rows"], [20, 55, 73, 131])
        self.assertEqual(known["transport"], "cli")
        self.assertEqual(
            len({entry["command"] for entry in known["group"]["bindings"]}), 1
        )
        ordinary = matrix.lookup(self.data, family="cisco@ios", position=6)
        self.assertEqual(len(ordinary["group"]["rows"]), 10)
        self.assertEqual(ordinary["group"]["bindings"][0]["dataset"], "ip_interfaces")
        self.assertEqual(
            len(
                matrix.lookup(self.data, family="cisco@ios-xe", position=6)["group"][
                    "rows"
                ]
            ),
            13,
        )
        short = matrix.lookup(self.data, family="cisco@ios", position=126)
        self.assertEqual(short["group"]["bindings"], [])
        # A spelling recognized by a template does not count as exact.
        self.assertEqual(short["group"]["rows"], [126, 127])

    def test_command_and_api_rows_cannot_be_reinterpreted_or_filled_in(self):
        for family in self.report["families"]:
            for key, expected in (("api_only", "api_only"), ("dual", "dual")):
                if not family[key]:
                    continue
                value = matrix.lookup(
                    self.data, family=family["family"], position=family[key][0]
                )
                self.assertEqual(value["transport"], expected)
                self.assertEqual(value["group"] is None, key == "api_only")
        no_cli = next(
            f for f in self.report["families"] if f["family"] == "cisco@viptela"
        )
        self.assertEqual(no_cli["counts"]["exact_texts"], 0)
        self.assertTrue(no_cli["groups"])
        self.assertTrue(all(not g["bindings"] for g in no_cli["groups"]))
        self.assertTrue(all("command" not in g for g in no_cli["groups"]))

    def test_altered_mapping_fails_closed_even_with_same_group_counts(self):
        for kind in (
            "two_claims",
            "changed_rows",
            "changed_text",
            "family",
            "empty",
            "dual",
            "bool",
            "reordered",
            "missing",
        ):
            with self.subTest(kind=kind):
                db = copy.deepcopy(self.data)
                target = db["family_positions"]["cisco@ios"]
                row = next(g for g in target["cli"] if 6 in g["rows"])
                if kind == "two_claims":
                    target["cli"].append(copy.deepcopy(row))
                elif kind == "changed_rows":
                    first, second = target["cli"][:2]
                    first["rows"], second["rows"] = second["rows"], first["rows"]
                    first["sha256"], row["sha256"] = row["sha256"], first["sha256"]
                elif kind == "changed_text":
                    row["sha256"] = "1" * 64
                elif kind == "family":
                    db["families"]["cisco@ios"]["profile"] = "juniper_junos"
                elif kind == "empty":
                    row["rows"] = []
                elif kind == "dual":
                    target["dual"] = [0]
                elif kind == "bool":
                    row["rows"] = [True]
                elif kind == "reordered":
                    row["rows"].reverse()
                elif kind == "missing":
                    del db["family_positions"]["cisco@ios"]
                with self.assertRaises(ValueError):
                    matrix.audit(db)

    def test_cli_csv_and_local_page_are_bound_to_same_sources(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory())) / "index"
        with patch("socket.socket", side_effect=AssertionError("read offline")):
            result = invoke("sources", "coverage")
            self.assertEqual(result["summary"], self.report["summary"])
            self.assertEqual(len(result["families"]), 23)
            self.assertTrue(all("groups" not in row for row in result["families"]))
            for args in (
                ("--family", "unknown"),
                ("--row", "1"),
                ("--row", "0", "--family", "cisco@ios"),
                ("--family", "cisco@ios", "--row", "250"),
            ):
                self.assertTrue(invoke("sources", "coverage", *args, status=1))
            self.assertEqual(
                invoke("sources", "coverage", "--family", "cisco@ios", "--row", "6"),
                matrix.lookup(self.data, family="cisco@ios", position=6),
            )
            info = invoke("sources", "build", "--out", folder)
            self.assertEqual(info["coverage"], result["summary"])
            self.assertEqual(
                info, invoke("sources", "verify", folder, "--expected", info["sha256"])
            )
        rows = list(
            csv.DictReader(
                io.StringIO((folder / "coverage.csv").read_text("utf-8-sig"))
            )
        )
        self.assertEqual(len(rows), 23)
        self.assertEqual(sum(int(v["exact_texts"]) for v in rows), 220)
        self.assertEqual(sum(int(v["distinct_cli"]) for v in rows), 1719)
        self.assertTrue(
            all(
                not v.lstrip().startswith(("=", "-", "+", "@"))
                for r in rows
                for v in r.values()
            )
        )
        self.assertEqual(Counter(r["profile"] for r in rows)["cisco_ios"], 2)
        html = (folder / "coverage.html").read_text("utf-8")
        self.assertNotIn("unsafe-inline", html)
        self.assertIn("connect-src 'none'", html)
        self.assertIn(info["index_sha256"], html)
        real = json.loads((folder / "sources.json").read_bytes())
        self.assertEqual(real["overview"]["coverage"], self.report["summary"])
