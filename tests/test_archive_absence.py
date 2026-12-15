"""Keep a complete absence statement distinct from a numerical zero or failure."""

import csv
from unittest.mock import patch

from relaymap import archive_bundle, archive_cisco, archive_match, recorded_absence
from relaymap.archive_reader import decode, encoded, sha
from relaymap.catalog import COMMANDS
from tests.test_archive_cisco_evidence import put
from tests.test_archive_outcomes import BINDINGS, IOS
from tests.test_archives import Local


class AbsenceReports(Local):
    def setUp(self):
        super().setUp()
        self.role = recorded_absence.SPAN
        self.name = " " * 43
        self.marker = b"test marker\r\n"
        self.enterContext(
            patch.dict(recorded_absence._REQUESTS, {self.role: sha(self.name.encode())})
        )
        self.enterContext(
            patch.dict(recorded_absence._REPLIES, {self.role: sha(self.marker)})
        )

    def test_only_structured_archive_positions_bind(self):
        for family in ("cisco@ios", "cisco@ios-xe"):
            self.assertEqual(
                archive_match.classify(family, self.name),
                (archive_cisco.FORM, self.role, ()),
            )
            for invalid in (True, None, 0, 1):
                self.assertIsNone(
                    archive_match.classify(family, self.name, legacy=invalid)[1]
                )
        self.assertIsNone(archive_match.classify("cisco@nx-os", self.name)[1])

    def test_empty_proofs_and_refusals_partition_one_device(self):
        def inject(lines):
            for item in lines[:2]:
                put(item, self.name, self.marker)
            lines[0]["error"] = {}
            put(lines[2], self.name, self.marker[:-3])
            put(lines[3], self.name, b"")
            blank = lines[3]["command"]
            blank["responseRaw"] = self.name + "\r\n" + blank["prompt"]
            put(lines[4], COMMANDS[IOS]["snooping"], BINDINGS)

        self.change_log(1, inject)
        model = self.build(before=False)
        source = model["sources"][0]
        device = source["devices"][1]
        error, absent, cut, blank, numeric = device["events"]
        self.assertEqual(
            [r["status"] for r in device["events"]],
            [
                "reported_error",
                "parsed",
                "absence_unconfirmed",
                "empty_output",
                "parsed",
            ],
        )
        self.assertEqual(absent["absence_summary"], {"state": "explicit_absence"})
        self.assertEqual(numeric["empty_summary"]["state"], "explicit_zero")
        for k, v in {
            "verified_absence": 1,
            "verified_empty": 1,
            "parsed": 2,
            "matched": 5,
            "rows": 0,
            "withheld": 3,
        }.items():
            self.assertEqual(device["counts"][k], v)
        for r in (error, absent, cut, blank):
            self.assertIsNone(r["request"])
            self.assertNotIn("empty_summary", r)
        for r in (error, cut, blank, numeric):
            self.assertNotIn("absence_summary", r)
        for r in (error, cut, blank):
            self.assertNotIn("rows_sha256", r)
        self.assertEqual(absent["rows_sha256"], numeric["rows_sha256"])
        self.assertNotEqual(absent["context_sha256"], numeric["context_sha256"])
        for r in source["readers"]:
            self.assertEqual(
                r["matched"],
                sum(r[k] for k in ("populated", "empty", "absent", "withheld")),
            )
        with (self.report / "events.csv").open(
            encoding="utf-8-sig", newline=""
        ) as stream:
            flags = [
                (r["explicit_zero"], r["explicit_absence"])
                for r in csv.DictReader(stream)
                if r["device"] == "2"
            ]
        self.assertEqual(
            flags, [("0", "0"), ("0", "1"), ("0", "0"), ("0", "0"), ("1", "0")]
        )
        with (self.report / "readers.csv").open(
            encoding="utf-8-sig", newline=""
        ) as stream:
            (line,) = [r for r in csv.DictReader(stream) if r["dataset"] == self.role]
        self.assertEqual(
            (line["populated"], line["empty"], line["absent"], line["withheld"]),
            ("0", "0", "1", "3"),
        )
        dest = self.base / "absence"
        archive_bundle.table(
            self.report, self.source, dest, device=2, event=2, expected=self.pin
        )
        result = decode((dest / "table.json").read_bytes())
        self.assertEqual(result["rows"], [])
        self.assertEqual(
            sha(encoded(result["absence_summary"])), absent["context_sha256"]
        )
        self.assertNotIn("empty_summary", result)
        for f in self.report.iterdir():
            self.assertNotIn(self.marker.strip(), f.read_bytes())
