"""Prove exact local saved APIC bytes and scoped selections at the CLI."""

from pathlib import Path
from shutil import copy2, copytree
from stat import S_IMODE
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import os

from relaymap import apic_contract as api
from relaymap import apic_projection_receipt_entry as entry
from relaymap.apic_capture import collect, recover
from relaymap.apic_input import Responses
from relaymap.engine import digest, encode, verify
from relaymap.inventory import read_json
from tests.test_route_evidence import cli


EXAMPLE = Path(__file__).resolve().parents[1] / "examples/apic/sample_export.json"


def _inventory(root):
    return {p.relative_to(root).as_posix(): (p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes())
            for p in root.rglob("*") if p.is_file()}


class APICProjectionEntryTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = Path(cls.enterClassContext(TemporaryDirectory(prefix="Fictional saved APIC ")))
        cls.root = cls.home / "Export"
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("saved APIC review never connects")))
        cls.enterClassContext(patch("subprocess.Popen", side_effect=AssertionError("no process or device command")))
        rc, result, err = cli("apic", "demo", "--out", cls.root)
        if rc != 2 or err:
            raise AssertionError("the shipped teaching export must replay with its recorded incompleteness")
        cls.pin = result["sha256"]
        cls.prepared = cls.home / "Saved class inputs"
        cls.prepared.mkdir()
        sample = read_json(EXAMPLE)

        def scoped_file(kind):
            rows = [item for item in sample["imdata"] if kind in item]
            scoped = {"imdata": rows, "totalCount": str(len(rows))}
            (cls.prepared / f"{kind}.json").write_bytes(encode(scoped))

        for kind in ("fabricNode", "lldpAdjEp", "vpcDom"):
            if kind == "fabricNode":
                scoped_file(kind)
            else:
                (cls.prepared / f"{kind}.json").write_bytes(b'{"imdata":[],"totalCount":"0"}\n')
        # Intentionally missing topSystem. The file for the later fvTenant
        # slot is present, but must not be opened or qualified after that.
        (cls.prepared / "fvTenant.json").write_bytes(b'{"imdata":[],"totalCount":"0"}\n')
        scope = api.parse_scope({"controller":"192.0.2.90", "port":443,
                                 "classes":["fabricNode", "lldpAdjEp", "vpcDom", "topSystem", "fvTenant"]})
        cls.scoped = cls.home / "Sealed class inputs"
        collected = collect(scope, Responses(cls.prepared), cls.scoped)
        cls.scoped_pin = digest(encode(collected))
        cls.earlier = cls.home / "Earlier recorded export"
        recover(cls.root, read_json(cls.root / "plan.json"), cls.earlier)
        cls.earlier_pin = digest((cls.earlier / "snapshot.json").read_bytes())

    def setUp(self):
        self.temp = Path(self.enterContext(TemporaryDirectory(prefix="New local APIC output ")))

    def read(self, *args, receipt=1, root=None, pin=None):
        return cli("apic", "projection-receipt", root or self.root, "--receipt", receipt,
                   "--expected", self.pin if pin is None else pin, *args)

    def test_bound_source_object_projections_and_journal_anchors_are_separate(self):
        untouched = _inventory(self.root)
        args = ("--input", EXAMPLE, "--object", 34)
        rc, result, err = self.read(*args)
        self.assertEqual((rc, err, result["status"]), (0, "", "bound_original_projection"))
        self.assertEqual(result["run"]["snapshot_sha256"], self.pin)
        self.assertTrue(result["run"]["incomplete"])
        r = result["receipt"]
        self.assertEqual(r["envelope_file_sha256"], digest((self.root / "requests/1.json").read_bytes()))
        self.assertEqual(r["receipt_sha256"], read_json(self.root / "requests/1.json")["sha256"])
        self.assertEqual(result["run"]["chain_tail_sha256"], r["receipt_sha256"])
        self.assertNotEqual(r["envelope_file_sha256"], r["receipt_sha256"])
        self.assertNotEqual(result["run"]["scope_plan_sha256"], result["run"]["capture_plan_sha256"])
        self.assertEqual(r["input_sha256"], digest(EXAMPLE.read_bytes()))
        self.assertEqual(r["projection_sha256"], digest((self.root / "projections/1.json").read_bytes()))
        self.assertEqual((r["input_objects"], r["stored_objects"]), (36, 65))
        self.assertEqual(result["original"]["status"], "matched_original")
        obj = result["object"]
        self.assertEqual((obj["number"], obj["projection_number"], obj["class"], obj["schema_parent"]),
                         (34, 34, "fvRsBd", "fvAEPg"))
        self.assertEqual(obj["source_position"], [24, 4, 1, 1])
        self.assertEqual(obj["present_fields"], ["rn", "tnFvBDName"])
        original = EXAMPLE.read_bytes()
        report = self.temp / "Worked receipt.html"
        self.assertEqual(self.read(*args, "--report", report), (rc, result, err))
        page = report.read_bytes()
        from relaymap.apic_projection_receipt_report import render_apic_projection_receipt

        self.assertEqual(page, render_apic_projection_receipt(result))
        self.assertIn(b"tnFvBDName", page)
        for material in (str(self.root), str(EXAMPLE), "<script", "/api/class/", "https://"):
            self.assertNotIn(material.encode(), page)
        if os.name == "posix":
            self.assertEqual(S_IMODE(report.stat().st_mode), 0o600)
        self.assertEqual(self.read(*args, "--report", report)[:2], (1, None))
        self.assertEqual(report.read_bytes(), page)
        forbidden = self.root / "should not enter the source.html"
        self.assertEqual(self.read(*args, "--report", forbidden)[:2], (1, None))
        self.assertFalse(forbidden.exists())
        self.assertEqual(_inventory(self.root), untouched)
        self.assertEqual(EXAMPLE.read_bytes(), original)

    def test_held_sources_are_distinct_and_unaccepted_receipt_never_checks_original(self):
        rc, stored, err = self.read("--object", 34)
        self.assertEqual((rc, err, stored["status"], stored["original"]["status"]),
                         (2, "", "projected_receipt_only", "not_supplied"))
        self.assertIsNotNone(stored["object"])
        absent = self.temp / "must not be opened.json"
        written = []

        def record_read(path, limit):
            written.append(path)
            return _read(path, limit)

        _read = entry.read_file
        with patch.object(entry, "read_file", side_effect=record_read):
            for receipt, reason in ((4, "receipt_rejected"), (5, "receipt_not_reached"), (6, "receipt_outside_plan")):
                with self.subTest(receipt=receipt):
                    rc, result, err = self.read("--input", absent, receipt=receipt, root=self.scoped,
                                                pin=self.scoped_pin)
                    self.assertEqual((rc, err, result["status"], result["reason"]), (2, "", "held", reason))
                    self.assertIsNone(result["object"])
                    self.assertEqual(result["original"]["status"], "not_compared")
                    if receipt != 4:
                        self.assertIsNone(result["receipt"])
        self.assertEqual(written, [self.scoped / "requests/4.json"])
        code, result, err = self.read("--input", absent, root=self.earlier, pin=self.earlier_pin)
        self.assertEqual((code, err, result["reason"]), (2, "", "requires_direct_offline_apic"))
        self.assertIsNone(result["receipt"])

    def test_empty_class_and_object_from_other_receipt_are_not_substituted(self):
        options = {"root": self.scoped, "pin": self.scoped_pin, "receipt": 2}
        source = self.prepared / "lldpAdjEp.json"
        rc, verdict, err = self.read("--input", source, **options)
        self.assertEqual((rc, err, verdict["status"]), (0, "", "bound_original_projection"))
        self.assertIsNone(verdict["object"])
        self.assertEqual(verdict["receipt"]["stored_objects"], 0)
        self.assertEqual(verdict["receipt"]["class_coverage"], [
            {"class": "lldpAdjEp", "objects": 0, "state": "verified_empty"},
        ])
        wrong, result, _ = self.read("--input", source, "--object", 1, **options)
        self.assertEqual((wrong, result["status"], result["reason"], result["object"]),
                         (2, "held", "object_outside_selected_receipt", None))
        self.assertNotEqual(result["receipt"]["receipt_sha256"], result["run"]["chain_tail_sha256"])

    def test_moved_original_wrong_pin_and_equal_size_changes_fail_closed(self):
        review = self.read("--input", EXAMPLE, "--object", 34)
        moved = self.temp / "A moved run"
        copytree(self.root, moved)
        original = self.temp / "Relocated input.json"
        copy2(EXAMPLE, original)
        out = self.temp / "review copy.html"
        self.assertEqual(review, self.read("--input", original, "--object", 34, "--report", out, root=moved))
        untouched = _inventory(moved)
        future = self.temp / "Must not write.html"
        wrong_pin = review[1]["receipt"]["projection_sha256"]
        self.assertEqual(self.read("--input", original, "--report", future, root=moved, pin=wrong_pin)[:2], (1, None))
        self.assertFalse(future.exists())
        body = original.read_bytes()
        self.assertIn(b"\n", body)
        original.write_bytes(body.replace(b"\n", b" ", 1))
        self.assertEqual(original.stat().st_size, len(body))
        self.assertEqual(self.read("--input", original, "--report", future, root=moved)[:2], (1, None))
        self.assertFalse(future.exists())
        self.assertEqual(_inventory(moved), untouched)

    def test_postverification_envelope_and_projection_changes_refuse_report(self):
        for slot in ("requests", "projections"):
            moved = self.temp / slot
            copytree(self.root, moved)
            out = self.temp / f"{slot}.html"

            def verified_then_change(root, *, expected):
                snapshot = verify(root, expected=expected)
                path = root / slot / "1.json"
                body = path.read_bytes()
                path.write_bytes(body[:-1] + b" ")
                return snapshot

            with self.subTest(slot=slot), patch.object(entry, "verify", side_effect=verified_then_change):
                self.assertEqual(self.read("--input", EXAMPLE, "--object", 34, "--report", out, root=moved)[:2], (1, None))
                self.assertFalse(out.exists())
