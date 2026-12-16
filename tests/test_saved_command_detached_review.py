"""Reopen a detached saved reply question without changing other review kinds."""

import base64
import hashlib
from importlib.resources import files
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from relaymap import evidence_review, saved_command_receipt, saved_command_receipt_entry
from relaymap.engine import Files, digest, encode, run, verify
from relaymap.evidence_panel import _project
from relaymap.inventory import Device, read_json
from relaymap.operation_sources import INDEX_SHA256
from relaymap.project_transfer import build_project_transfer, reopen_project_transfer, verify_project_transfer
from relaymap.saved_topology_entry import build_saved_topology
from relaymap.workspace import lab_assets
from tests.test_route_evidence import cli


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
LAB = EXAMPLES / "lab" / "before"


def _unchanged(root):
    return {p.relative_to(root).as_posix(): (p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes())
            for p in root.rglob("*") if p.is_file()}


class DetachedCommandReceiptTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = Path(cls.enterClassContext(TemporaryDirectory(prefix="Fictional saved reply review ")))
        cls.original = cls.home / "Reader Practice"
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("no network")))
        cls.enterClassContext(patch("subprocess.Popen", side_effect=AssertionError("no subprocess or device command")))
        rc, info, err = cli("saved-command-demo", "--out", cls.original)
        if (rc, err, info["parsed"], info["requested"]) != (0, "", 15, 15):
            raise AssertionError("shipped example must be verified without a session")
        cls.pin = info["sha256"]

    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory(prefix="Private detached review ")))
        self.review = self.work / "Questions Reviewed"
        self.request = self.work / "questions.json"
        self.fixture = read_json(EXAMPLES / "lab" / "saved-command-review.json")
        self.request.write_bytes(encode(self.fixture))

    def build(self, **kwargs):
        return evidence_review.build_saved_review(kwargs.pop("current", self.original), self.request, self.review,
                                                  expected_run=kwargs.pop("pin", self.pin), **kwargs)

    def test_installed_lab_staging_admits_only_the_exact_detached_example(self):
        import sys

        fixture = EXAMPLES / "lab" / "saved-command-review.json"
        body = fixture.read_bytes()
        pin = base64.urlsafe_b64encode(hashlib.sha256(body).digest()).decode().rstrip("=")

        def entry(name):
            return SimpleNamespace(hash=SimpleNamespace(mode="sha256", value=pin), size=len(body),
                                   as_posix=lambda: name, locate=lambda: fixture)

        expected = "saved-command-review.json"
        inventory = [entry("relaymap_lab/" + expected), entry("relaymap_lab/saved-command-review-extra.json")]
        with (patch.object(sys, "_MEIPASS", str(self.work / "no source tree"), create=True),
              patch("relaymap.workspace.files", return_value=inventory),
              lab_assets() as staged):
            self.assertEqual([f.name for f in staged.iterdir()], [expected])
            self.assertEqual((staged / expected).read_bytes(), body)

    def test_shipped_mixed_cards_bind_roles_without_exposing_row_values(self):
        known, table_only, held = self.fixture["questions"]
        self.fixture["questions"].extend((
            {"kind": "facts", "id": "existing-kind", "device": "core-01", "table": "components", "limit": 1},
            {**held, "id": "unsupported-scope", "device": "metro-01", "dataset": "routes.red"},
            {**held, "id": "private-selector", "dataset": "routes.192.0.2.19"},
            {**known, "id": "not-in-inventory", "device": "Floor-01"},
            {**known, "id": "past-last-row", "native_row": 3},
        ))
        self.request.write_bytes(encode(self.fixture))
        before = _unchanged(self.original)
        rc, summary, err = cli("evidence-review", "create", self.original, self.request,
                               "--expected", self.pin, "--out", self.review)
        self.assertEqual((rc, err, summary["expected_run_checked"]), (2, "", True))
        doc = read_json(self.review / "review.json")
        self.assertEqual(doc["schema"], 2)
        self.assertEqual(doc["run"]["sha256"], self.pin)
        self.assertEqual(doc["baseline"], None)
        cards = {x["request"]["id"]: x for x in doc["questions"]}
        self.assertEqual(list(cards), [x["id"] for x in self.fixture["questions"]])
        visit = cards["arp-row-2"]
        self.assertEqual(visit["qualification"], "recorded")
        answer = visit["evidence"]
        origin = answer["saved_result"]
        reader = answer["installed_reader"]
        self.assertEqual(answer["snapshot_sha256"], self.pin)
        self.assertEqual((origin["device_index"], origin["result_number"]), (0, 3))
        self.assertEqual(origin["raw_sha256"], digest((self.original / "raw/0-arp.bin").read_bytes()))
        self.assertEqual((reader["catalog_command"], reader["source_index_sha256"]), ("show ip arp", INDEX_SHA256))
        self.assertNotIn("installed_relaymap_version", reader)
        for item in reader["configured_templates"]:
            self.assertEqual(item["sha256"], digest((files("ntc_templates") / "templates" / item["name"]).read_bytes()))
        opts = answer["native_table"]
        self.assertEqual((opts["row_count"], opts["row_number"], opts["recorded_nonempty_fields"]),
                         (2, 2, ["protocol", "ip_address", "age", "mac_address", "type", "interface"]))
        whole = cards[table_only["id"]]["evidence"]["native_table"]
        self.assertEqual((whole["row_count"], whole["row_number"], whole["recorded_nonempty_fields"]), (2, None, None))
        self.assertEqual(cards[held["id"]]["evidence"]["reason"], "dataset_not_selected")
        self.assertIsNone(cards[held["id"]]["evidence"]["installed_reader"]["catalog_command"])
        self.assertEqual(cards["unsupported-scope"]["evidence"]["reason"], "dataset_not_indexed_fixed")
        self.assertEqual(cards["private-selector"]["request"]["dataset"], "routes.192.0.2.19")
        self.assertEqual(cards["private-selector"]["evidence"]["reason"], "dataset_not_indexed_fixed")
        self.assertEqual(cards["private-selector"]["evidence"]["selection"]["dataset"], "routes.192.0.2.19")
        self.assertEqual(cards["not-in-inventory"]["evidence"]["evidence_gaps"], ["unknown_inventory_device"])
        self.assertEqual(cards["past-last-row"]["evidence"]["reason"], "native_row_out_of_range")
        self.assertIsNone(cards["past-last-row"]["evidence"]["native_table"]["row_number"])
        report = (self.review / "index.html").read_text(encoding="utf-8")
        for display in (report, _project(cards["private-selector"]).detail):
            self.assertNotIn("192.0.2.19", display)
            self.assertIn("Address-like dataset label withheld", display)
        native = _project(visit).detail
        for display in (report, native):
            self.assertIn("One-based saved result position 3", display)
            self.assertIn("Selected one-based native row 2; not a raw reply line.", display)
            self.assertIn("Nonempty native field name: ip_address", display)
            self.assertNotIn("0200.0000.0011", display)
            self.assertNotIn("192.0.2.11", display)
            self.assertNotIn("0-arp.bin", display)
            self.assertNotIn("row ?", display)
            self.assertNotIn(str(self.original), display)
        for needle in ("Selected one-based native row", "Nonempty native field name:"):
            self.assertNotIn(needle, _project(cards[table_only["id"]]).detail)
        atlas = build_saved_topology(self.review, self.original, expected_review=summary["review_sha256"],
                                     expected=self.pin)
        self.assertEqual(atlas["counts"]["drawable_edges"], 0)
        self.assertTrue(all(x["status"] == "not_selected" for x in atlas["selected_questions"]))
        self.assertEqual(_unchanged(self.original), before)

    def test_pinned_create_and_reopen_require_external_anchors_and_never_rewrite(self):
        before = _unchanged(self.original)
        for pin in (None, "F" * 64, "0" * 64):
            with self.subTest(pin=pin), self.assertRaises(ValueError):
                self.build(pin=pin)
            self.assertFalse(self.review.exists())
        summary = self.build()
        saved = _unchanged(self.review)
        for opts in ({}, {"expected_review": "0" * 64}, {"expected_run": "0" * 64}):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                evidence_review.verify_saved_review(self.review, self.original, **opts)
        for opts in ({"expected_review": summary["review_sha256"]}, {"expected_run": self.pin}):
            result = evidence_review.verify_saved_review(self.review, self.original, **opts)
            self.assertEqual((result["integrity"], result["counts"], result["review_sha256"],
                              result["report_sha256"]),
                             ("verified", {"recorded": 2, "needs_review": 1}, summary["review_sha256"],
                              summary["report_sha256"]))
        self.assertEqual(saved, _unchanged(self.review))
        self.assertEqual(before, _unchanged(self.original))
        wrong = read_json(self.review / "review.json")
        wrong["schema"] = 1
        (self.review / "review.json").write_bytes(encode(wrong))
        with self.assertRaisesRegex(ValueError, "schema-2"):
            evidence_review.verify_saved_review(self.review, self.original, expected_review=digest(encode(wrong)))

    def test_single_replay_memo_and_release_number_independence(self):
        q = self.fixture["questions"][0]
        self.fixture["questions"] = [q, {**q, "id": "separate-question-same-selector"}]
        self.request.write_bytes(encode(self.fixture))
        raw_reads = []

        def record_read(path, limit):
            raw_reads.append(path.relative_to(self.original).as_posix())
            return _read(path, limit)

        _read = saved_command_receipt_entry.read_file
        with (patch.object(evidence_review, "verify", wraps=verify) as replay,
              patch.object(saved_command_receipt_entry, "read_file", side_effect=record_read)):
            summary = self.build()
        self.assertEqual(replay.call_count, 1)
        self.assertEqual(raw_reads, ["raw/0-arp.bin"])
        cards = read_json(self.review / "review.json")["questions"]
        self.assertNotEqual(cards[0]["request"]["id"], cards[1]["request"]["id"])
        self.assertEqual(cards[0]["evidence"], cards[1]["evidence"])
        with patch.object(saved_command_receipt, "__version__", "99.7.3"):
            check = evidence_review.verify_saved_review(self.review, self.original,
                                                        expected_review=summary["review_sha256"])
        self.assertEqual(check["review_sha256"], summary["review_sha256"])
        with patch.object(saved_command_receipt.operation_sources, "catalog", side_effect=ValueError("changed")):
            with self.assertRaisesRegex(ValueError, "differs from verified inputs"):
                evidence_review.verify_saved_review(self.review, self.original, expected_run=self.pin)

    def test_postverify_source_change_stops_before_export(self):
        copied = self.work / "Disposable copy"
        copytree(self.original, copied)

        def replay_then_change(folder, *, expected):
            value = verify(folder, expected=expected)
            raw = folder / "raw/0-arp.bin"
            body = raw.read_bytes()
            raw.write_bytes(bytes([body[0] ^ 1]) + body[1:])
            return value

        with patch.object(evidence_review, "verify", side_effect=replay_then_change):
            with self.assertRaisesRegex(ValueError, "selected saved response changed after verification"):
                self.build(current=copied)
        self.assertFalse(self.review.exists())

    def test_transfer_with_independent_pins_then_remove_old_paths_and_reverify(self):
        source = self.work / "Original copied input"
        copytree(self.original, source)
        summary = self.build(current=source)
        source_start = _unchanged(source)
        review_start = _unchanged(self.review)
        archive = self.work / "Receipt project.zip"
        outcome = build_project_transfer(self.review, source, archive, expected_review=summary["review_sha256"],
                                         expected_current=self.pin)
        self.assertEqual(outcome["counts"], {"recorded": 2, "needs_review": 1})
        self.assertEqual(source_start, _unchanged(source))
        self.assertEqual(review_start, _unchanged(self.review))
        source.rename(self.work / "old source no longer at original location")
        self.review.rename(self.work / "old review no longer at original location")
        target = self.work / "New unsealed output"
        with self.assertRaises(ValueError):
            reopen_project_transfer(archive, target, expected_archive="0" * 64)
        self.assertFalse(target.exists())
        verified = reopen_project_transfer(archive, target, expected_archive=outcome["archive_sha256"])
        self.assertEqual(verified["index_sha256"], outcome["index_sha256"])
        for key, (_, _, data) in review_start.items():
            self.assertEqual((target / "review" / key).read_bytes(), data)
        moved = target.rename(self.work / "Moved verified output")
        baseline = _unchanged(moved)
        self.assertEqual(verify_project_transfer(moved, expected_index=outcome["index_sha256"])["counts"],
                         outcome["counts"])
        self.assertEqual(baseline, _unchanged(moved))
        path = moved / "review" / "request.json"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaises(ValueError):
            verify_project_transfer(moved, expected_index=outcome["index_sha256"])

    def test_retained_failed_missing_and_skipped_never_gain_native_fields(self):
        names = ("floor-01", "core-01")
        devices = (Device(names[0], "192.0.2.11", "cisco_ios", ("version", "arp")),
                   Device(names[1], "192.0.2.1", "cisco_nxos", ("ports",)))
        base, fresh = (self.work / "base", self.work / "fresh")
        prior = digest(encode(run(devices, Files(LAB), base)))
        this = digest(encode(run(devices, Files(LAB), fresh, refresh=base, selected=[names[1]], expected=prior)))
        req = {"schema": 1, "questions": [self.fixture["questions"][0]]}
        self.request.write_bytes(encode(req))
        self.build(current=fresh, pin=this, before=base, expected_before=prior)
        card = read_json(self.review / "review.json")["questions"][0]
        self.assertEqual(card["evidence"]["reason"], "earlier_or_recovered")
        self.assertIsNone(card["evidence"]["native_table"])
        self.assertEqual(card["evidence"]["origin"]["snapshot_sha256"], prior)

        responses = self.work / "responses"
        files_dir = responses / "demo-io"
        files_dir.mkdir(parents=True)
        (files_dir / "version.txt").write_bytes((LAB / "core-01/version.txt").read_bytes())
        (files_dir / "mac.txt").write_bytes(b"% Invalid input detected\n")
        captures = (
            (Device("demo-io", "192.0.2.33", "cisco_ios", ("arp", "mac")), ("body_not_recorded", "body_not_accepted")),
            (Device("demo-io", "192.0.2.33", "cisco_ios", ("version", "arp", "mac"), confirm_platform=True),
             ("required_version_decision_not_accepted", "required_version_decision_not_accepted")),
        )
        for index, (device, reasons) in enumerate(captures):
            sealed = self.work / f"sealed-{index}"
            pin = digest(encode(run([device], Files(responses), sealed)))
            self.review = self.work / f"review-{index}"
            req["questions"] = [{"id": k, "kind": "command_receipt", "device": "demo-io", "dataset": k}
                                for k in ("arp", "mac")]
            self.request.write_bytes(encode(req))
            self.build(current=sealed, pin=pin)
            cards = read_json(self.review / "review.json")["questions"]
            self.assertEqual(tuple(x["evidence"]["reason"] for x in cards), reasons)
            self.assertTrue(all(x["evidence"]["native_table"] is None for x in cards))
            if index == 1:
                self.assertTrue(all(x["evidence"]["saved_result"]["status"] == "skipped" for x in cards))
