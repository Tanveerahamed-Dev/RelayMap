"""Round-trip only a bounded, pinned local saved evidence project."""

from hashlib import sha256
from pathlib import Path
from shutil import copytree
from stat import S_IMODE
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile
import os

from relaymap import project_transfer as transfer
from relaymap.engine import Files, digest, encode, run
from relaymap.evidence_review import build_saved_review
from relaymap.inventory import Device, inventory, read_json
from tests.test_pages import macs
from tests.test_route_evidence import LAB, cli


def _tree(root):
    return {f.relative_to(root).as_posix(): (f.stat().st_mtime_ns, f.read_bytes()) if f.is_file() else None
            for f in root.rglob("*")}


class ProjectTransferTests(TestCase):
    @classmethod
    def setUpClass(cls):
        temp = TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.reference = Path(temp.name)
        cls.before, cls.after = cls.reference/"first", cls.reference/"second"
        fleet = inventory(read_json(LAB/"inventory.json"))
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            cls.prior = digest(encode(run(fleet, Files(LAB/"before"), cls.before)))
            cls.now = digest(encode(run(fleet, Files(LAB/"after"), cls.after)))
            cls.review = cls.reference/"review"
            cls.receipt = build_saved_review(cls.after, LAB/"evidence-review.json", cls.review, before=cls.before,
                                             expected_run=cls.now, expected_before=cls.prior)

    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("offline transfer starts no subprocess")))
        self.temp = Path(self.enterContext(TemporaryDirectory()))
        self.archive = self.temp/"selected evidence.zip"

    def export(self, output=None, *, review=None, current=None, baseline=None, **more):
        return cli("project-transfer", "export", review or self.review, current or self.after,
                   "--expected-review", more.get("expected_review", self.receipt["review_sha256"]),
                   "--expected-current", more.get("expected_current", self.now),
                   "--baseline", baseline or self.before,
                   "--expected-baseline", more.get("expected_baseline", self.prior),
                   "--out", output or self.archive)

    def test_exact_source_digests_and_empty_folders_survive_fresh_moved_replay(self):
        before, after, review = (self.temp/name for name in ("before sources", "after sources", "detached review"))
        for source, target in ((self.before, before), (self.after, after), (self.review, review)):
            copytree(source, target)
        (after/"local-private-not-part-of-project.txt").write_text("unrelated private content", encoding="utf-8")
        (after/"raw"/"87-version.bin").write_bytes(b"not a selected result")
        (review/"operator-notes.txt").write_bytes(b"not a saved review artifact")
        start = [_tree(p) for p in (before, after, review)]
        rc, out, err = self.export(review=review, current=after, baseline=before)
        self.assertEqual((rc, err, out["integrity"]), (0, "", "verified"))
        self.assertEqual(out["counts"], {"recorded": 3, "needs_review": 3})
        self.assertEqual(out["anchors"], {"review": self.receipt["review_sha256"],
                                          "current": self.now, "baseline": self.prior})
        self.assertEqual(out["archive_sha256"], sha256(self.archive.read_bytes()).hexdigest())
        with ZipFile(self.archive) as archive:
            entries = archive.namelist()
            self.assertEqual(entries[0], "project.json")
            self.assertIn("baseline/tables/", entries)
            self.assertIn("current/tables/", entries)
            self.assertFalse(any(x in "\n".join(entries) for x in ("private", "notes", "87-version")))
        if os.name == "posix":
            self.assertEqual(S_IMODE(self.archive.stat().st_mode), 0o600)
        rc, again, _ = self.export(self.temp/"second transfer.zip", review=review, current=after, baseline=before)
        self.assertEqual((rc, again), (0, out))
        self.assertEqual(start, [_tree(p) for p in (before, after, review)])
        target = self.temp/"new evidence"
        rc, received, err = cli("project-transfer", "reopen", self.archive,
                                "--expected-archive", out["archive_sha256"], "--out", target)
        self.assertEqual((rc, err, received["counts"]), (0, "", out["counts"]))
        self.assertEqual(received["index_sha256"], out["index_sha256"])
        self.assertEqual((target/"review/index.html").read_bytes(), (review/"index.html").read_bytes())
        self.assertEqual(list((target/"current/tables").iterdir()), [])
        target.rename(self.temp/"Moved evidence with spaces")
        moved = self.temp/"Moved evidence with spaces"
        saved = _tree(moved)
        rc, reopened, err = cli("project-transfer", "verify", moved, "--expected-index", out["index_sha256"])
        self.assertEqual((rc, err, reopened["counts"]), (0, "", out["counts"]))
        self.assertEqual(saved, _tree(moved))
        self.assertEqual(reopened["report"], str(moved/"review/index.html"))

    def test_external_pins_and_no_overwrite_are_required(self):
        for pin in ("expected_review", "expected_current", "expected_baseline"):
            rc, value, err = self.export(**{pin: "0"*64})
            self.assertEqual((rc, value), (1, None), err)
            self.assertFalse(self.archive.exists())
        rc, verdict, err = self.export()
        self.assertEqual(rc, 0, err)
        first = self.archive.read_bytes()
        self.assertEqual(self.export()[0], 1)
        self.assertEqual(first, self.archive.read_bytes())
        target = self.temp/"new"
        rc, value, err = cli("project-transfer", "reopen", self.archive,
                             "--expected-archive", "0"*64, "--out", target)
        self.assertEqual((rc, value), (1, None))
        self.assertIn("archive digest mismatch", err)
        self.assertFalse(target.exists())
        target.mkdir()
        self.assertEqual(cli("project-transfer", "reopen", self.archive,
                             "--expected-archive", verdict["archive_sha256"], "--out", target)[0], 1)
        self.assertEqual(list(target.iterdir()), [])
        wrong_dest = self.review/"should-not-appear.zip"
        self.assertEqual(self.export(wrong_dest)[0], 1)
        self.assertFalse(wrong_dest.exists())

    def test_reopen_also_accepts_an_independent_creation_index_before_extracting(self):
        rc, original, err = self.export()
        self.assertEqual((rc, err), (0, ""))
        changed_request = read_json(LAB/"evidence-review.json")
        office = next(row for row in changed_request["questions"] if row["id"] == "saved-office-route")
        self.assertEqual(office["destination"], "198.51.100.55")
        office["destination"] = "198.51.100.56"
        request, review = self.temp/"different question.json", self.temp/"different saved review"
        request.write_bytes(encode(changed_request))
        alternate = build_saved_review(self.after, request, review, before=self.before,
                                       expected_run=self.now, expected_before=self.prior)
        alternate_zip = self.temp/"same counts different project.zip"
        rc, exported, err = self.export(alternate_zip, review=review, expected_review=alternate["review_sha256"])
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(original["counts"], exported["counts"])
        self.assertNotEqual(original["index_sha256"], exported["index_sha256"])
        self.assertEqual({k: v for k, v in original["anchors"].items() if k != "review"},
                         {k: v for k, v in exported["anchors"].items() if k != "review"})
        wrong, correct = self.temp/"no project expected", self.temp/"exact project expected"
        op = ("project-transfer", "reopen", alternate_zip, "--expected-archive", exported["archive_sha256"])
        with patch.object(transfer, "_extract", side_effect=AssertionError("wrong project must not extract")):
            rc, result, problem = cli(*op, "--out", wrong, "--expected-index", original["index_sha256"])
        self.assertEqual((rc, result), (1, None))
        self.assertIn("archived project index differs from its expected SHA-256", problem)
        self.assertFalse(wrong.exists())
        with patch.object(transfer, "_opened_archive", side_effect=AssertionError("bad syntax must not read ZIP")):
            for args in (("--expected-index", "bad"),
                         ("--expected-index", original["index_sha256"], "--expected-index", exported["index_sha256"])):
                with self.subTest(args=args):
                    rc, result, _ = cli(*op, "--out", wrong, *args)
                    self.assertEqual((rc, result), (1, None))
        self.assertFalse(wrong.exists())
        rc, result, err = cli(*op, "--out", correct, "--expected-index", exported["index_sha256"])
        self.assertEqual((rc, err, result["index_sha256"], result["counts"]),
                         (0, "", exported["index_sha256"], exported["counts"]))
        self.assertEqual(cli("project-transfer", "verify", correct, "--expected-index", exported["index_sha256"])[0], 0)

    def test_detached_verification_refuses_any_extra_missing_or_changed_input(self):
        code, info, err = self.export()
        self.assertEqual(code, 0, err)
        target = self.temp/"closed project"
        opened = transfer.reopen_project_transfer(self.archive, target, expected_archive=info["archive_sha256"])
        def check():
            return cli("project-transfer", "verify", target, "--expected-index", opened["index_sha256"])
        self.assertEqual(check()[0], 0)
        self.assertEqual(cli("project-transfer", "verify", target, "--expected-index", "0"*64)[0], 1)
        tables = target/"current"/"tables"
        tables.rmdir()
        self.assertIn("missing a required file or folder", check()[2])
        tables.mkdir()
        extra = tables/"unlisted.json"
        extra.write_bytes(b"{}")
        self.assertIn("unlisted file or folder", check()[2])
        extra.unlink()
        original = next((target/"current/raw").glob("*.bin"))
        content = original.read_bytes()
        original.write_bytes(bytes([content[0]^1])+content[1:])
        self.assertIn("differs from its file receipt", check()[2])
        original.write_bytes(content)
        self.assertEqual(check()[0], 0)

    def test_no_baseline_preserves_real_native_page_members(self):
        inputs = self.temp/"synthetic input"
        (inputs/"edge").mkdir(parents=True)
        (inputs/"edge/mac.txt").write_bytes(macs(1031))
        snap = self.temp/"original pages"
        current = digest(encode(run([Device("edge", "192.0.2.4", "cisco_ios", ("mac",))], Files(inputs), snap)))
        request = self.temp/"questions.json"
        request.write_bytes(encode({"schema": 1, "questions": [{
            "kind": "endpoint", "id": "missing-arp", "device": "edge",
            "address": "192.0.2.77", "vlan": 20,
        }]}))
        review = self.temp/"requested"
        rendered = build_saved_review(snap, request, review, expected_run=current)
        self.assertEqual(rendered["counts"], {"recorded": 0, "needs_review": 1})
        opened = transfer.build_project_transfer(review, snap, self.archive, expected_current=current,
                                                  expected_review=rendered["review_sha256"])
        self.assertIsNone(opened["anchors"]["baseline"])
        target = self.temp/"copied pages"
        transfer.reopen_project_transfer(self.archive, target, expected_archive=opened["archive_sha256"])
        receipts = tuple(sorted((snap/"tables").glob("*.json.gz")))
        self.assertEqual(len(receipts), 2)
        for file in receipts:
            self.assertEqual(file.read_bytes(), (target/"current/tables"/file.name).read_bytes())
        self.assertFalse((target/"baseline").exists())
        self.assertEqual(transfer.verify_project_transfer(target, expected_index=opened["index_sha256"])["counts"],
                         {"recorded": 0, "needs_review": 1})

    def test_failed_final_copy_keeps_originals_and_never_writes_index(self):
        code, out, err = self.export()
        self.assertEqual(code, 0, err)
        target = self.temp/"interrupted output"
        sealed = self.archive.read_bytes()
        original_writer = transfer._write
        def fail_inside_destination(path, data):
            if path.is_relative_to(target):
                raise OSError("simulated local write failure")
            original_writer(path, data)
        with patch("relaymap.project_transfer._write", side_effect=fail_inside_destination):
            with self.assertRaises(OSError):
                transfer.reopen_project_transfer(self.archive, target, expected_archive=out["archive_sha256"])
        self.assertTrue(target.is_dir())
        self.assertFalse((target/"project.json").exists())
        self.assertEqual(self.archive.read_bytes(), sealed)
        self.assertEqual(cli("project-transfer", "verify", target, "--expected-index", out["index_sha256"])[0], 1)

    def test_desktop_shortcut_does_not_start_while_collection_is_busy(self):
        from types import SimpleNamespace
        from relaymap.desktop import Desktop
        root = object()
        view = SimpleNamespace(busy=False, root=root)
        with patch("relaymap.project_transfer_panel.open_project_transfer") as open_panel:
            Desktop.open_project_transfer(view)
            open_panel.assert_called_once_with(root)
            view.busy = True
            Desktop.open_project_transfer(view)
            open_panel.assert_called_once_with(root)
