"""Operator entry point for generic saved-run review and integrity limits."""

from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import unittest
from unittest.mock import patch

from relaymap.engine import Files, digest, encode, run
from relaymap.inventory import inventory, read_json

from tests.test_route_evidence import cli, LAB


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.scripts = []
        self.ids = []

    def handle_starttag(self, tag, attributes):
        self.links.extend(v for k, v in attributes if k in {"href", "src"})
        self.ids.extend(v for k, v in attributes if k == "id")
        if tag == "script":
            self.scripts.append(tag)


class ReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        td = TemporaryDirectory()
        cls.addClassCleanup(td.cleanup)
        cls.root = Path(td.name)
        cls.before, cls.after = cls.root / "Before capture", cls.root / "After capture"
        cls.request = LAB / "evidence-review.json"
        fleet = inventory(read_json(LAB / "inventory.json"))
        with patch("socket.socket", side_effect=AssertionError("offline review cannot connect")):
            cls.before_digest = digest(encode(run(fleet, Files(LAB / "before"), cls.before)))
            cls.after_digest = digest(encode(run(fleet, Files(LAB / "after"), cls.after)))

    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline review cannot connect")))

    def create(self, current, req, out, *extras):
        return cli("evidence-review", "create", current, req, "--out", out, *extras)

    def verify(self, folder, current, *extras):
        return cli("evidence-review", "verify", folder, current, *extras)

    def test_real_example_selects_six_independent_questions_and_relocates(self):
        folder = self.root / "Project output"
        code, made, err = self.create(
            self.after, self.request, folder, "--before", self.before, "--expected", self.after_digest,
            "--before-expected", self.before_digest,
        )
        self.assertEqual((code, err), (2, ""))
        self.assertEqual(made["integrity"], "verified")
        self.assertEqual(made["counts"], {"recorded": 3, "needs_review": 3})
        self.assertTrue(made["expected_run_checked"])
        self.assertTrue(made["expected_baseline_checked"])
        self.assertEqual((folder / "request.json").read_bytes(), self.request.read_bytes())
        self.assertEqual({p.name for p in folder.iterdir()}, {"index.html", "review.json", "request.json"})
        payload = read_json(folder / "review.json")
        self.assertEqual(payload["run"]["sha256"], self.after_digest)
        self.assertEqual(payload["baseline"]["sha256"], self.before_digest)
        statuses = [q["qualification"] for q in payload["questions"]]
        self.assertEqual(statuses, ["recorded", "recorded", "needs_review", "needs_review", "recorded", "needs_review"])
        (facts, direct, route, pair, endpoint, change) = [q["evidence"] for q in payload["questions"]]
        self.assertEqual(facts["rows"][0]["receipt"]["basis"], "current")
        self.assertEqual(direct["status"], "recorded_adjacency")
        self.assertIn("no_captured_match", route["evidence_gaps"])
        self.assertEqual(pair["return"]["pair_status"], "inconclusive")
        self.assertEqual(endpoint["candidate"]["port"], "Gi1/0/24")
        self.assertIn("partial_comparison", change["evidence_gaps"])
        parser = _Links()
        parser.feed((folder / "index.html").read_text(encoding="utf-8"))
        self.assertEqual(set(parser.links), {"#main", "review.json", "request.json"})
        self.assertFalse(parser.scripts)
        self.assertEqual(len(parser.ids), len(set(parser.ids)))
        html = (folder / "index.html").read_text(encoding="utf-8")
        for shown in ("prefix length not recorded", "192.0.2.11", "Vlan10", "Gi1/0/24",
                      "2 coverage lost", "Receipts for separate-return", "Next recheck"):
            self.assertIn(shown, html)
        self.assertEqual(payload["schema"], 2)

        moved = folder.with_name("Moved saved project")
        folder.rename(moved)
        args = ("--before", self.before, "--expected-review", made["review_sha256"])
        before = {p.name: p.read_bytes() for p in moved.iterdir()}
        code, opened, err = self.verify(moved, self.after, *args)
        self.assertEqual((code, err), (2, ""))
        self.assertTrue(opened["expected_review_checked"])
        self.assertFalse(opened["expected_run_checked"])  # local recorded pin only
        self.assertEqual(opened["review_sha256"], made["review_sha256"])
        self.assertEqual(before, {p.name: p.read_bytes() for p in moved.iterdir()})
        code, result, err = self.verify(moved, self.before, *args)
        self.assertEqual((code, result), (1, None))
        self.assertIn("snapshot digest mismatch", err)

    def test_standalone_fact_receipt_is_same_child_view_as_the_review(self):
        code, result, err = cli("inventory", self.before, "--table", "addresses", "--device", "floor-01",
                                "--evidence", "--limit", 1, "--expected", self.before_digest)
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(result["expected_digest_checked"])
        self.assertEqual(result["status"], "qualified")
        item, = result["rows"]
        self.assertEqual(item["receipt"]["dataset"], "interfaces")
        self.assertEqual(item["receipt"]["row"], 1)
        self.assertEqual(item["receipt"]["binding"], "bound")
        code, results, _ = cli("inventory", self.before, "--table", "addresses")
        self.assertEqual(code, 0)
        self.assertIn(item["value"], results["addresses"])
        code, result, _ = cli("inventory", self.before, "--table", "devices", "--device", "floor-01", "--evidence")
        self.assertEqual((code, result), (1, None))

    def test_held_missing_inputs_do_not_veto_other_questions(self):
        request = self.root / "bounded-controls.json"
        questions = [
            {"id": "unknown-device", "kind": "facts", "device": "not-listed", "table": "addresses"},
            {"id": "changes", "kind": "changes"},
            {"id": "known-adjacency", "kind": "adjacency", "source": "core-01", "target": "floor-02"},
        ]
        request.write_bytes(encode({"schema": 1, "questions": questions}))
        results = self.root / "bounded-controls-review"
        code, made, err = self.create(self.before, request, results)
        self.assertEqual((code, err), (2, ""))
        self.assertEqual(made["counts"], {"recorded": 1, "needs_review": 2})
        first, second, third = read_json(results / "review.json")["questions"]
        self.assertEqual(first["evidence"]["evidence_gaps"], ["unknown_inventory_device"])
        self.assertEqual(second["evidence"]["evidence_gaps"], ["baseline_not_supplied"])
        self.assertEqual(third["evidence"]["status"], "recorded_adjacency")
        # A bounded representation may never retain the optimistic status.
        original = {"status": "recorded_adjacency", "large": "x" * (1 << 20)}
        with patch("relaymap.evidence_review.explain_neighbor_evidence", return_value=original):
            code, made, err = self.create(self.before, request, self.root / "bound")
        self.assertEqual((code, err), (2, ""))
        self.assertEqual(made["counts"], {"recorded": 0, "needs_review": 3})
        evidence = read_json(self.root / "bound" / "review.json")["questions"][-1]["evidence"]
        self.assertEqual(evidence["evidence_gaps"], ["review_projection_limit"])
        self.assertNotIn("large", evidence)

    def test_earlier_review_layout_is_verified_without_upgrading_it(self):
        from relaymap.evidence_review import _build, _bound_review

        request = encode({"schema": 1, "questions": [
            {"id": "old", "kind": "adjacency", "source": "core-01", "target": "floor-02"}]})
        old = self.root / "Earlier review"
        old.mkdir()
        doc = _build(self.before, request, None, expected=self.before_digest, before_expected=None, schema=1)
        raw, html = _bound_review(doc)
        (old / "request.json").write_bytes(request)
        (old / "review.json").write_bytes(raw)
        (old / "index.html").write_bytes(html)
        self.assertIn(b"Open receipt examples", html)
        code, info, err = self.verify(old, self.before, "--expected-review", digest(raw))
        self.assertEqual((code, err, info["integrity"]), (0, "", "verified"))
        self.assertEqual((old / "review.json").read_bytes(), raw)
        self.assertEqual((old / "index.html").read_bytes(), html)

    def test_exact_repeats_share_work_but_distinct_scope_and_hop_budget_do_not(self):
        from relaymap.route_evidence import explain_route_evidence

        base = {"kind": "rib", "device": "border-01", "destination": "198.51.100.55", "vrf": "default"}
        requests = [
            {**base, "id": "first"}, {**base, "id": "same"},
            {**base, "id": "different-limit", "max_hops": 1},
            {**base, "id": "different-scope", "vrf": "BLUE"},
        ]
        path = self.root / "duplicate-rib-questions"
        path.write_bytes(encode({"schema": 1, "questions": requests}))
        folder = self.root / "explicit-duplicate"
        with patch("relaymap.evidence_review.explain_route_evidence", wraps=explain_route_evidence) as trace:
            code, result, _ = self.create(self.before, path, folder)
            self.assertEqual(code, 2)
            self.assertEqual(trace.call_count, 3)
            # The next verification uses freshly verified saved evidence,
            # not a cache from the earlier command.
            self.assertEqual(self.verify(folder, self.before)[0], 2)
            self.assertEqual(trace.call_count, 6)
        items = read_json(folder / "review.json")["questions"]
        self.assertEqual(items[0]["evidence"], items[1]["evidence"])
        self.assertEqual([x["qualification"] for x in items], ["recorded", "recorded", "needs_review", "needs_review"])

    def test_invalid_question_and_output_path_do_not_write(self):
        output = self.root / "blocked output"
        for bad in (
            b'{"schema":1,"schema":1,"questions":[{"id":"c","kind":"changes"}]}',
            b'{"schema":1,"questions":[{"id":"c","kind":"changes","url":"https://example.test"}]}',
        ):
            path = self.root / "broken questions"
            path.write_bytes(bad)
            code, result, _ = self.create(self.before, path, output)
            self.assertEqual((code, result), (1, None))
            self.assertFalse(output.exists())
        nested = self.before / "should-not-exist"
        code, result, err = self.create(self.before, self.request, nested)
        self.assertEqual((code, result), (1, None))
        self.assertIn("outside the original snapshots", err)
        self.assertFalse(nested.exists())

    def test_linked_output_is_refused_before_checking_file_identity(self):
        real = self.root / "Separate output"
        real.mkdir()
        alias = self.root / "Linked output"
        try:
            alias.symlink_to(real, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("local symlinks unavailable")
        with patch.object(Path, "samefile", side_effect=AssertionError("unsafe path must not reach alias tests")):
            code, result, error = self.create(self.before, self.request, alias / "not-created")
        self.assertEqual((code, result), (1, None))
        self.assertIn("unsafe_local_folder", error)
        self.assertFalse((real / "not-created").exists())

    def test_changed_question_review_report_and_source_rejected(self):
        request = self.root / "one-question.json"
        request.write_bytes(encode({"schema": 1, "questions": [
            {"id": "b", "kind": "adjacency", "source": "core-01", "target": "floor-02"}]}))
        run_copy = self.root / "Editable capture copy"
        shutil.copytree(self.before, run_copy)
        folder = self.root / "Editable detached review"
        code, info, err = self.create(run_copy, request, folder)
        self.assertEqual((code, err), (0, ""))
        args = ("--expected-review", info["review_sha256"])
        for target, expected_message in ((folder / "request.json", "saved question file changed"),
                                         (folder / "review.json", "saved review digest mismatch"),
                                         (folder / "index.html", "saved review differs from verified inputs"),
                                         (run_copy / "raw" / "0-arp.bin", "response digest mismatch")):
            with self.subTest(file=target.name):
                data = target.read_bytes()
                target.write_bytes(bytes([data[0] ^ 1]) + data[1:])
                code, result, err = self.verify(folder, run_copy, *args)
                self.assertEqual((code, result), (1, None))
                self.assertIn(expected_message, err)
                target.write_bytes(data)
        original = (folder / "review.json").read_bytes()
        forged = read_json(folder / "review.json")
        forged["baseline"] = "not a receipt"
        (folder / "review.json").write_bytes(encode(forged))
        code, result, err = self.verify(folder, run_copy)
        self.assertEqual((code, result), (1, None))
        self.assertIn("invalid saved baseline", err)
        (folder / "review.json").write_bytes(original)
        self.assertEqual(self.verify(folder, run_copy, *args)[0], 0)
