"""Saved comparisons must not count older completed continuation transactions."""

import io
import json
import shutil
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from relaymap.cli import main
from relaymap.engine import Files, digest, encode, run, verify
from relaymap.inventory import inventory

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
SELECTORS = {"devices": [
    {"name": "core-01", "host": "192.0.2.1", "platform": "cisco_nxos",
     "datasets": ["bgp", "mac"]},
    {"name": "floor-01", "host": "192.0.2.11", "platform": "cisco_ios",
     "datasets": ["interfaces"]},
]}


def cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main([str(x) for x in args])
    return code, json.loads(out.getvalue()) if out.getvalue() else None, err.getvalue()


def pinned(root):
    value = digest((root / "snapshot.json").read_bytes())
    assert (root / "snapshot.sha256").read_text().strip() == value
    return root, verify(root, expected=value), value


def core_tables(snapshot):
    return {result["dataset"]: result for result in snapshot["devices"][0]["results"]}


class ContinuedComparisons(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("no sockets")))
        cls.enterClassContext(patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")))
        cls.enterClassContext(patch("subprocess.Popen", side_effect=AssertionError("no external process")))
        cls.home = Path(cls.enterClassContext(TemporaryDirectory()))
        cls.spec = cls.home / "two invented local devices.json"
        cls.spec.write_bytes(encode(SELECTORS))
        cls.old = cls.save("direct before", LAB / "before")
        cls.new = cls.save("direct after", LAB / "after")
        cls.carried, cls.recovery = cls.resume("old history", LAB / "before", LAB / "after")
        cls.other_carried, cls.other_recovery = cls.resume("other history", LAB / "after", LAB / "before")
        old_folder, _, old_pin = cls.old
        cls.selective = cls.save("selective comparison", LAB / "after", "--refresh-from", old_folder,
                                 "--parent-sha256", old_pin, "--select", "floor-01", expected_code=2)

    @classmethod
    def save(cls, name, files, *options, spec=None, expected_code=0):
        out = cls.home / name
        code, result, err = cli("import", spec or cls.spec, files, "--out", out, "--workers", "1", *options)
        assert code == expected_code, (name, code, err)
        capture = pinned(out)
        assert result["sha256"] == capture[2]
        return capture

    @classmethod
    def resume(cls, prefix, older, current):
        interrupted, recovery = cls.home / (prefix + " cut"), cls.home / (prefix + " recovered")
        stop = threading.Event()
        try:
            run(inventory(SELECTORS), Files(older), interrupted, workers=1, stop=stop,
                progress=lambda *_: stop.set())
        except InterruptedError:
            pass
        else:
            raise AssertionError("offline fixture did not interrupt after the first transaction")
        code, _, err = cli("recover", interrupted, "--out", recovery)
        assert code == 2 and not err
        restored = pinned(recovery)
        saved = cls.save(prefix + " continued", current, "--continue-from", recovery,
                         "--parent-sha256", restored[2])
        assert set(saved[1]["continuation"]["retained"]) == {"0"}
        assert saved[1]["devices"][0] == restored[1]["devices"][0]
        return saved, restored

    def check_held(self, before, after, *, histories):
        recovered = {side: {"snapshot": rec[1]["id"], "sha256": rec[2]} for side, rec in histories.items()}
        c, exact, err = cli("compare", before[0], after[0])
        self.assertEqual((c, err, exact["changed"], exact["unchanged_datasets"]), (2, "", [], 1))
        gap, = exact["not_comparable"]
        first, last = [core_tables(s[1]) for s in (before, after)]
        digest_pairs = [{
            "dataset": key, "before_sha256": first[key]["sha256"], "after_sha256": last[key]["sha256"],
        } for key in ("bgp", "mac")]
        self.assertEqual(gap, {"device": "core-01", "reason": "continued_evidence",
                               "continuation": recovered, "datasets": digest_pairs})
        rc, delta, output = cli("changes", before[0], after[0])
        self.assertEqual((rc, output, delta["summary"]), (2, "", {"continued_evidence": 2, "unchanged": 1}))
        wanted = ["continued_baseline_evidence"] if "before" in histories else []
        if "after" in histories:
            wanted.append("continued_after_evidence")
        self.assertEqual(delta["caveats"], wanted)
        rows = [q for q in delta["datasets"] if q["device"] == "core-01"]
        self.assertEqual(len(rows), 2)
        for row, receipt in zip(rows, digest_pairs, strict=True):
            self.assertEqual(row["kind"], "continued_evidence")
            self.assertEqual(row["before"], "ok")
            self.assertEqual(row["after"], "ok")
            self.assertEqual(row["continuation"], recovered)
            self.assertEqual({k: row[k] for k in receipt}, receipt)
            self.assertTrue({"removed", "added", "old_sample", "new_sample"}.isdisjoint(row))
        for run, role in ((before, "before"), (after, "after")):
            if role in histories:
                for ref in digest_pairs:
                    path = run[0] / "raw" / ("0-" + ref["dataset"] + ".bin")
                    original = histories[role][0] / "raw" / path.name
                    self.assertEqual(path.read_bytes(), original.read_bytes())
                    self.assertEqual(digest(path.read_bytes()), ref[role + "_sha256"])

    def test_same_byte_and_changed_old_carries_are_held(self):
        for earlier in (self.old, self.new):
            with self.subTest(earlier=earlier[0].name):
                self.check_held(earlier, self.carried, histories={"after": self.recovery})

    def test_baseline_and_both_sides_carry_have_separate_recovery_anchors(self):
        self.check_held(self.carried, self.new, histories={"before": self.recovery})
        self.check_held(self.carried, self.other_carried,
                        histories={"before": self.recovery, "after": self.other_recovery})

    def test_current_observations_and_selective_refresh_keep_existing_results(self):
        c, exact, err = cli("compare", self.old[0], self.new[0])
        self.assertEqual((c, err, len(exact["changed"]), exact["unchanged_datasets"]), (0, "", 2, 1))
        self.assertEqual(exact["not_comparable"], [])
        rc, delta, _ = cli("changes", self.old[0], self.new[0])
        self.assertEqual((rc, delta["summary"], delta["caveats"]), (0, {"rows_changed": 2, "unchanged": 1}, []))

        c, exact, _ = cli("compare", self.new[0], self.selective[0])
        self.assertEqual((c, exact["changed"], exact["unchanged_datasets"]), (2, [], 1))
        self.assertEqual(exact["not_comparable"], [{"device": "core-01", "reason": "not_refreshed"}])
        rc, delta, _ = cli("changes", self.new[0], self.selective[0])
        self.assertEqual((rc, delta["summary"], delta["caveats"]),
                         (2, {"not_refreshed": 2, "unchanged": 1}, ["retained_evidence"]))
        self.assertTrue(all("continuation" not in row for row in delta["datasets"]))

    def test_moved_verified_inputs_need_no_actual_recovery_folder(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for filename, current in (("copied current archive", self.new), ("copied saved continuation", self.carried)):
                shutil.copytree(current[0], root / filename)
                self.assertEqual(pinned(root / filename)[2], current[2])
            originals = [cli(command, self.new[0], self.carried[0]) for command in ("compare", "changes")]
            for command, normal in zip(("compare", "changes"), originals, strict=True):
                self.assertEqual(cli(command, root / "copied current archive", root / "copied saved continuation"),
                                 normal)
            self.assertFalse((root / self.recovery[0].name).exists())

    def test_declared_same_host_rename_does_not_change_origin_assignment(self):
        renamed_root = self.home / "rename input"
        renamed_root.mkdir()
        shutil.copytree(LAB / "after" / "core-01", renamed_root / "renamed-core")
        shutil.copytree(LAB / "after" / "floor-01", renamed_root / "floor-01")
        selectors = {"devices": [{**SELECTORS["devices"][0], "name": "renamed-core"}, SELECTORS["devices"][1]]}
        inventory_file = self.home / "reviewed rename.json"
        inventory_file.write_bytes(encode(selectors))
        renamed = self.save("rename output", renamed_root, spec=inventory_file)
        rc, delta, err = cli("changes", self.carried[0], renamed[0])
        self.assertEqual((rc, err), (2, ""))
        self.assertEqual([r["kind"] for r in delta["inventory"]], ["inventory_label_changed"])
        affected = [r for r in delta["datasets"] if r["device"] == "renamed-core"]
        self.assertEqual(len(affected), 2)
        for row in affected:
            self.assertEqual(row["previous_name"], "core-01")
            self.assertEqual(row["kind"], "continued_evidence")
            self.assertEqual(row["continuation"], {"before": {
                "snapshot": self.recovery[1]["id"], "sha256": self.recovery[2],
            }})
        c, exact, _ = cli("compare", self.carried[0], renamed[0])
        self.assertEqual(c, 2)
        self.assertEqual(exact["not_comparable"], [
            {"device": "core-01", "reason": "inventory_removed"},
            {"device": "renamed-core", "reason": "inventory_added"},
        ])

    def test_new_detached_review_holds_carried_delta_and_reopens_exact(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            request = root / "reviewed comparisons.json"
            request.write_bytes(encode({"schema": 1, "questions": [{"id": "scope", "kind": "changes"}]}))
            out = root / "new detached review"
            inputs = ("--before", self.new[0], "--before-expected", self.new[2], "--expected", self.carried[2])
            rc, data, err = cli("evidence-review", "create", self.carried[0], request, "--out", out, *inputs)
            self.assertEqual((rc, err, data["counts"]), (2, "", {"recorded": 0, "needs_review": 1}))
            body = (out / "review.json").read_bytes()
            report = json.loads(body)["questions"][0]["evidence"]
            self.assertEqual(("inconclusive", ["continued_after_evidence"]),
                             (report["status"], report["evidence_gaps"]))
            check, record, error = cli("evidence-review", "verify", out, self.carried[0], *inputs,
                                       "--expected-review", digest(body))
            self.assertEqual((check, error, record["review_sha256"]), (2, "", digest(body)))
