"""Local saved Files batches stop on either side of final receipt publication."""

from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase


ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "examples" / "lab"
ENTRY = r'''
import os
from pathlib import Path
import sys

def gate(event, args):
    if event.startswith("socket.") or event in {"subprocess.Popen", "os.system"}:
        raise AssertionError("this local Files test does not open connections or launch tools")

sys.addaudithook(gate)
from relaymap.cli import main

phase = sys.argv[1]
argv = sys.argv[2:]
if phase != "normal":
    output = Path(argv[-1]).resolve()
    former = Path.rename

    def stop_under_owned_output(path, final):
        if path.parent == output and path.name == "batch.pending" and Path(final) == output / "batch.sha256":
            if phase == "before":
                os._exit(93)
            former(path, final)
            os._exit(94)
        return former(path, final)

    Path.rename = stop_under_owned_output
raise SystemExit(main(argv))
'''


def digest(body):
    return sha256(body).hexdigest()


def inventory(folder):
    return {
        p.relative_to(folder).as_posix(): (
            p.stat().st_mode,
            p.stat().st_mtime_ns,
            digest(p.read_bytes()) if p.is_file() else None,
        )
        for p in folder.rglob("*")
    }


class BatchFinalReceiptTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(cls.enterClassContext(TemporaryDirectory(prefix="Batch receipt stops "))).resolve()
        cls.plan = cls.root / "reviewed saved plan.json"
        cls.plan.write_text(json.dumps({
            "parallel": 2,
            "jobs": [
                {"name": name, "type": "devices", "plan": str(LAB / "inventory.json"),
                 "files": str(LAB / folder), "workers": 2}
                for name, folder in (("Alpha", "before"), ("Beta", "after"))
            ],
        }), encoding="utf-8")
        cls.plan_pin = cls.cli("plan", cls.plan, exit=0)["plan_sha256"]
        cls.originals = {}
        for phase, code in (("before", 93), ("after", 94)):
            out = cls.root / f"stopped {phase} final"
            cls.cli("run", cls.plan, "--plan-sha256", cls.plan_pin, "--out", out,
                    exit=code, phase=phase, no_json=True)
            cls.originals[phase] = out

    @classmethod
    def cli(cls, *arguments, exit, phase="normal", no_json=False):
        env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONNOUSERSITE="1",
                   PYTHONDONTWRITEBYTECODE="1", PYTHONHASHSEED="0")
        env.pop("PYTHONHOME", None)
        result = subprocess.run(
            [sys.executable, "-B", "-c", ENTRY, phase, "batch", *map(str, arguments)],
            cwd=ROOT, env=env, input=b"", capture_output=True, timeout=45,
        )
        if result.returncode != exit or b"AssertionError" in result.stderr:
            raise AssertionError((arguments, result.returncode, result.stdout, result.stderr))
        if no_json:
            if result.stdout or (exit in (93, 94) and result.stderr):
                raise AssertionError((arguments, result.stdout, result.stderr))
            return None
        if result.stderr or not result.stdout:
            raise AssertionError((arguments, result.returncode, result.stderr))
        return json.loads(result.stdout)

    def anchors(self, root, summary, *, view=None):
        final = (view if view is not None else root) / "batch-result.json"
        body = final.read_bytes()
        report = json.loads(body)
        self.assertEqual(summary["sha256"], digest(body))
        self.assertEqual(summary["jobs"], report["jobs"])
        self.assertEqual(summary["summary"], report["summary"])
        self.assertEqual(report["recovered"], view is not None)
        if view is not None:
            self.assertIsNone(report["dispatch"])
        self.assertEqual(summary["plan_sha256"], self.plan_pin)
        self.assertEqual(report["plan_sha256"], self.plan_pin)
        self.assertEqual([job["name"] for job in report["jobs"]], ["Alpha", "Beta"])
        self.assertEqual([(j["table_records"], j["parsed"]) for j in report["jobs"]], [(51, 51), (51, 49)])
        self.assertTrue(report["summary"]["review"])
        launch = json.loads((root / "batch-launch.json").read_bytes())
        self.assertEqual(report["batch"], launch["id"])
        for position, job in enumerate(report["jobs"], 1):
            marker = json.loads((root / f"returns/{position}.json").read_bytes())
            snap_path = root / f"runs/{position}/snapshot.json"
            self.assertEqual(marker["snapshot_sha256"], digest(snap_path.read_bytes()))
            self.assertEqual(marker["snapshot_sha256"], job["snapshot_sha256"])
            self.assertEqual((marker["position"], marker["batch"], marker["plan_sha256"]),
                             (position, launch["id"], self.plan_pin))

    def test_process_stopped_before_final_marker_then_recovers_from_relocated_source(self):
        original = self.originals["before"]
        before = inventory(original)
        self.assertFalse((original / "batch.sha256").exists())
        staged = (original / "batch.pending").read_bytes()
        self.assertEqual(staged, (digest((original / "batch-result.json").read_bytes()) + "\n").encode("ascii"))
        status = self.cli("status", original, exit=2)
        self.assertEqual(status["state"], "unsealed")
        self.assertIn("File presence only", status["scope"])
        self.cli("verify", original, "--expected", staged.decode().strip(),
                 exit=1, no_json=True)

        refused = self.root / "wrong approved plan"
        self.cli("recover", original, "--plan-sha256", "1" * 64, "--out", refused,
                 exit=1, no_json=True)
        self.assertFalse(refused.exists())
        repaired = self.root / "new recovery view"
        result = self.cli("recover", original, "--plan-sha256", self.plan_pin,
                          "--out", repaired, exit=2)
        self.assertEqual(result["state"], "recovered")
        self.anchors(original, result, view=repaired)
        self.assertEqual(inventory(original), before)
        self.assertEqual(digest((repaired / "batch-result.json").read_bytes()), result["sha256"])
        self.assertFalse((repaired / "batch.pending").exists())
        self.cli("recover", original, "--plan-sha256", self.plan_pin, "--out", repaired,
                 exit=1, no_json=True)
        self.cli("status", repaired, exit=1, no_json=True)
        self.cli("verify", repaired, "--source", self.originals["after"], "--expected", result["sha256"],
                 "--plan-sha256", self.plan_pin, exit=1, no_json=True)

        expected_tree = inventory(repaired)
        moved_source = original.rename(self.root / "relocated stopped original")
        moved_view = repaired.rename(self.root / "relocated recovery view")
        self.assertFalse(original.exists())
        self.assertFalse(repaired.exists())
        self.assertEqual(self.cli("verify", moved_view, "--source", moved_source, "--expected", result["sha256"],
                                  "--plan-sha256", self.plan_pin, exit=2), result)
        self.assertEqual(inventory(moved_view), expected_tree)
        self.assertEqual(inventory(moved_source), before)

    def test_process_stopped_after_marker_is_verifiable_not_unsealed(self):
        original = self.originals["after"]
        before = inventory(original)
        self.assertFalse((original / "batch.pending").exists())
        pin = digest((original / "batch-result.json").read_bytes())
        self.assertEqual((original / "batch.sha256").read_bytes(), (pin + "\n").encode("ascii"))
        result = self.cli("verify", original, "--expected", pin, "--plan-sha256", self.plan_pin, exit=2)
        self.assertEqual(result["state"], "verified")
        self.assertEqual(self.cli("status", original, exit=2)["state"], "verified")
        self.anchors(original, result)
        refused = self.root / "already published"
        self.cli("recover", original, "--plan-sha256", self.plan_pin, "--out", refused,
                 exit=1, no_json=True)
        self.assertFalse(refused.exists())
        self.assertEqual(inventory(original), before)

    def test_present_wrong_digest_is_refused_and_preserved_not_repaired(self):
        copied, output = self.root / "damaged final copy", self.root / "no unsafe repair"
        shutil.copytree(self.originals["after"], copied)
        final = copied / "batch.sha256"
        before = final.read_bytes()
        replacement = (b"0" if before[:1] != b"0" else b"1") + before[1:]
        self.assertEqual(len(replacement), len(before))
        final.write_bytes(replacement)
        proof = inventory(copied)
        self.cli("status", copied, exit=1, no_json=True)
        self.cli("verify", copied, exit=1, no_json=True)
        self.cli("recover", copied, "--plan-sha256", self.plan_pin, "--out", output,
                 exit=1, no_json=True)
        self.assertFalse(output.exists())
        self.assertEqual(inventory(copied), proof)
