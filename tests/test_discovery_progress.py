"""The human import progress distinguishes scheduling from a failed read."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from relaymap.cli import main
from relaymap.editor import read_inventory
from relaymap.engine import Files, verify
from relaymap.jobs import job_status

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"


class ProgressTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("unexpected network")))
        base = {d.name: d for d in read_inventory(LAB / "inventory.json")}
        self.core = replace(base["core-01"], datasets=("lldp",))
        self.floor = replace(base["floor-02"], datasets=("version",), via=("arp",))
        self.missing = replace(base["floor-03"], datasets=("arp",))
        self.calls = []
        files = Files.collect

        def observe(source, device, limit, stop):
            self.calls.append(device.name)
            yield from files(source, device, limit, stop)

        self.enterContext(patch.object(Files, "collect", observe))

    def _import(self, devices):
        request = self.root / "inventory.json"
        request.write_text(json.dumps({"devices": [d.record() for d in devices]}), encoding="utf-8")
        out = self.root / "saved"
        args = ["import", str(request), str(LAB / "after"), "--out", str(out), "--workers", "1"]
        with redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
            rc = main(args)
        return out, rc, stdout.getvalue(), stderr.getvalue()

    def _verified(self, out, stdout):
        summary = json.loads(stdout)
        path = out / "snapshot.json"
        exact_digest = sha256(path.read_bytes()).hexdigest()
        self.assertEqual(exact_digest, summary["sha256"])
        saved = verify(out, expected=exact_digest)
        self.assertEqual(saved["schema"], 3)
        self.assertEqual((summary["requested"], summary["parsed"], summary["gaps"]), (2, 1, 1))
        self.assertEqual(summary["snapshot"], saved["id"])
        self.assertNotIn("not scheduled", stdout)
        self.assertNotIn(b"not scheduled", path.read_bytes())
        return saved

    def test_valid_optional_other_source_does_not_schedule_target(self):
        out, rc, stdout, stderr = self._import([self.core, self.floor])
        self.assertEqual(rc, 2)
        self.assertEqual(self.calls, ["core-01"])
        self.assertIn("Device 2  not scheduled  0/1", stderr)
        self.assertNotIn("Device 2  failed", stderr)
        saved = self._verified(out, stdout)
        a, b = saved["devices"]
        self.assertIn(self.floor.host, [r["mgmt_address"] for r in a["results"][0]["rows"]])
        self.assertEqual((b["depth"], b["status"], b["session"]["attempted"], b["session"]["error"]),
                         (None, "failed", False, "not_observed"))
        row = b["results"][0]
        self.assertEqual((row["status"], row["delivery"], row["sha256"]), ("skipped", "not_sent", None))
        self.assertFalse((out / "raw" / "1-version.bin").exists())

    def test_selected_device_with_missing_reply_stays_failed(self):
        out, rc, stdout, stderr = self._import([self.core, self.missing])
        self.assertEqual(rc, 2)
        self.assertEqual(self.calls, ["core-01", "floor-03"])
        self.assertIn("Device 2  failed  0/1", stderr)
        self.assertNotIn("not scheduled", stderr)
        saved = self._verified(out, stdout)
        record = saved["devices"][1]
        self.assertEqual((record["depth"], record["status"], record["session"]["stage"]),
                         (1, "failed", "offline"))
        self.assertEqual(record["results"][0]["error"], "missing_capture")

    def test_keyboard_interrupt_is_not_a_completed_classification(self):
        observe = Files.collect

        def stop(source, device, limit, event):
            entries = iter(observe(source, device, limit, event))
            yield next(entries)
            raise KeyboardInterrupt

        chosen = replace(self.core, datasets=("lldp", "version"))
        with patch.object(Files, "collect", stop):
            out, rc, stdout, stderr = self._import([chosen, self.floor])
        self.assertEqual((rc, stdout), (130, ""))
        self.assertEqual(self.calls, ["core-01"])
        self.assertEqual(stderr.count("Interrupted."), 1)
        self.assertNotIn("not scheduled", stderr)
        self.assertNotIn("Device 2", stderr)
        self.assertFalse((out / "snapshot.sha256").exists())
        state = job_status(out)
        self.assertEqual(state["state"], "unsealed")
        self.assertEqual(state["receipts"], {"command_checkpoint": 1, "no_receipt": 1})
