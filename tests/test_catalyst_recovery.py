"""No recovery promotion from incomplete Catalyst Center pages or damaged receipts."""

import json
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap.catalyst_capture import collect
from relaymap.catalyst_input import Responses
from relaymap.engine import digest, encode, recover, verify
from relaymap.jobs import job_status
from tests.catalyst_samples import HERE, ORDER, SCOPE, pages


class Recovery(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("recovery is offline"))
        )
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root / "recording"
        self.out = self.root / "recovered"

    def interrupt(self, number, folder=None):
        stop = threading.Event()

        def progress(n, *_):
            if n == number:
                stop.set()

        origin = folder or self.source
        with self.assertRaises(InterruptedError):
            collect(SCOPE, Responses(HERE), origin, stop=stop, progress=progress)
        self.assertFalse((origin / "snapshot.sha256").exists())
        self.assertEqual(job_status(origin)["committed_requests"], number)
        return origin

    def test_stop_before_start_creates_no_files(self):
        stop = threading.Event()
        stop.set()
        with self.assertRaises(InterruptedError):
            collect(SCOPE, Responses(HERE), self.source, stop=stop)
        self.assertFalse(self.source.exists())

    def test_every_nonempty_prefix_recovers_only_closed_groups(self):
        for n in range(1, len(ORDER) + 1):
            with self.subTest(prefix=n):
                parent = self.interrupt(n, self.root / f"previous-{n}")
                dest = self.root / f"out-{n}"
                data = recover(parent, dest)
                self.assertEqual(data, verify(dest))
                self.assertEqual(data["request_count"], n)
                self.assertEqual(
                    (data["source"], data["original_source"]),
                    ("recovery", "catalyst_files"),
                )
                meta = data["catalyst"]
                self.assertTrue(job_status(dest)["incomplete"])
                self.assertEqual(len(meta["receipts"]), n)
                self.assertEqual(len(data["devices"]), 3 if n >= 4 else 0)
                self.assertEqual(meta["tables"]["interfaces"]["stable"], n >= 9)
                for dev in data["devices"]:
                    self.assertEqual(
                        dev["results"][1]["status"], "ok" if n >= 9 else "skipped"
                    )
                self.assertEqual(len(data["links"]), 2 if n == 10 else 0)
                self.assertEqual(meta["halt"], None if n == 10 else "interrupted")
                self.assertFalse((parent / "snapshot.sha256").exists())
                for group in ("requests", "responses"):
                    for original in (parent / group).glob("*.json"):
                        self.assertEqual(
                            (dest / group / original.name).read_bytes(),
                            original.read_bytes(),
                        )

    def test_uncommitted_next_files_are_never_copied(self):
        parent = self.interrupt(3)
        (parent / "responses/4.json").write_bytes(pages()["device_count-after.json"])
        (parent / "requests/4.pending").write_bytes(b"unfinished")
        record = recover(parent, self.out)
        self.assertEqual(verify(self.out), record)
        self.assertFalse(record["devices"])
        self.assertFalse((self.out / "responses/4.json").exists())
        self.assertFalse((self.out / "requests/4.pending").exists())

    def test_unsealed_gaps_and_foreign_receipts_fail_before_output(self):
        self.interrupt(5)
        for i in (1, 2, 4):
            broken = self.root / f"broken-{i}"
            shutil.copytree(self.source, broken)
            (broken / f"requests/{i}.json").unlink()
            with self.assertRaisesRegex(ValueError, "noncontiguous"):
                recover(broken, self.out)
            self.assertFalse(self.out.exists())
        (self.source / "responses/3.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "response digest"):
            recover(self.source, self.out)
        self.assertFalse(self.out.exists())

    def test_changed_order_fails_even_after_locally_rehashing_last_entry(self):
        parent = self.interrupt(2)
        p = parent / "requests/2.json"
        linked = json.loads(p.read_bytes())
        linked.pop("sha256")
        linked["entry"].update(limit=1, offset=3, path=ORDER[2][0])
        p.write_bytes(encode({**linked, "sha256": digest(encode(linked))}))
        with self.assertRaisesRegex(ValueError, "unexpected Catalyst Center request"):
            recover(parent, self.out)
        self.assertFalse(self.out.exists())

    def test_completed_capture_never_absorbs_foreign_or_missing_evidence(self):
        state = collect(SCOPE, Responses(HERE), self.source)
        with self.assertRaisesRegex(ValueError, "sealed"):
            recover(self.source, self.out)
        for rel in (
            "responses/0.json",
            "responses/11.json",
            "requests/11.pending",
            "requests/x.json",
        ):
            extra = self.source / rel
            extra.write_bytes(b"{}")
            with self.assertRaisesRegex(
                ValueError, "unexpected Catalyst Center evidence file"
            ):
                verify(self.source)
            extra.unlink()
        self.assertEqual(verify(self.source), state)
        html = self.source / "report.html"
        html.write_bytes(html.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "report differs"):
            verify(self.source)

    def test_replay_checks_original_contract_and_rejects_substituted_topology(self):
        state = collect(SCOPE, Responses(HERE), self.source)
        p = self.source / "plan.json"
        plan = json.loads(p.read_bytes())
        for mutation in (
            {"provider": None},
            {"schema": True},
            {"contract": 2},
            {"collector": "unrecognized"},
            {"source": "catalyst_https"},
            {"plan_sha256": "1" * 64},
            {"original_source": "catalyst_files"},
            {"scope": {**plan["scope"], "topology": False}},
        ):
            with self.subTest(mutation=mutation):
                p.write_bytes(encode({**plan, **mutation}))
                with self.assertRaises((ValueError, FileNotFoundError)):
                    verify(self.source)
        p.write_bytes(encode(plan))
        self.assertEqual(verify(self.source), state)
        state["catalyst"]["link_checks"][2]["state"] = "corroborated"
        (self.source / "snapshot.json").write_bytes(encode(state))
        (self.source / "snapshot.sha256").write_text(digest(encode(state)) + "\n")
        with self.assertRaisesRegex(ValueError, "differs from snapshot"):
            verify(self.source)

    def test_invalid_timestamp_and_passed_off_errors_cannot_survive_replay(self):
        parent = self.interrupt(1)
        p = parent / "requests/1.json"
        source = json.loads(p.read_bytes())
        source.pop("sha256")
        baseline = source["entry"]
        for patch_ in (
            {"elapsed_ms": True},
            {"captured": "2022-01-01"},
            {"error": "timeout", "response_sha256": None, "stored_bytes": 0},
            {"http_status": 200},
            {"error": "stale"},
            {"stored_bytes": False},
        ):
            source["entry"] = {**baseline, **patch_}
            p.write_bytes(encode({**source, "sha256": digest(encode(source))}))
            with self.assertRaises(ValueError):
                recover(parent, self.out)
            self.assertFalse(self.out.exists())
