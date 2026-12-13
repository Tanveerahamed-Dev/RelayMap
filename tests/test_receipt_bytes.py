"""Only RelayMap-written records have canonical bytes. Inventories stay user-editable."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import engine, workspace
from relaymap.engine import Files, read_receipt, recover, run, verify
from relaymap.inventory import read_json
from relaymap.meraki_capture import collect
from relaymap.meraki_contract import parse_scope
from relaymap.meraki_input import Responses
from tests.test_junos_chassis import DEVICES, INPUT
from tests.test_scheduling import FilesWithCounters, sample


class ReceiptBytes(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )

    def unchanged_data(self, root, names):
        actual = verify(root)
        for name in names:
            with self.subTest(path=name):
                path = root / name
                before = path.read_bytes()
                for altered in (
                    b" " + before,
                    before + b" ",
                    before.rstrip(b"\n"),
                    b"\xef\xbb\xbf" + before,
                ):
                    self.assertNotEqual(before, altered)
                    try:
                        path.write_bytes(altered)
                        with self.assertRaises(ValueError):
                            verify(root, check_report=False)
                    finally:
                        path.write_bytes(before)
                self.assertEqual(verify(root), actual)

    def test_plan_journal_and_worker_schedule(self):
        devices, limits = sample()
        path = self.root / "run"
        run(devices, FilesWithCounters(), path, workers=4, limits=limits)
        self.unchanged_data(
            path, ["plan.json", "journal/0.json", "schedule.json", "snapshot.sha256"]
        )

    def test_all_controller_plans_and_request_receipts(self):
        def dashboard(out):
            with workspace.controller_assets() as root:
                return collect(
                    parse_scope(read_json(root / "scope.json")),
                    Responses(root / "responses"),
                    out,
                )

        for name, builder in (
            ("apic", workspace.build_apic_demo),
            ("manager", workspace.build_manager_demo),
            ("center", workspace.build_catalyst_demo),
            ("dashboard", dashboard),
        ):
            with self.subTest(name=name):
                path = self.root / name
                builder(path)
                self.unchanged_data(
                    path, ["plan.json", "requests/1.json", "snapshot.sha256"]
                )

    def test_interrupted_record_requires_exact_committed_bytes(self):
        class Interrupted(Files):
            def collect(self, device, limit, stop):
                yield next(super().collect(device, limit, stop))
                raise RuntimeError("simulation")

        root = self.root / "incomplete"
        with self.assertRaisesRegex(RuntimeError, "simulation"):
            run(DEVICES, Interrupted(INPUT), root, workers=1)
        path = root / "journal" / "0.progress"
        raw = path.read_bytes()
        path.write_bytes(raw + b"\n")
        with self.assertRaises(ValueError):
            recover(root, self.root / "bad")
        self.assertFalse((self.root / "bad").exists())
        path.write_bytes(raw)
        restored = recover(root, self.root / "recovered")
        self.assertEqual(verify(self.root / "recovered"), restored)
        self.assertEqual(restored["devices"][0]["results"][0]["status"], "ok")

    def test_only_new_collector_records_use_the_byte_check(self):
        sample = self.root / "document.json"
        sample.write_bytes(b' { "devices" : [] }\n')
        self.assertEqual(read_json(sample), {"devices": []})
        self.assertEqual(read_receipt(sample, exact=False), read_json(sample))
        with self.assertRaises(ValueError):
            read_receipt(sample, exact=True)
        for plan in (
            {"versions": {"relaymap": "0.30.0"}},
            {"collector": "0.30.0", "provider": "apic"},
        ):
            self.assertFalse(engine.exact_receipts(plan))
            sample.write_bytes(engine.encode(plan) + b"\n")
            self.assertEqual(read_receipt(sample), plan)
        for plan in (
            {"versions": {"relaymap": "0.31.0"}},
            {"collector": "0.31.0", "provider": "apic"},
        ):
            self.assertTrue(engine.exact_receipts(plan))
            sample.write_bytes(engine.encode(plan) + b"\n")
            with self.assertRaises(ValueError):
                read_receipt(sample)
