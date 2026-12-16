"""Verify a saved receipt at the CLI with no real collector or raw disclosure."""

from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import digest, verify
from relaymap.operation_sources import INDEX_SHA256
from tests.test_route_evidence import cli


class SavedCommandReceiptEntryTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = Path(cls.enterClassContext(TemporaryDirectory(prefix="Saved command inspection ")))
        cls.original = cls.home / "Original"
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("no network")))
        cls.enterClassContext(patch("subprocess.Popen", side_effect=AssertionError("no device commands")))
        code, result, error = cli("saved-command-demo", "--out", cls.original)
        if (code, result["parsed"], result["requested"], error) != (0, 15, 15, ""):
            raise AssertionError("actual shipped teaching replies did not import")
        cls.pin = result["sha256"]

    def read(self, device, dataset, *args, pin=None, run=None):
        return cli("saved-command-receipt", run or self.original, device, dataset,
                   "--expected", self.pin if pin is None else pin, *args)

    def test_response_installed_catalog_and_native_row_are_separate(self):
        code, result, error = self.read("floor-01", "arp", "--native-row", 2)
        self.assertEqual((code, error, result["status"]), (0, "", "recorded_native_receipt"))
        self.assertEqual(result["profile"]["effective"], "cisco_ios")
        self.assertEqual(result["profile"]["selection"], "auto_selected")
        self.assertEqual(result["snapshot_sha256"], self.pin)
        saved, installed, table = (result[k] for k in ("saved_result", "installed_reader", "native_table"))
        self.assertEqual((saved["device_index"], saved["result_number"], saved["delivery"], saved["clock"]),
                         (0, 3, "offline", "local_processing"))
        self.assertEqual(saved["raw_sha256"], digest((self.original / "raw" / "0-arp.bin").read_bytes()))
        self.assertNotEqual(saved["raw_sha256"], installed["configured_templates"][0]["sha256"])
        self.assertEqual((installed["source_index_sha256"], installed["catalog_command"]),
                         (INDEX_SHA256, "show ip arp"))
        self.assertEqual((table["row_count"], table["row_number"]), (2, 2))
        self.assertEqual(table["recorded_nonempty_fields"],
                         ["protocol", "ip_address", "age", "mac_address", "type", "interface"])
        self.assertFalse(any(token in str(result) for token in (
            "192.0.2.11", "0200.0000.0011", str(self.original), "-arp.bin", "Vlan10",
        )))

    def test_15_real_fixed_replies_use_selected_catalog_metadata(self):
        expected = {
            "floor-01": ("cisco_ios", {"version": 1, "interfaces": 3, "arp": 2, "mac": 3, "lldp": 1}),
            "metro-01": ("cisco_xr", {"version": 1, "vrfs": 3, "ip_interfaces": 3, "arp": 3, "bgp_vrf_summary": 2}),
            "core-01": ("cisco_nxos", {"version": 1, "interfaces": 2, "arp": 6, "mac": 2, "routes": 2}),
        }
        counts = []
        for device, (profile, datasets) in expected.items():
            for key, count in datasets.items():
                with self.subTest(device=device, dataset=key):
                    code, result, error = self.read(device, key)
                    self.assertEqual((code, error), (0, ""))
                    self.assertEqual(result["profile"]["effective"], profile)
                    self.assertEqual(result["native_table"]["row_count"], count)
                    self.assertIsNone(result["native_table"]["row_number"])
                    self.assertTrue(result["installed_reader"]["configured_templates"])
                    self.assertEqual(result["installed_reader"]["entry_id"], f"fixed/{profile}/{key}")
                    counts.append(count)
        self.assertEqual((len(counts), sum(counts)), (15, 35))

    def test_unselected_invalid_or_out_of_range_never_promotes(self):
        for device, key, args, reason in (
            ("floor-01", "routes", (), "dataset_not_selected"),
            ("metro-01", "routes.red", (), "dataset_not_indexed_fixed"),
            ("floor-01", "arp", ("--native-row", 3), "native_row_out_of_range"),
        ):
            with self.subTest(reason=reason):
                code, result, error = self.read(device, key, *args)
                self.assertEqual((code, error, result["reason"]), (2, "", reason))
                self.assertIsNone((result["native_table"] or {}).get("row_number"))
        self.assertEqual(self.read("floor-01", "aRp")[0], 2)
        self.assertEqual(self.read("Floor-01", "arp")[:2], (1, None))
        self.assertEqual(self.read("floor-01", "show ip arp")[:2], (1, None))
        self.assertEqual(self.read("floor-01", "arp", "--native-row", 0)[:2], (1, None))

    def test_report_is_exclusive_and_postverify_tampering_precedes_export(self):
        with TemporaryDirectory() as area:
            home = Path(area)
            output = home / "Worked ARP.html"
            shown = self.read("floor-01", "arp", "--native-row", 2, "--report", output)
            self.assertEqual(shown, self.read("floor-01", "arp", "--native-row", 2))
            page = output.read_bytes()
            self.assertNotIn(b"<script", page.lower())
            self.assertNotIn(b"0200.0000.0011", page)
            self.assertNotIn(str(self.original).encode(), page)
            self.assertEqual(self.read("floor-01", "arp", "--report", output)[:2], (1, None))
            self.assertEqual(output.read_bytes(), page)
            inside = self.original / "Do not export here.html"
            self.assertEqual(self.read("floor-01", "arp", "--report", inside)[:2], (1, None))
            self.assertFalse(inside.exists())
            moved = home / "Disposably modified"
            copytree(self.original, moved)
            after_check = home / "Refused report.html"

            def verify_then_change(path, *, expected):
                result = verify(path, expected=expected)
                raw = path / "raw" / "0-arp.bin"
                prior = raw.read_bytes()
                raw.write_bytes(bytes([prior[0]^1]) + prior[1:])
                return result

            with patch("relaymap.saved_command_receipt_entry.verify", side_effect=verify_then_change):
                rc, payload, error = self.read("floor-01", "arp", "--report", after_check, run=moved)
            self.assertEqual((rc, payload), (1, None))
            self.assertIn("selected saved response changed after verification", error.lower())
            self.assertFalse(after_check.exists())

    def test_relocated_original_and_changed_reply(self):
        with TemporaryDirectory() as area:
            moved = Path(area) / "Moved original"
            copytree(self.original, moved)
            index = self.original / "snapshot.json"
            prior = (index.stat().st_mtime_ns, index.read_bytes())
            original = self.read("floor-01", "arp", "--native-row", 2)
            self.assertEqual(original[0], 0)
            self.assertEqual(self.read("floor-01", "arp", "--native-row", 2, run=moved), original)
            self.assertEqual(self.read("floor-01", "arp", pin="f" * 64, run=moved)[:2], (1, None))
            raw = moved / "raw" / "0-arp.bin"
            data = raw.read_bytes()
            raw.write_bytes(bytes([data[0]^1]) + data[1:])
            self.assertEqual(self.read("floor-01", "arp", run=moved)[:2], (1, None))
            self.assertEqual((index.stat().st_mtime_ns, index.read_bytes()), prior)
