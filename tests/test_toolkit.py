"""Simulated archives matching the pinned toolkit writer. No real switch data."""

import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from relaymap.catalog import CATALOG
from relaymap.toolkit import load_toolkit

IOS = "cisco_ios"
NX = "cisco_nxos"
VERSION = CATALOG[IOS]["version"]
BODY = b"simulated \xe2\x98\x80\r\n  display\n"
STAMP = "2026-01-01T10:00:00"


class ToolkitTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.parent = Path(td.name)
        self.folder = self.parent / "core-01"
        self.folder.mkdir()
        self.info = {
            "hostname": "simulated", "platform": "ios", "output_dir": "/old/location",
            "collection_started": STAMP, "collection_finished": STAMP, "command_count": 1,
        }
        self.index = {"commands": []}
        self.record = self.add(VERSION, BODY)
        self.capture = self.folder / "show_version.txt"
        self.save()

    def add(self, command, body):
        name = command.replace(" ", "_") + ".txt"
        row = {
            "command": command, "file": name, "path": "/old/location/" + name,
            "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
            "collected_at": STAMP, "has_output": bool(body.strip()),
        }
        self.index["commands"].append(row)
        self.info["command_count"] = len(self.index["commands"])
        (self.folder / name).write_bytes(body)
        return row

    def save(self, flags=None):
        (self.folder / "device_info.json").write_text(json.dumps(self.info), encoding="utf-8")
        (self.folder / "command_index.json").write_text(json.dumps(self.index), encoding="utf-8")
        if flags is not None:
            (self.folder / "_capture_meta.json").write_text(json.dumps(flags), encoding="utf-8")

    def load(self, platform=IOS, limit=1024):
        return load_toolkit(self.folder, platform, CATALOG[platform], limit)

    def test_moved_archive_exact_bytes_and_missing_datasets(self):
        self.record["path"] = str(self.parent / "show_version.txt")
        (self.parent / "show_version.txt").write_bytes(b"outside")
        self.save()
        result = self.load()
        self.assertEqual(result.keys(), CATALOG[IOS].keys())
        self.assertEqual(result["version"], BODY)
        self.assertTrue(all(v == "missing_capture" for k, v in result.items() if k != "version"))

    def test_no_aliases_and_platform_mismatch(self):
        self.add(CATALOG[NX]["ports"], b"simulated")
        self.save()
        self.assertEqual(self.load()["ports"], "missing_capture")
        with self.assertRaisesRegex(ValueError, "^platform_mismatch$"):
            self.load(NX)
        self.info["platform"] = "nxos"
        self.save()
        self.assertEqual(self.load(NX)["ports"], b"simulated")
        with self.assertRaisesRegex(ValueError, "^unapproved_toolkit_command$"):
            load_toolkit(self.folder, NX, {"ports": VERSION}, 1024)

    def test_full_selected_nxos_deck_with_unselected_toolkit_metadata(self):
        self.info["platform"] = "nxos"
        for cmd in CATALOG[NX].values():
            if cmd != VERSION:
                self.add(cmd, BODY)
        # Metadata-only entries: these unrelated files are
        # deliberately absent. Proves compatibility with the pipe/caret form.
        for command, filename in (
            ("show bfd neighbors", "show_bfd_neighbors.txt"),
            ("show ipv6 route summary", "show_ipv6_route_summary.txt"),
            ("show bgp ipv4 unicast", "show_bgp_ipv4_unicast.txt"),
            ("show running-config | section ^interface", "show_running-config___section_interface.txt"),
        ):
            self.index["commands"].append({
                **self.record, "command": command, "file": filename,
                "path": "/old/location/" + filename,
            })
        self.info["command_count"] = len(self.index["commands"])
        self.save()
        self.assertEqual(self.load(NX), dict.fromkeys(CATALOG[NX], BODY))
        for platform in ("juniper_junos", "arista_eos"):
            with self.assertRaisesRegex(ValueError, "^unsupported_platform$"):
                self.load(platform)

    def test_capture_flags_override_bytes_and_missing_rows(self):
        flags = {VERSION: "timing_fallback", CATALOG[IOS]["inventory"]: "send_failed"}
        self.save(flags)
        result = self.load()
        self.assertEqual(result["version"], "timing_fallback")
        self.assertEqual(result["inventory"], "send_failed")
        # Match the device-level terminal setup flag in the optional sidecar.
        self.save({"terminal width 511": "terminal_setup_failed"})
        self.assertEqual(set(self.load().values()), {"terminal_setup_failed"})
        self.save({VERSION: None})
        with self.assertRaises(ValueError):
            self.load()

    def test_hash_size_limit_and_output_flag(self):
        self.assertEqual(self.load(limit=len(BODY) - 1)["version"], "output_limit")
        self.assertEqual(self.load(limit=len(BODY))["version"], BODY)
        for key, value, expected in (
            ("bytes", len(BODY) + 1, "size_mismatch"),
            ("sha256", "", "invalid_checksum"),
            ("sha256", "0" * 64, "checksum_mismatch"),
            ("has_output", False, "output_flag_mismatch"),
        ):
            original = self.record[key]
            self.record[key] = value
            self.save()
            self.assertEqual(self.load()["version"], expected)
            self.record[key] = original
        self.save()
        self.capture.unlink()
        self.assertEqual(self.load()["version"], "missing_capture")

    def test_empty_and_invalid_text_are_not_successes(self):
        self.add(CATALOG[IOS]["inventory"], b"\n\r\n")
        self.add(CATALOG[IOS]["lldp"], b"\xff")
        self.save()
        result = self.load()
        self.assertEqual(result["inventory"], "empty_output")
        self.assertEqual(result["lldp"], "invalid_utf8")

    def test_reject_unsafe_filenames(self):
        for filename in ("../show_version.txt", r"..\show_version.txt", "show_inventory.txt",
                         "show_version.txt:alt", r"\\?\C:\data", r"C:\data", "NUL.txt",
                         "show_version.txt.", "show_version.txt ", r"\\invalid\file", "a\x00b"):
            with self.subTest(filename=filename):
                self.record["file"] = filename
                self.save()
                with self.assertRaisesRegex(ValueError, "^invalid_toolkit_filename$"):
                    self.load()

    def test_unsafe_root_rejected_before_file_access(self):
        with patch.object(Path, "lstat") as inspect:
            for path in (r"\\invalid\folder", r"\\?\C:\data", "NUL.txt", "relative./test",
                         "folder:stream", "parent/../child", "COM1", "LPT1.log"):
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, "^unsafe_toolkit_folder$"):
                    load_toolkit(Path(path), IOS, CATALOG[IOS], 1024)
            inspect.assert_not_called()

    def test_hard_linked_capture_and_sidecar_refused(self):
        for filename in ("show_version.txt", "_capture_meta.json"):
            with self.subTest(filename=filename):
                target = self.folder / filename
                if not target.exists():
                    target.write_bytes(b"{}")
                link = self.parent / filename
                os.link(target, link)
                with self.assertRaisesRegex(ValueError, "^unsafe_toolkit_file$"):
                    self.load()
                link.unlink()

    def test_directory_link_as_ancestor_rejected(self):
        alias = self.parent / "alias"
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(self.folder), str(alias))
            self.assertTrue(alias.is_junction())
        else:
            alias.symlink_to(self.folder, target_is_directory=True)
        (self.folder / "nested").mkdir()
        for path in (alias, alias / "nested"):
            with self.assertRaisesRegex(ValueError, "^unsafe_toolkit_folder$"):
                load_toolkit(path, IOS, CATALOG[IOS], 1024)

    def test_duplicate_keys_duplicate_rows_and_bad_counts(self):
        flags = self.folder / "_capture_meta.json"
        entry = json.dumps(VERSION) + ': "timing_fallback"'
        flags.write_text("{" + entry + "," + entry + "}", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "^invalid_toolkit_json$"):
            self.load()
        self.info["command_count"] = True
        self.save({})
        with self.assertRaises(ValueError):
            self.load()
        self.info["command_count"] = 2
        self.save()
        with self.assertRaises(ValueError):
            self.load()
        self.index["commands"].append(self.record)
        self.save()
        with self.assertRaises(ValueError):
            self.load()

    def test_optional_metadata_is_bounded_and_must_parse(self):
        flags = self.folder / "_capture_meta.json"
        flags.write_bytes(b"{" + b" " * (1024 * 1024))
        with self.assertRaisesRegex(ValueError, "^missing_or_oversize_toolkit_metadata$"):
            self.load()
        flags.write_bytes(b"{")
        with self.assertRaisesRegex(ValueError, "^invalid_toolkit_json$"):
            self.load()

    def test_offline_cli_import_and_replay_keep_flagged_gap(self):
        from relaymap.cli import main
        from relaymap.engine import verify

        # Reuse the shipped synthetic NX-OS fixture, with provenance in the demo.
        demo = Path(__file__).resolve().parents[1] / "examples" / "demo"
        device = json.loads((demo / "inventory.json").read_text(encoding="utf-8"))["devices"][0]
        self.info.update(platform="nxos", hostname=device["name"])
        for key in device["datasets"]:
            body = (demo / "responses" / device["name"] / f"{key}.txt").read_bytes()
            self.add(CATALOG[NX][key], body)
        self.save({CATALOG[NX]["arp"]: "timing_fallback"})
        self.assertEqual(self.folder.name, device["name"])
        inventory = self.parent / "inventory.json"
        inventory.write_text(json.dumps({"devices": [device]}), encoding="utf-8")
        output = self.parent / "snapshot"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = main(["import", str(inventory), str(self.parent), "--toolkit", "--out", str(output)])
        self.assertEqual(code, 2)
        snapshot = verify(output)
        self.assertEqual(snapshot["source"], "toolkit")
        results = {r["dataset"]: r for r in snapshot["devices"][0]["results"]}
        self.assertEqual(results["arp"]["error"], "timing_fallback")
        self.assertIsNone(results["arp"]["sha256"])
        self.assertTrue(all(r["status"] == "ok" for key, r in results.items() if key != "arp"))
