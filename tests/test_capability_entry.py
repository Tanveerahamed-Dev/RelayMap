"""Explicit local snapshot pins through the multi-run capability CLI."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import Files, digest, encode, run
from relaymap.inventory import inventory, read_json
from relaymap.workspace import build_catalyst_demo
from tests.test_route_evidence import LAB, cli


class CapabilityEntryTests(TestCase):
    def test_caps_aliases_pins_and_controller_boundary(self):
        with TemporaryDirectory() as td, patch("socket.socket", side_effect=AssertionError("offline only")):
            root = Path(td)
            direct = root / "Saved before"
            other = root / "Saved controller"
            one = run(inventory(read_json(LAB / "inventory.json")), Files(LAB / "before"), direct)
            two = build_catalyst_demo(other)
            manifest = root / "Scope definitions.json"
            items = [
                {"label": "Campus", "folder": direct.name, "expected_sha256": digest(encode(one))},
                {"label": "Same run alias", "folder": direct.name, "expected_sha256": digest(encode(one))},
                {"label": "Controller", "folder": other.name, "expected_sha256": digest(encode(two))},
            ]
            body = encode({"schema": 1, "snapshots": items})
            manifest.write_bytes(body)
            code, result, err = cli("capability-matrix", manifest, "--expected-manifest", digest(body))
            self.assertEqual((code, err, result["status"]), (0, "", "recorded_matrix"))
            self.assertEqual(result["counts"]["unique_snapshots"], 2)
            self.assertEqual(result["counts"]["aliases"], 1)
            self.assertTrue(result["expected_manifest_checked"])
            self.assertEqual({x["sha256"] for x in result["input_pins"]},
                             {digest(encode(one)), digest(encode(two))})
            self.assertGreater(result["counts"]["direct_recorded_cells"], 0)
            self.assertGreater(result["counts"]["controller_recorded_cells"], 0)
            self.assertTrue(any(cell["state"] == "not_exercised" for cell in result["direct"]))
            self.assertTrue(all(cell["catalog_state"] == "controller_projection" for cell in result["controllers"]))
            self.assertNotIn(str(root), str(result))
            self.assertEqual(manifest.read_bytes(), body)

            wrong_pin = {**items[0], "expected_sha256": "0" * 64}
            case_alias = {**items[1], "label": "CAMPUS"}
            for entry, reason in (
                ([wrong_pin], "snapshot digest mismatch"),
                ([items[0], case_alias], "distinct capability labels"),
                ([{**items[0], "folder": "../outside"}], "parent segments"),
                ([{**items[0], "folder": "https://example.test/"}], "explicitly chosen local"),
                ([{**items[0], "folder": "//server/share"}], "explicitly chosen local"),
                ([{**items[0], "folder": r"\\server\share"}], "explicitly chosen local"),
            ):
                with self.subTest(reason=reason, folder=entry[0]["folder"]):
                    manifest.write_bytes(encode({"schema": 1, "snapshots": entry}))
                    code, result, err = cli("capability-matrix", manifest)
                    self.assertEqual((code, result), (1, None))
                    self.assertIn(reason, err)
            code, result, err = cli("capability-matrix", manifest, "--expected-manifest", digest(body))
            self.assertEqual((code, result), (1, None))
            self.assertIn("manifest digest mismatch", err)
