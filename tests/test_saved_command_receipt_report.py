"""Three-stage command receipt view, exact installed metadata and no stored values."""

from copy import deepcopy
from html.parser import HTMLParser
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import Files, digest, run, verify
from relaymap.inventory import Device
from relaymap.operation_sources import INDEX_SHA256, catalog
from relaymap.saved_command_receipt_report import _DATASET, _FIELD, _TEMPLATE, render_saved_command_receipt

_LAB = Path(__file__).resolve().parents[1] / "examples" / "lab" / "before"
_RUN = "1" * 32
_PRIVATE = "private-device-name 192.0.2.23 PASSWORD /host/private/response"
_TPL = "cisco_ios_show_ip_arp.textfsm"


def _model():
    return {
        "schema": 1, "kind": "saved_command_receipt", "status": "recorded_native_receipt",
        "reason": "parsed_saved_body", "snapshot": _RUN, "snapshot_sha256": "a" * 64,
        "snapshot_source": "files", "selection": {"device": "private-device-name", "dataset": "arp", "native_row": 2},
        "origin": {"basis": "current", "snapshot": _RUN, "snapshot_sha256": None},
        "profile": {"declared": "cisco_ios", "recorded_platform": "cisco_ios", "effective": "cisco_ios",
                    "selection": "declared_only", "version_required": False, "version_result_number": None,
                    "version_raw_sha256": None},
        "installed_reader": {
            "entry_id": "fixed/cisco_ios/arp", "source_index_sha256": INDEX_SHA256, "ntc_revision": "b" * 40,
            "upstream_ntc_index_sha256": "c" * 64, "ntc_index_line": 380, "ntc_index_match": "full",
            "installed_relaymap_version": "0.1.0", "command_binding": "observed_files_literal", "catalog_command": "show ip arp",
            "configured_templates": [{"name": _TPL, "sha256": "d" * 64}],
            "resource_scope": "installed_configuration_not_execution_trace",
            "field_names": ["protocol", "ip_address", "age", "mac_address", "type", "interface"],
        },
        "saved_result": {"device_index": 0, "result_number": 2, "status": "ok", "reason": None, "phase": "parsed",
                         "delivery": "offline", "raw_sha256": "e" * 64, "clock": "local_processing",
                         "raw_payload_do_not_use": _PRIVATE},
        "native_table": {"storage": "inline", "row_count": 6, "row_number": 2,
                         "recorded_nonempty_fields": ["ip_address", "mac_address", "interface"],
                         "raw_values_do_not_use": _PRIVATE},
        "statement_scope": _PRIVATE,
    }


class _DOM(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.tags = []
        self.feed(page.decode())

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


class CommandReceiptReportTests(TestCase):
    def test_three_ordered_stages_show_selected_typed_names_and_no_stored_values(self):
        example = _model()
        with (patch("builtins.open", side_effect=AssertionError("the renderer may not open a file")),
              patch("socket.socket", side_effect=AssertionError("the renderer may not connect"))):
            page = render_saved_command_receipt(example)
        self.assertEqual(example, _model())
        self.assertEqual(page, render_saved_command_receipt(deepcopy(example)))
        stages = [b"1. Saved Files response", b"2. Installed catalog and configured templates", b"3. Saved native row shape"]
        self.assertEqual(sorted(page.index(x) for x in stages), [page.index(x) for x in stages])
        for token in (
            b"Selected device (label withheld)", b"Saved dataset position (one-based)", b"Submitted response SHA-256",
            b"local processing, not device observation time",
            b"fixed/cisco_ios/arp", b"show ip arp", b"Observed catalog text (never an instruction)",
            b"not proof of the historical reader", b"not a template execution trace", b"not a raw-line mapping",
            b"Selected one-based native row (not a physical line)", b"Indexed field names with a saved nonempty value",
            b"ip_address", b"mac_address", b"interface", b"Accepted saved response",
        ):
            self.assertIn(token, page)
        for token in (b"private-device-name", b"192.0.2.23", b"PASSWORD", b"/host/private/response", b"<code>age</code>"):
            self.assertNotIn(token, page)

    def test_unselected_failed_and_accepted_empty_are_not_the_same_state(self):
        original = _model()
        held = deepcopy(original)
        held.update(status="inconclusive", reason="dataset_not_selected", saved_result=None, native_table=None)
        held["installed_reader"].update(command_binding="catalog_only", catalog_command=None)
        page = render_saved_command_receipt(held)
        self.assertIn(b"not selected in this saved run", page)
        self.assertIn(b"No qualifying saved response receipt", page)
        self.assertIn(b"installed catalog entry exists", page)
        self.assertNotIn(b"show ip arp", page)
        self.assertNotIn(b"Saved native row count", page)
        failed = deepcopy(original)
        failed.update(status="inconclusive", reason="body_not_accepted", native_table=None)
        failed["saved_result"].update(status="failed", reason="command_rejected", phase="rejected")
        page = render_saved_command_receipt(failed)
        self.assertIn(b"command_rejected", page)
        self.assertIn(b"Submitted response SHA-256", page)
        self.assertIn(b"No accepted saved native table", page)
        self.assertIn(b"show ip arp", page)
        empty = deepcopy(original)
        empty["reason"] = "accepted_empty_saved_body"
        empty["selection"]["native_row"] = None
        empty["native_table"].update(row_count=0, row_number=None, recorded_nonempty_fields=None)
        page = render_saved_command_receipt(empty)
        self.assertIn(b"<dt>Saved native row count</dt><dd><code>0</code>", page)
        self.assertIn(b"not a live empty table", page)

    def test_renderer_refuses_unbound_ordinals_catalog_text_or_upstream_paths(self):
        for bad in ("pin", "catalog_command", "template_path", "outside_storage", "hidden_field", "field_order",
                    "false_provenance", "current_from_other", "body_not_saved"):
            result = _model()
            if bad == "pin":
                result["snapshot_sha256"] = "bad"
            elif bad == "catalog_command":
                result["installed_reader"]["catalog_command"] = "show ip arp | redirect /private"
            elif bad == "template_path":
                result["installed_reader"]["configured_templates"][0]["name"] = "../../secret.textfsm"
            elif bad == "outside_storage":
                result["native_table"]["row_number"] = 7
            elif bad == "hidden_field":
                result["native_table"]["recorded_nonempty_fields"].append("private_observation")
            elif bad == "field_order":
                result["native_table"]["recorded_nonempty_fields"].reverse()
            elif bad == "false_provenance":
                result["installed_reader"]["resource_scope"] = "executed_template"
            elif bad == "current_from_other":
                result["origin"]["snapshot"] = "2" * 32
            else:
                result["saved_result"]["raw_sha256"] = None
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                render_saved_command_receipt(result)

    def test_static_document_has_internal_links_and_keyboard_visible_navigation(self):
        body = render_saved_command_receipt(_model())
        tags = _DOM(body).tags
        ids = {a["id"] for tag, a in tags if "id" in a}
        self.assertFalse({tag for tag, _ in tags} & {"script", "iframe", "img", "image", "object", "form", "link"})
        self.assertEqual(sum(tag == "section" for tag, _ in tags), 3)
        self.assertIn(b":focus-visible", body)
        self.assertIn(b"default-src 'none'", body)
        for _, a in tags:
            self.assertNotIn("src", a)
            if "href" in a:
                self.assertTrue(a["href"].startswith("#"))
                self.assertIn(a["href"][1:], ids)

    def test_installed_fixed_index_resource_and_field_alphabets_match_the_renderer(self):
        # A metadata-shape check over the installed, independently verified package.
        # It does not suggest that a fixture exercised every dataset.
        configured = catalog()["fixed"]
        self.assertEqual(len(configured), 245)
        self.assertEqual(sum("-" in t["name"] for row in configured for t in row["templates"]), 36)
        for row in configured:
            with self.subTest(profile=row["profile"], dataset=row["dataset"]):
                self.assertRegex(row["dataset"], _DATASET)
                self.assertLessEqual(len(row["templates"]), 8)
                self.assertLessEqual(len(row["fields"]), 128)
                self.assertEqual(len(set(row["fields"])), len(row["fields"]))
                for template in row["templates"]:
                    self.assertRegex(template["name"], _TEMPLATE)
                for field in row["fields"]:
                    self.assertRegex(field, _FIELD)

    def test_actual_archive_files_receipt_and_installed_templates_keep_exact_order(self):
        if find_spec("relaymap.saved_command_receipt") is None:
            self.skipTest("Saved command receipt producer is not present at this isolated revision")
        from relaymap.saved_command_receipt import inspect_saved_command

        with (TemporaryDirectory(prefix="saved command renderer ") as folder,
              patch("socket.socket", side_effect=AssertionError("saved input only")),
              patch("subprocess.Popen", side_effect=AssertionError("no external device process"))):
            root = Path(folder) / "Saved receipt fixture"
            run((Device("floor-01", "192.0.2.11", "cisco_ios", ("version", "arp", "interfaces", "mac")),
                 Device("core-01", "192.0.2.1", "cisco_nxos", ("mac",))), Files(_LAB), root)
            before = {f: digest(f.read_bytes()) for f in root.rglob("*") if f.is_file()}
            pin = digest((root / "snapshot.json").read_bytes())
            data = verify(root, expected=pin)
            arp = inspect_saved_command(data, "floor-01", "arp", native_row=2)
            page = render_saved_command_receipt({**arp, "snapshot_sha256": pin})
            self.assertIn(pin.encode(), page)
            self.assertIn(digest((_LAB / "floor-01" / "arp.txt").read_bytes()).encode(), page)
            self.assertIn(b"Saved native row count", page)
            self.assertIn(b"ip_address", page)
            self.assertNotIn(b"192.0.2.11", page)
            self.assertNotIn(b"floor-01", page)
            self.assertNotIn(str(root).encode(), page)
            for device in ("floor-01", "core-01"):
                with self.subTest(device=device, dataset="mac"):
                    mac = inspect_saved_command(data, device, "mac", native_row=1)
                    self.assertEqual(mac["status"], "recorded_native_receipt")
                    rendered = render_saved_command_receipt({**mac, "snapshot_sha256": pin})
                    installed = mac["installed_reader"]["configured_templates"]
                    self.assertTrue(any("-" in t["name"] for t in installed))
                    for template in installed:
                        self.assertIn(template["name"].encode(), rendered)
                        self.assertIn(template["sha256"].encode(), rendered)
                    self.assertNotIn(device.encode(), rendered)
                    self.assertIn(b"Indexed field names with a saved nonempty value", rendered)
            modules = inspect_saved_command(data, "floor-01", "modules", native_row=1)
            skipped = render_saved_command_receipt({**modules, "snapshot_sha256": pin})
            templates = modules["installed_reader"]["configured_templates"]
            self.assertEqual(len(templates), 4)
            anchors = [skipped.index(t["sha256"].encode()) for t in templates]
            self.assertEqual(anchors, sorted(anchors))
            self.assertIn(b"installed catalog entry exists", skipped)
            self.assertNotIn(b"show module", skipped)
            self.assertNotIn(b"Saved native row count", skipped)
            outside = inspect_saved_command(data, "floor-01", "arp", native_row=1_000_000)
            unaccepted = render_saved_command_receipt({**outside, "snapshot_sha256": pin})
            self.assertIn(b"outside this saved table", unaccepted)
            self.assertNotIn(b"Indexed field names with", unaccepted)
            self.assertEqual(before, {f: digest(f.read_bytes()) for f in root.rglob("*") if f.is_file()})
