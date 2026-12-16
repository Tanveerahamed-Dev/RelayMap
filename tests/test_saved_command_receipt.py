"""Strict saved command receipts on verified, fictional local captures."""

from copy import deepcopy
from importlib.resources import files
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from relaymap import operation_sources
from relaymap.engine import Files, digest, encode, recover, run, verify
from relaymap.inventory import Device, inventory, read_json
from relaymap.pages import PAGE_ROWS, PagedRows
from relaymap.saved_command_receipt import MAX_NATIVE_ROW, inspect_saved_command
from relaymap.workspace import build_apic_demo
from tests.test_pages import macs


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
LAB = EXAMPLES / "lab" / "before"
IDENTIFY = EXAMPLES / "identification"
XR = EXAMPLES / "xr"
YES = "recorded_native_receipt"


def native(snapshot, device, dataset):
    return next(r for d in snapshot["devices"] if d["name"] == device
                for r in d["results"] if r["dataset"] == dataset)


class SavedCommandReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        cls.root = Path(work.name)
        cls.fleet = (
            Device("floor-01", "192.0.2.11", "cisco_ios", ("version", "arp", "interfaces")),
            Device("core-01", "192.0.2.1", "cisco_nxos", ("ports",)),
        )

        def collect(label, fleet, source, **options):
            out = cls.root / label
            snap = run(fleet, source, out, **options)
            replay = verify(out, expected=digest(encode(snap)))
            if replay != snap:
                raise AssertionError("verified run differs from original result")
            return replay

        with (patch("socket.socket", side_effect=AssertionError("no network")),
              patch("subprocess.Popen", side_effect=AssertionError("no process"))):
            cls.current = collect("current", cls.fleet, Files(LAB))
            cls.current_sha = digest(encode(cls.current))
            cls.retained = collect("retained", cls.fleet, Files(LAB), refresh=cls.root / "current",
                                   selected=["core-01"], expected=cls.current_sha)
            cls.identified = collect("identified", inventory(read_json(IDENTIFY / "inventory.json")),
                                      Files(IDENTIFY / "responses"))
            cls.xr = collect("xr", inventory(read_json(XR / "inventory.json")), Files(XR / "responses"))
            cls.toolkit = collect("toolkit", cls.fleet, Files(LAB, toolkit=True))

            responses = cls.root / "responses"
            folders = {name: responses / name for name in ("test-device", "test-peer")}
            for folder in folders.values():
                folder.mkdir(parents=True)
            (folders["test-device"] / "version.txt").write_bytes((LAB / "core-01/version.txt").read_bytes())
            (folders["test-device"] / "mac.txt").write_bytes(b"% Invalid input detected\n")
            cls.incomplete = collect("incomplete", [Device(
                "test-device", "192.0.2.31", "cisco_ios", ("arp", "mac"),
            )], Files(responses))
            cls.unconfirmed = collect("unconfirmed", [Device(
                "test-device", "192.0.2.31", "cisco_ios", ("version", "arp"), confirm_platform=True,
            )], Files(responses))
            cls.confirmed = collect("confirmed", [Device(
                "floor-01", "192.0.2.11", "cisco_ios", ("version", "arp"), confirm_platform=True,
            )], Files(LAB))

            paged_devices = [Device(name, f"192.0.2.{i}", "cisco_ios", ("mac",))
                             for i, name in enumerate(folders, 41)]
            (folders["test-device"] / "mac.txt").write_bytes(macs(PAGE_ROWS + 7))
            (folders["test-peer"] / "mac.txt").write_bytes(macs(3))
            cls.paged = collect("paged", paged_devices, Files(responses))

            class Cut(Files):
                def collect(self, device, limit, stop):
                    if device.name == "test-peer":
                        raise RuntimeError("fixture stops after the first device")
                    yield from super().collect(device, limit, stop)

            try:
                run(paged_devices, Cut(responses), cls.root / "cut", workers=1)
            except RuntimeError:
                pass
            else:
                raise AssertionError("offline fixture should stop")
            recover(cls.root / "cut", cls.root / "recovered")
            cls.recovered = verify(cls.root / "recovered")
            cls.continued = collect("continued", paged_devices, Files(responses),
                                    resume=cls.root / "recovered")
            build_apic_demo(cls.root / "controller")
            cls.provider = verify(cls.root / "controller")

    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("no network")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("no process")))

    def test_exact_stage_links_and_no_raw_or_value_disclosure(self):
        before = encode(self.current)
        source = self.root / "current"
        old_read = Path.read_bytes

        def read(path):
            if path.is_relative_to(source):
                raise AssertionError("inspection must not read raw or snapshot files")
            return old_read(path)

        with patch.object(Path, "read_bytes", new=read):
            result = inspect_saved_command(self.current, "floor-01", "arp", native_row=2)
            self.assertEqual(result, inspect_saved_command(self.current, "floor-01", "arp", native_row=2))
        self.assertEqual((result["schema"], result["kind"], result["status"], result["reason"]),
                         (1, "saved_command_receipt", YES, "parsed_saved_body"))
        self.assertEqual(result["profile"]["selection"], "declared_only")
        self.assertEqual(result["origin"], {"basis": "current", "snapshot": self.current["id"],
                                           "snapshot_sha256": None})
        reader = result["installed_reader"]
        self.assertEqual(reader["entry_id"], "fixed/cisco_ios/arp")
        self.assertEqual((reader["catalog_command"], reader["command_binding"]),
                         ("show ip arp", "observed_files_literal"))
        self.assertEqual(reader["source_index_sha256"], operation_sources.INDEX_SHA256)
        template, = reader["configured_templates"]
        self.assertEqual(template["sha256"], digest((files("ntc_templates") / "templates"
                                                      / template["name"]).read_bytes()))
        row = native(self.current, "floor-01", "arp")
        self.assertEqual(result["saved_result"]["raw_sha256"], digest((source / "raw/0-arp.bin").read_bytes()))
        self.assertEqual((result["saved_result"]["device_index"], result["saved_result"]["result_number"],
                          result["saved_result"]["clock"]), (0, 2, "local_processing"))
        self.assertEqual(result["native_table"]["row_number"], 2)
        self.assertEqual(result["native_table"]["recorded_nonempty_fields"],
                         [k for k in reader["field_names"] if row["rows"][1].get(k)])
        rendered = json.dumps(result)
        for value in ("192.0.2.1", "0200.0000.0001", "Vlan10", str(source)):
            self.assertNotIn(value, rendered)
        self.assertEqual(encode(self.current), before)

    def test_fixed_nexus_and_xr_commands_and_dynamic_scope_are_separate(self):
        nx = inspect_saved_command(self.current, "core-01", "ports", native_row=1)
        self.assertEqual((nx["status"], nx["installed_reader"]["entry_id"],
                          nx["installed_reader"]["catalog_command"]),
                         (YES, "fixed/cisco_nxos/ports", "show interface status"))
        self.assertEqual(nx["saved_result"]["device_index"], 1)
        self.assertIn("port", nx["native_table"]["recorded_nonempty_fields"])
        self.assertNotIn("Eth1/1", json.dumps(nx))
        xr = inspect_saved_command(self.xr, "metro-01", "ip_interfaces", native_row=1)
        self.assertEqual((xr["status"], xr["installed_reader"]["entry_id"]),
                         (YES, "fixed/cisco_xr/ip_interfaces"))
        self.assertEqual(xr["native_table"]["row_count"], 3)
        self.assertEqual(native(self.xr, "metro-01", "routes.blue")["status"], "ok")
        for key in ("routes.blue", "routes.BLUE", "routes.selector", "stp.10"):
            with self.subTest(key=key):
                held = inspect_saved_command(self.xr, "metro-01", key, native_row=1)
                self.assertEqual(held["reason"], "dataset_not_indexed_fixed")
                for field in ("installed_reader", "saved_result", "native_table"):
                    self.assertIsNone(held[field])

    def test_installed_metadata_does_not_replace_unexercised_or_failed_input(self):
        unselected = inspect_saved_command(self.current, "floor-01", "mac")
        missing = inspect_saved_command(self.incomplete, "test-device", "arp")
        failed = inspect_saved_command(self.incomplete, "test-device", "mac")
        self.assertEqual([r["reason"] for r in (unselected, missing, failed)],
                         ["dataset_not_selected", "body_not_recorded", "body_not_accepted"])
        self.assertEqual(unselected["installed_reader"]["command_binding"], "catalog_only")
        self.assertIsNone(unselected["installed_reader"]["catalog_command"])
        self.assertIsNone(unselected["saved_result"])
        self.assertEqual(missing["installed_reader"]["command_binding"], "planned_only")
        self.assertIsNone(missing["installed_reader"]["catalog_command"])
        self.assertEqual(missing["saved_result"]["reason"], "missing_capture")
        self.assertIsNone(missing["saved_result"]["raw_sha256"])
        self.assertEqual(failed["installed_reader"]["catalog_command"], "show mac address-table")
        self.assertEqual(failed["saved_result"]["reason"], "command_rejected")
        self.assertEqual(failed["saved_result"]["raw_sha256"], digest(b"% Invalid input detected\n"))
        self.assertTrue(all(r["native_table"] is None for r in (unselected, missing, failed)))

    def test_configured_multiple_templates_order_is_not_an_execution_trace(self):
        review = inspect_saved_command(self.current, "floor-01", "modules", native_row=1)
        self.assertEqual(review["reason"], "dataset_not_selected")
        reader = review["installed_reader"]
        self.assertEqual(reader["resource_scope"], "installed_configuration_not_execution_trace")
        expected = operation_sources.entries(operation_sources.catalog())["fixed/cisco_ios/modules"]
        self.assertEqual(reader["configured_templates"],
                         [{"name": t["name"], "sha256": t["sha256"]} for t in expected["templates"]])
        self.assertEqual(len(reader["configured_templates"]), 4)
        self.assertIsNone(review["saved_result"])
        self.assertIsNone(review["native_table"])
        self.assertIsNone(reader["catalog_command"])

    def test_saved_profile_decision_not_substituted_by_family_or_planned_label(self):
        selected = inspect_saved_command(self.identified, "floor-01", "arp")
        self.assertEqual((selected["status"], selected["profile"]["declared"],
                          selected["profile"]["effective"], selected["profile"]["selection"]),
                         (YES, "auto", "cisco_ios", "auto_selected"))
        self.assertEqual(selected["profile"]["version_raw_sha256"],
                         native(self.identified, "floor-01", "version")["sha256"])
        confirmed = inspect_saved_command(self.confirmed, "floor-01", "arp")
        self.assertEqual((confirmed["status"], confirmed["profile"]["selection"]),
                         (YES, "confirmed"))
        mismatch = inspect_saved_command(self.unconfirmed, "test-device", "arp")
        self.assertEqual(mismatch["reason"], "required_version_decision_not_accepted")
        self.assertIsNone(mismatch["profile"]["effective"])
        self.assertEqual(mismatch["profile"]["recorded_platform"], "cisco_ios")
        self.assertEqual(mismatch["profile"]["version_reason"], "platform_mismatch")
        self.assertEqual(mismatch["saved_result"]["status"], "skipped")
        self.assertIsNone(mismatch["installed_reader"]["catalog_command"])
        unresolved = inspect_saved_command(self.identified, "mixed-01", "version")
        self.assertEqual(unresolved["reason"], "profile_unresolved")
        self.assertIsNone(unresolved["installed_reader"])
        self.assertEqual(unresolved["saved_result"]["status"], "failed")
        self.assertEqual(unresolved["saved_result"]["reason"], "ambiguous_platform")

    def test_only_current_direct_files_are_in_scope(self):
        controls = (
            (self.toolkit, "floor-01", "arp", "requires_current_files", "unsupported"),
            (self.retained, "floor-01", "arp", "earlier_or_recovered", "retained"),
            (self.recovered, "test-device", "mac", "earlier_or_recovered", "recovery"),
            (self.continued, "test-device", "mac", "earlier_or_recovered", "continued"),
        )
        for snap, device, dataset, reason, basis in controls:
            with (self.subTest(basis=basis),
                  patch("relaymap.operation_sources.catalog", side_effect=AssertionError("unsupported source"))):
                output = inspect_saved_command(snap, device, dataset, native_row=1)
            self.assertEqual((output["reason"], output["origin"]["basis"]), (reason, basis))
            self.assertIsNone(output["saved_result"])
            self.assertIsNone(output["installed_reader"])
            self.assertIsNone(output["native_table"])
        earlier = inspect_saved_command(self.retained, "floor-01", "arp")
        self.assertEqual((earlier["origin"]["snapshot"], earlier["origin"]["snapshot_sha256"]),
                         (self.current["id"], self.current_sha))
        recovery = inspect_saved_command(self.recovered, "test-device", "mac")
        self.assertEqual(recovery["origin"]["snapshot"], self.recovered["recovered_from"])
        refreshed = inspect_saved_command(self.retained, "core-01", "ports")
        self.assertEqual(refreshed["status"], YES)
        cont_fresh = inspect_saved_command(self.continued, "test-peer", "mac")
        self.assertEqual((cont_fresh["status"], cont_fresh["origin"]["basis"]), (YES, "current"))
        provider = inspect_saved_command(self.provider, "not-a-direct-files-device", "ports")
        self.assertEqual(provider["reason"], "requires_direct_schema3")
        self.assertIsNone(provider["installed_reader"])

    def test_paged_count_no_reads_one_requested_page_and_tamper_refusal(self):
        page_load = PagedRows._load
        visited = []

        def load(rows, page):
            visited.append(page.name)
            return page_load(rows, page)

        with (patch.object(PagedRows, "__iter__", side_effect=AssertionError("no full rows walk")),
              patch.object(PagedRows, "_load", new=load)):
            overview = inspect_saved_command(self.paged, "test-device", "mac")
            outside = inspect_saved_command(self.paged, "test-device", "mac", native_row=PAGE_ROWS + 8)
            self.assertEqual(visited, [])
            page = inspect_saved_command(self.paged, "test-device", "mac", native_row=PAGE_ROWS + 1)
        self.assertEqual((overview["native_table"]["storage"], overview["native_table"]["row_count"]),
                         ("paged", PAGE_ROWS + 7))
        self.assertIsNone(overview["native_table"]["recorded_nonempty_fields"])
        self.assertEqual(outside["reason"], "native_row_out_of_range")
        self.assertEqual(page["native_table"]["row_number"], PAGE_ROWS + 1)
        self.assertIn("destination_address", page["native_table"]["recorded_nonempty_fields"])
        self.assertEqual(visited, ["0-mac-1.json.gz"])
        tampered = self.root / "paged" / "tables" / visited[0]
        data = tampered.read_bytes()
        try:
            tampered.write_bytes(data[:-1])
            with self.assertRaises(ValueError):
                inspect_saved_command(self.paged, "test-device", "mac", native_row=PAGE_ROWS + 1)
        finally:
            tampered.write_bytes(data)

    def test_catalog_or_template_post_replay_mutation_withholds_output(self):
        old_read = Path.read_bytes
        before = inspect_saved_command(self.current, "floor-01", "arp")
        for changed in ("source-index.json", "cisco_ios_show_ip_arp.textfsm"):
            def edit(path):
                body = old_read(path)
                return body + b"\n" if path.name == changed else body

            with self.subTest(changed=changed), patch.object(Path, "read_bytes", new=edit):
                held = inspect_saved_command(self.current, "floor-01", "arp", native_row=1)
            self.assertEqual(held["reason"], "installed_catalog_unavailable")
            self.assertIsNone(held["installed_reader"])
            self.assertIsNone(held["native_table"])
            self.assertEqual(held["saved_result"], before["saved_result"])

    def test_exact_input_validation_and_model_shape_fail_safe(self):
        for device, dataset, number in (
            ("FLOOR-01", "arp", None), ("unknown", "arp", None),
            ("../../floor-01", "arp", None), ("floor-01", "show ip arp", None),
            ("floor-01", "../arp", None), ("floor-01", "arp..last", None),
            ("floor-01", "arp", True), ("floor-01", "arp", 0),
            ("floor-01", "arp", str(1)), ("floor-01", "arp", MAX_NATIVE_ROW + 1),
        ):
            with self.subTest(device=device, dataset=dataset, row=number), self.assertRaises(ValueError):
                inspect_saved_command(self.current, device, dataset, native_row=number)
        model = deepcopy(self.current)
        row = native(model, "floor-01", "arp")
        row["command"] = "not the registered label"
        held = inspect_saved_command(model, "floor-01", "arp")
        self.assertEqual(held["reason"], "saved_plan_result_mismatch")
        self.assertNotIn(row["command"], json.dumps(held))
        row["command"] = native(self.current, "floor-01", "arp")["command"]
        row["rows"] = [{"not_a_catalog_field": "PRIVATE-ROW-VALUE"}]
        held = inspect_saved_command(model, "floor-01", "arp", native_row=1)
        self.assertEqual(held["reason"], "native_row_has_no_recorded_indexed_fields")
        self.assertNotIn("PRIVATE-ROW-VALUE", json.dumps(held))
        # Result-shape control only: the actual IOS ARP reader is not asserted
        # to accept empty input or to prove an empty live table.
        row["rows"] = []
        empty = inspect_saved_command(model, "floor-01", "arp")
        self.assertEqual((empty["status"], empty["reason"], empty["native_table"]["row_count"]),
                         (YES, "accepted_empty_saved_body", 0))
        absent = inspect_saved_command(model, "floor-01", "arp", native_row=1)
        self.assertEqual(absent["reason"], "native_row_out_of_range")


if __name__ == "__main__":
    unittest.main()
