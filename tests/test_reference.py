"""Offline source validation and preservation of the evidence boundary."""

import copy
import csv
import gc
import io
import json
import os
import queue
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop, reference, reference_arp, reference_input
from relaymap.catalog import COMMANDS
from relaymap.cli import main
from relaymap.engine import digest, encode, verify
from relaymap.reference_match import (
    PROFILE_LABELS,
    compare_value,
    match_devices,
    serial_key,
)
from relaymap.workspace import build_lab, build_manager_demo, build_scope_demo

FIXTURES = Path(__file__).resolve().parents[1] / "examples" / "lab" / "reference"
INVENTORY = FIXTURES / "devices.csv"
DETAIL = FIXTURES / "core.json"
BASE = json.loads(DETAIL.read_bytes())
CORE = {
    "hostname": "core-01",
    "vendor": "cisco",
    "family": "nx-os",
    "model": "C9396PX",
    "loginIpv4": BASE["ip"],
    "snHw": BASE["sn"]["snHw"],
    "version": "6.1(2)I3(1)",
}


def table(*rows):
    return reference_input.inventory_bytes(encode(list(rows)))


def detail(**edits):
    return reference_input.device_bytes(encode({**BASE, **edits}))


class InputTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline inputs only"))
        )

    def test_both_csv_styles_json_bom_and_unknown_columns(self):
        keys = list(CORE)
        original = table(CORE)["rows"]
        canonical = (
            "\ufeff" + ",".join(keys) + "\r\n" + ",".join(CORE.values()) + "\r\n"
        ).encode()
        self.assertEqual(reference_input.inventory_bytes(canonical)["rows"], original)
        titled = reference_input.inventory_bytes(INVENTORY.read_bytes())
        self.assertEqual({k: titled["rows"][0][k] for k in keys}, CORE)
        self.assertEqual(len(titled["rows"]), 6)
        source = table(dict(CORE, sn="PRIVATE", credentialsId="PRIVATE"))
        self.assertEqual(source["rows"], original)
        self.assertEqual(source["unprojected"], 2)
        self.assertNotIn("PRIVATE", str(source))
        self.assertEqual(
            reference_input.inventory_bytes(b"\xef\xbb\xbf" + encode([CORE]))["rows"],
            original,
        )
        quoted = (
            b'"Hostname","Login IP","Serial Number"\n"edge, west",192.0.2.11,"X""1"\n\n'
        )
        self.assertEqual(
            reference_input.inventory_bytes(quoted)["rows"][0]["hostname"], "edge, west"
        )

    def test_isolated_sn_or_name_does_not_supply_hardware_serial(self):
        self.assertIsNone(
            table({"hostname": "a", "loginIpv4": "192.0.2.21", "sn": "SIMEDGE0021"})[
                "rows"
            ][0]["snHw"]
        )
        self.assertIsNone(detail(sn={"sn": "SIMCORE0001"})["snHw"])
        with self.assertRaisesRegex(ValueError, "columns"):
            table({"hostname": "a", "sn": "only"})

    def test_invalid_ambiguous_or_mixed_inputs_fail_without_echo(self):
        for body in [
            b"",
            b"\xff",
            b"\x00",
            b"{}",
            b"[]",
            b"[null]",
            b'[{"hostname":"SECRET","hostname":"b","snHw":"x"}]',
            b'[{"hostname":"SECRET","snHw":"x","sn":{"sn":1,"sn":2}}]',
            b'[{"hostname":"SECRET","snHw":"x","sn":NaN}]',
            b'[{"hostname":"SECRET","snHw":"x","sn":1e9999}]',
            b"Hostname,Login IP,Login IP\nSECRET,1,1",
            b"Hostname,loginIpv4\nSECRET,192.0.2.21",
            b"Hostname,Login IP\nSECRET",
            b'Hostname,Login IP\n"SECRET,192.0.2.21',
            b"hostname,snHw\nSECRET,xx,zz",
            b"hostname,snHw\nSECRET,\x01",
            b"hostname, snHw\nSECRET,abc",
            b"hostname,snHw,\nSECRET,xyz,1",
            encode([dict(CORE, hostname=["SECRET"])]),
            encode([dict(CORE, snHw="SECRET" * 90)]),
            encode([dict(CORE, version="\ud800")]),
        ]:
            with self.subTest(length=len(body)), self.assertRaises(ValueError) as exc:
                reference_input.inventory_bytes(body)
            self.assertNotIn("SECRET", str(exc.exception))

    def test_documented_inventory_titles_and_duplicate_bindings(self):
        body = b"Hostname,Login IPv4,Login IPv6,Serial Number\nleaf,192.0.2.12,2001:db8::12,SIM12\n"
        (row,) = reference_input.inventory_bytes(body)["rows"]
        self.assertEqual(
            (row["loginIpv4"], row["loginIpv6"]), ("192.0.2.12", "2001:db8::12")
        )
        with self.assertRaisesRegex(ValueError, "multiple headings"):
            reference_input.inventory_bytes(body.replace(b"Login IPv6", b"Login IP"))

    def test_ipv6_canonical_ipv4_family_and_invalid_addresses(self):
        result = table(dict(CORE, loginIpv6="2001:0db8:0:0:0:0:0:01"))
        self.assertEqual(result["rows"][0]["loginIpv6"], "2001:db8::1")
        for key, value in [
            ("loginIpv4", "::1"),
            ("loginIpv6", "192.0.2.11"),
            ("loginIpv6", "fe80::2%3"),
            ("loginIpv6", "::ffff:192.0.2.11"),
            ("loginIpv4", "224.1.1.1"),
            ("loginIpv4", "0.0.0.0"),
            ("loginIpv4", "192.0.2.11/24"),
            ("loginIpv4", "host.example"),
        ]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                table({**CORE, key: value})

    def test_device_requires_published_shape_and_types(self):
        for data in [
            None,
            [],
            {},
            {"isLoggedIn": True},
            dict(BASE, isLoggedIn=1),
            dict(BASE, timestamp=True),
            dict(BASE, timestamp=-1),
            dict(BASE, sn="x"),
            dict(BASE, versionDetail=[]),
            dict(BASE, arp={}),
            dict(BASE, arp=[{}]),
            dict(BASE, arp=[False]),
            dict(BASE, arp=[{"ip": "2001:db8::11"}]),
        ]:
            with self.subTest(kind=type(data)), self.assertRaises(ValueError):
                reference_input.device_bytes(encode(data))
        row = detail(arp=[{"ip": "192.0.2.11", "mac": "not available"}])
        self.assertIsNone(row["arp"][0]["mac"])

    def test_bounded_files_rows_aggregation_and_duplicate_content(self):
        for field, value in [
            ("MAX_BYTES", 100),
            ("TOTAL_BYTES", INVENTORY.stat().st_size + 1),
            ("MAX_DETAILS", 0),
            ("MAX_INVENTORY", 2),
        ]:
            with (
                patch.object(reference_input, field, value),
                self.assertRaises(ValueError),
            ):
                reference_input.read_sources(INVENTORY, [DETAIL])
        with self.assertRaises(ValueError):
            reference_input.device_bytes(DETAIL.read_bytes(), 4)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            reference_input.read_sources(INVENTORY, [DETAIL, DETAIL])
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            reference_input.read_sources(INVENTORY, expected="0" * 64)

    def test_relative_path_components_are_checked_before_normalization(self):
        child = self.root / "child"
        child.mkdir()
        source = self.root / "devices"
        source.write_bytes(INVENTORY.read_bytes())
        parsed = reference_input.read_sources(child / ".." / source.name)
        self.assertEqual(parsed, reference_input.read_sources(INVENTORY))
        with self.assertRaises(OSError):
            reference_input.read_sources(self.root / "missing" / ".." / source.name)
        with self.assertRaises(ValueError):
            reference_input.read_sources(self.root / "devices:extra")
        os.link(source, self.root / "hardlinked")
        with self.assertRaises(ValueError):
            reference_input.read_sources(source)

    def test_version_and_name_comparisons_and_placeholders(self):
        for value in (
            "-",
            "",
            "n/A",
            "UNKNOWN",
            "unknown serial number",
            "000-000",
            "None",
            "Undefined",
            None,
            "---",
        ):
            self.assertIsNone(serial_key(value))
        self.assertEqual(serial_key("AbC"), "AbC")
        self.assertEqual(
            compare_value("hostname", "leaf", ["LEAF", "leaf.example"]), "agree"
        )
        self.assertEqual(
            compare_value("hostname", "leaf", ["leaf.example"]), "different"
        )
        self.assertEqual(
            compare_value("hostname", "leaf", ["leaf", "leaf2"]), "ambiguous"
        )
        self.assertEqual(compare_value("model", "C1", ["c1"]), "different")
        self.assertEqual(compare_value("model", "C1", ["C1", "C2"]), "ambiguous")
        self.assertEqual(compare_value("version", None, ["1"]), "unknown")
        self.assertEqual(compare_value("version", "N/A", ["N/A"]), "unknown")
        self.assertEqual(compare_value("model", "device", ["unknown"]), "unknown")
        self.assertEqual(set(PROFILE_LABELS), set(COMMANDS))
        self.assertEqual(
            len({s for values in PROFILE_LABELS.values() for s in values}), 23
        )


class ReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.store = Path(temp.name)
        cls.demo = cls.store / "reference"
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            cls.receipt = reference.build_demo(cls.demo)
            cls.folder = cls.demo / "run"
            cls.snapshot = verify(cls.folder)
            cls.inventory, cls.files = reference_input.read_sources(INVENTORY, [DETAIL])

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        self.current = copy.deepcopy(self.snapshot)
        self.core = self.current["devices"][0]
        self.arp = next(t for t in self.core["results"] if t["dataset"] == "arp")

    def match(self, *records):
        return match_devices(self.current, table(*records)["rows"])[0]

    def test_example_reproduces_original_inputs_and_rows(self):
        self.assertEqual(reference.verify_reference(self.demo), self.receipt)
        self.assertEqual(
            self.receipt["snapshot_sha256"],
            digest((self.folder / "snapshot.json").read_bytes()),
        )
        self.assertEqual(
            self.receipt["inventory_sha256"], digest(INVENTORY.read_bytes())
        )
        self.assertEqual(self.receipt["device_sha256"], [digest(DETAIL.read_bytes())])
        output = reference.compare(self.current, self.inventory, self.files)
        self.assertEqual(encode(output), (self.demo / "comparison.json").read_bytes())
        s = output["summary"]
        self.assertEqual(
            s["outcomes"],
            {"paired": 3, "conflict": 1, "reference_only": 1, "tentative": 1},
        )
        self.assertEqual(
            s["arp"],
            {
                "agree": 2,
                "mac_different": 1,
                "interface_different": 1,
                "reference_only": 1,
                "local_only": 2,
            },
        )
        self.assertEqual(s["fields"], {"agree": 7, "unknown": 1, "different": 1})
        self.assertTrue(s["review"])
        self.assertEqual(output["arp"][1]["local"]["sha256"], self.arp["sha256"])
        self.assertEqual(output["arp"][1]["local"]["row"], 2)
        self.assertEqual(output["arp"][1]["file"], 1)
        self.assertEqual(output["arp"][1]["reference"]["row"], 2)

    def test_disjoint_keys_never_promote_one_record(self):
        (entry,) = self.match(dict(CORE, snHw="SIMEDGE0021"))
        self.assertEqual(entry["by_address"], ["core-01"])
        self.assertEqual(entry["by_serial"], ["border-01"])
        self.assertEqual(entry["reason"], "keys_point_to_different_devices")
        self.assertFalse(entry["fields"])
        self.assertIsNone(entry["device"])
        for edits, status in [
            ({"snHw": "SIMCHANGED"}, "conflict"),
            ({"snHw": "simcore0001"}, "conflict"),
            ({"loginIpv4": "192.0.2.150"}, "conflict"),
            ({"snHw": None}, "tentative"),
            ({"loginIpv4": None}, "tentative"),
            ({"snHw": None, "loginIpv4": None}, "unresolved"),
            ({"snHw": "unknown", "loginIpv4": "192.0.2.250"}, "reference_only"),
        ]:
            (result,) = self.match({**CORE, **edits})
            self.assertEqual(result["status"], status)
            self.assertIsNone(result["device"])

    def test_duplicate_reference_address_or_serial_withheld_on_both_rows(self):
        for other in (
            dict(CORE, snHw="DIFFERENT"),
            dict(CORE, loginIpv4="192.0.2.47"),
            CORE,
        ):
            result = self.match(CORE, other)
            self.assertEqual([r["status"] for r in result], ["ambiguous"] * 2)
            self.assertFalse(any(r["device"] for r in result))

    def test_duplicate_local_serial_and_multiserial_are_ambiguous(self):
        extra = copy.deepcopy(self.core)
        extra["name"] = "second"
        extra["host"] = "192.0.2.80"
        self.current["devices"].append(extra)
        self.assertEqual(self.match(CORE)[0]["status"], "ambiguous")
        self.current["devices"].pop()
        item = next(r for r in self.core["results"] if r["dataset"] == "version")
        item["rows"][0]["serial"] = ["SIMCORE0001", "SECOND"]
        self.assertEqual(self.match(CORE)[0]["reason"], "multiple_local_serials")
        self.assertEqual(
            self.match(dict(CORE, snHw="SECOND"))[0]["status"], "ambiguous"
        )

    def test_private_address_collision_does_not_cross_controller_or_ip_families(self):
        self.core["host"] = "2001:db8::1"
        paired = self.match(dict(CORE, loginIpv6="2001:0db8::01"))[0]
        self.assertEqual(paired["device"], "core-01")
        self.assertEqual(
            self.match(dict(CORE, loginIpv6="2001:db8::1", loginIpv4="192.0.2.21"))[0][
                "status"
            ],
            "ambiguous",
        )
        manager = build_manager_demo(self.root / "manager")
        data = reference.compare(manager, self.inventory, self.files)
        self.assertEqual(data["summary"]["paired"], 0)
        self.assertTrue(
            all(
                d["relation"] == "controller" and d["login_ip"] is None
                for d in data["local"]
            )
        )
        self.assertFalse(data["arp"])

    def test_known_profile_difference_is_context_and_no_decision_input(self):
        for label, profile in [
            ("ios", "different"),
            ("nx-os", "compatible"),
            ("", "unknown"),
        ]:
            (d,) = self.match(dict(CORE, family=label))
            self.assertEqual((d["status"], d["profile_review"]), ("paired", profile))
        self.assertEqual(self.current, self.snapshot)

    def test_full_agreement_requires_values_and_profile_and_complete_local_scope(self):
        self.current["devices"] = [self.core]
        for edits, review in [
            ({}, False),
            ({"version": None}, True),
            ({"vendor": None}, True),
            ({"hostname": "different"}, True),
            ({"family": "ios"}, True),
        ]:
            data = reference.compare(self.current, table({**CORE, **edits}), [])
            self.assertEqual(data["summary"]["review"], review)
        self.core["status"] = "partial"
        self.assertTrue(
            reference.compare(self.current, table(CORE), [])["summary"]["review"]
        )
        self.core["results"] = []
        self.assertEqual(self.match(CORE)[0]["status"], "unobserved")

    def test_exclusions_are_distinct_from_earlier_and_recovery_records(self):
        selected = build_scope_demo(self.root / "filtered")
        report = reference.compare(selected, self.inventory, self.files)
        self.assertEqual(report["summary"]["outcomes"]["excluded"], 2)
        self.assertTrue(
            all(
                r["source_snapshot"] is None
                for r in report["local"]
                if r["condition"] == "excluded"
            )
        )
        build_lab(self.root / "refresh", refresh=True)
        recent = verify(self.root / "refresh" / "after")
        data = reference.compare(recent, self.inventory, self.files)
        self.assertEqual(data["summary"]["outcomes"]["retained"], 2)
        self.current["source"] = "recovery"
        self.assertEqual(self.match(CORE)[0]["status"], "recovered")
        self.current["continuation"] = {
            "retained": {"0": "a" * 64},
            "parent_id": "a" * 32,
            "parent_sha256": "a" * 64,
        }
        self.assertEqual(self.match(CORE)[0]["status"], "continued")

    def test_details_with_conflicting_inputs_no_unconditional_arp(self):
        for change, status in [
            ({"isLoggedIn": False}, "login_unconfirmed"),
            ({"ip": "192.0.2.147"}, "outside_reference"),
            ({"sn": {"sn": "SIMCORE0001"}}, "missing_hardware_serial"),
            ({"sn": {"snHw": "OTHER"}}, "serial_conflict"),
            ({"versionDetail": {"version": "other"}}, "inventory_content_differs"),
            ({"arp": []}, "reference_table_empty"),
        ]:
            data = reference.compare(self.current, self.inventory, [detail(**change)])
            self.assertEqual(data["files"][0]["status"], status)
            self.assertFalse(data["arp"])
        self.assertEqual(
            reference.compare(
                self.current,
                table(CORE),
                [
                    reference_input.device_bytes(
                        encode({k: v for k, v in BASE.items() if k != "arp"})
                    )
                ],
            )["files"][0]["status"],
            "reference_table_missing",
        )
        for other in [detail(timestamp=1), detail(ip="192.0.2.21")]:
            data = reference.compare(self.current, self.inventory, [detail(), other])
            self.assertEqual(
                {d["status"] for d in data["files"]}, {"duplicate_detail_key"}
            )
            self.assertFalse(data["arp"])
        authority = table(dict(CORE, snHw=""))
        self.assertEqual(
            reference.compare(self.current, authority, [detail()])["files"][0][
                "status"
            ],
            "pairing_withheld",
        )

    def test_missing_or_unparsed_local_arp_is_unknown(self):
        self.arp["status"] = "failed"
        self.assertEqual(
            reference.compare(self.current, table(CORE), [detail()])["files"][0][
                "status"
            ],
            "local_table_unavailable",
        )
        self.core["results"].remove(self.arp)
        data = reference.compare(self.current, table(CORE), [detail()])
        self.assertEqual(data["files"][0]["status"], "local_table_not_selected")
        self.assertFalse(data["arp"])

    def test_identical_absent_mac_or_interface_values_never_pass(self):
        for mac, interface in [
            ("0000.0000.0000", "Vlan10"),
            ("ffff.ffff.ffff", "Vlan10"),
            ("0200.0000.0011", "unknown"),
        ]:
            self.arp["rows"][0].update(mac_address=mac, interface=interface)
            entry = {**BASE["arp"][0], "mac": mac, "intL3Name": interface}
            report = reference.compare(self.current, table(CORE), [detail(arp=[entry])])
            self.assertEqual(report["arp"][0]["status"], "unknown")

    def test_repeated_arp_does_not_zip_or_take_first(self):
        item = BASE["arp"][0]
        for rows in ([item], [item, item]):
            self.arp["rows"] = [self.arp["rows"][0]] * 2
            data = reference.compare(self.current, table(CORE), [detail(arp=rows)])
            self.assertEqual(data["summary"]["arp"], {"ambiguous": 2 + len(rows)})
            self.assertTrue(
                all(bool(r["reference"]) != bool(r["local"]) for r in data["arp"])
            )

    def test_scoped_or_unresolved_mac_does_not_agree(self):
        self.arp["rows"][0]["vrf"] = "BLUE"
        data = reference.compare(self.current, table(CORE), [detail()])
        self.assertEqual(data["arp"][0]["status"], "scope_unknown")
        self.arp["rows"][0]["vrf"] = ""
        self.arp["rows"][0]["mac_address"] = ""
        data = reference.compare(self.current, table(CORE), [detail()])
        self.assertEqual(data["arp"][0]["status"], "unknown")
        with (
            patch.object(reference_arp, "MAX_ARP", 1),
            self.assertRaisesRegex(ValueError, "limit"),
        ):
            reference.compare(self.current, table(CORE), [detail()])

    def test_non_projected_network_and_secret_fields_are_absent_from_artifacts(self):
        source = self.root / "private-inventory.json"
        original = {
            **CORE,
            "sn": "SENSITIVE-SYNTHETIC",
            "hostname": "=SYNTHETIC",
            "siteName": "</script><em>simulation</em>",
            "attributes": {"marker": "SENSITIVE-SYNTHETIC"},
        }
        source.write_bytes(encode([original]))
        record = self.root / "private-device.json"
        record.write_bytes(
            encode(
                {
                    **BASE,
                    "credentialsId": "SENSITIVE-SYNTHETIC",
                    "logFile": "SENSITIVE-SYNTHETIC",
                    "vTaskId": "SENSITIVE-SYNTHETIC",
                }
            )
        )
        destination = self.root / "out"
        result = reference.build_reference(destination, self.folder, source, [record])
        self.assertEqual(
            reference.verify_reference(destination, self.folder, source, [record]),
            result,
        )
        for path in destination.iterdir():
            raw = path.read_bytes()
            self.assertNotIn(b"SENSITIVE-SYNTHETIC", raw)
            self.assertNotIn(source.name.encode(), raw)
            self.assertNotIn(record.name.encode(), raw)
        self.assertNotIn(b"</script><em>", (destination / "report.html").read_bytes())
        parsed = list(
            csv.DictReader(
                io.StringIO((destination / "comparison.csv").read_text("utf-8-sig"))
            )
        )
        self.assertEqual(parsed[0]["Reference name"], "'=SYNTHETIC")
        self.assertEqual(parsed[0]["Name comparison"], "different")
        # The original digest also binds omitted cells.
        source.write_bytes(encode([{**original, "sn": "OTHER"}]))
        with self.assertRaises(ValueError):
            reference.verify_reference(destination, self.folder, source, [record])

    def test_digest_pins_verification_and_folder_reuse_refusal(self):
        out = self.root / "report"
        files = (self.folder, INVENTORY, [DETAIL])
        for name in ("inventory_sha256", "snapshot_sha256"):
            with self.assertRaises(ValueError):
                reference.build_reference(out, *files, **{name: "0" * 64})
            self.assertFalse(out.exists())
        anchors = {k: self.receipt[k] for k in ("inventory_sha256", "snapshot_sha256")}
        built = reference.build_reference(out, *files, **anchors)
        self.assertEqual(built, self.receipt)
        self.assertEqual(
            built,
            reference.verify_reference(
                out, *files, expected=built["receipt_sha256"], **anchors
            ),
        )
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            reference.verify_reference(out, *files, expected="0" * 64)
        with self.assertRaises(FileExistsError):
            reference.build_reference(out, *files)
        with self.assertRaises(ValueError):
            reference.verify_reference(out, self.folder, None)
        with self.assertRaises(ValueError):
            reference.verify_reference(out, self.folder, INVENTORY)
        self.assertEqual(
            {p.name for p in out.iterdir()},
            set(built["files"]) | {"receipt.json", "receipt.sha256"},
        )

    def test_comparison_report_csv_and_receipt_tamper_and_incomplete_write(self):
        out = self.root / "report"
        files = (self.folder, INVENTORY, [DETAIL])
        result = reference.build_reference(out, *files)
        for name in (*result["files"], "receipt.json", "receipt.sha256"):
            path = out / name
            original = path.read_bytes()
            with self.subTest(artifact=name):
                path.write_bytes(original[:-1] + b"!")
                with self.assertRaises(ValueError):
                    reference.verify_reference(out, *files)
                path.write_bytes(original)
        with (
            patch("relaymap.reference.write", side_effect=OSError("simulation")),
            self.assertRaises(OSError),
        ):
            reference.build_reference(self.root / "partial", *files)
        with self.assertRaises(FileNotFoundError):
            reference.verify_reference(self.root / "partial", *files)
        self.assertFalse((self.root / "partial" / "receipt.sha256").exists())

    def test_source_changes_with_same_projection_and_sequence_mismatch(self):
        extra = self.root / "another.json"
        extra.write_bytes(
            encode({**BASE, "ip": "192.0.2.250", "sn": {"snHw": "SECOND"}})
        )
        out = self.root / "ordered"
        result = reference.build_reference(out, self.folder, INVENTORY, [DETAIL, extra])
        self.assertEqual(len(result["device_sha256"]), 2)
        with self.assertRaises(ValueError):
            reference.verify_reference(out, self.folder, INVENTORY, [extra, DETAIL])
        extra.write_bytes(extra.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            reference.verify_reference(out, self.folder, INVENTORY, [DETAIL, extra])

    def test_subdirectory_relative_demo_and_cancellation_do_not_seal_partial_comparison(
        self,
    ):
        child = self.root / "sub"
        child.mkdir()
        relative = child / ".." / "local"
        summary = reference.build_demo(relative)
        self.assertEqual(reference.verify_reference(relative), summary)
        stop = threading.Event()
        stop.set()
        with self.assertRaises((InterruptedError, ValueError)):
            reference.build_demo(self.root / "cancel", stop=stop)
        self.assertFalse((self.root / "cancel" / "receipt.sha256").exists())

    def test_cli_exit_codes_and_no_input_exposure(self):
        out = self.root / "compare"
        stdout, stderr = io.StringIO(), io.StringIO()
        files = [str(self.folder), str(INVENTORY), "--device-json", str(DETAIL)]
        with redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(
                main(["reference", "compare", *files, "--out", str(out)]), 2
            )
            self.assertEqual(json.loads(stdout.getvalue()), self.receipt)
            self.assertEqual(
                main(
                    [
                        "reference",
                        "verify",
                        str(out),
                        *files,
                        "--expected",
                        self.receipt["receipt_sha256"],
                    ]
                ),
                0,
            )
            self.assertEqual(
                main(["reference", "verify", str(out), *files, "--expected", "0" * 64]),
                1,
            )
        self.assertNotIn(str(self.folder), stdout.getvalue() + stderr.getvalue())
        self.assertIn("mismatch", stderr.getvalue())

    def test_operator_worker_rechecks_sources_before_open(self):
        for mode in (desktop.REFERENCE, desktop.REFERENCE_DEMO):
            q = queue.Queue()
            req = (mode, self.folder, INVENTORY, self.root, (DETAIL,))
            desktop.worker(q, threading.Event(), request=req)
            self.assertEqual(q.get_nowait()[0], "checking")
            event, (folder, paired, total, review) = q.get_nowait()
            self.assertEqual((event, paired, total, review), ("comparison", 3, 6, True))
            if mode == desktop.REFERENCE_DEMO:
                desktop.worker(q, threading.Event(), existing=folder)
                self.assertEqual(q.get_nowait()[0], "comparison")
                (folder / "core.json").write_bytes(b"{}")
                desktop.worker(q, threading.Event(), existing=folder)
                self.assertEqual(q.get_nowait()[0], "error")
        q = queue.Queue()
        stop = threading.Event()
        stop.set()
        desktop.worker(q, stop, request=req)
        self.assertEqual(q.get_nowait()[0], "error")


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class ReferenceWindow(unittest.TestCase):
    def setUp(self):
        self.root = desktop.tk.Tk()
        self.root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(self.root.destroy)
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        self.output = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.app = desktop.Desktop(self.root)
        self.app.values["out"].set(str(self.output))

    def test_picker_serializes_order_and_existing_mode_is_unchanged(self):
        app = self.app
        self.assertEqual(app.comparison_kind.get(), desktop.PAIR)
        for mode, request in (
            (desktop.PAIR, desktop.ANALYZE),
            (desktop.REFERENCE_DEMO, desktop.REFERENCE_DEMO),
            (desktop.REFERENCE, desktop.REFERENCE),
        ):
            app.comparison_kind.set(mode)
            app.select(desktop.ANALYZE)
            self.assertTrue(app.comparison_picker.grid_info())
            if mode == desktop.REFERENCE:
                with patch.object(
                    desktop.filedialog,
                    "askopenfilenames",
                    return_value=("second", "first"),
                ):
                    app.pick("ref_files")
            with patch.object(app, "launch") as start:
                app.start()
            payload = start.call_args.kwargs["request"]
            self.assertEqual(payload[0], request)
            self.assertTrue(app.comparison_picker.instate(["disabled"]))
            app.finish("checked")
            self.assertTrue(app.comparison_picker.instate(["readonly"]))
            if mode == desktop.REFERENCE:
                self.assertEqual(payload[-1], ("second", "first"))
                app.pick("ref_files")
                self.assertEqual(app.ref_files, ())
        app.select(desktop.LIVE)
        self.assertFalse(app.comparison_picker.grid_info())

    def test_only_verified_report_is_opened_and_labeled_paired(self):
        app = self.app
        app.comparison_kind.set(desktop.REFERENCE_DEMO)
        app.select(desktop.ANALYZE)
        with patch.object(app, "launch") as start:
            app.start()
        desktop.worker(app.events, app.stop, **start.call_args.kwargs)
        with patch.object(
            desktop.webbrowser, "open_new_tab", return_value=True
        ) as show:
            app.poll()
        show.assert_called_once()
        self.assertTrue(show.call_args.args[0].endswith("/report.html"))
        self.assertIn("3/6 paired", app.status.cget("text"))
        self.assertIn("Review comparison", app.status.cget("text"))
