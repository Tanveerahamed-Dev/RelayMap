"""Synthetic fixed-width Junos hardware tables. See docs/junos-inventory.md."""

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import facts, junos_inventory
from relaymap.catalog import command_for, parse, profile_commands
from relaymap.checks import columns
from relaymap.engine import Files, run, verify
from relaymap.inventory import inventory
from relaymap.jobs import inspect_result

PROFILE = "juniper_junos"
KEY = "inventory"
SERIAL = "0a0b0c0d0e0f"


def fixture(memory, *, serial=SERIAL):
    """Use documentation values and a synthetic serial, never a device log."""
    marker = "BUILTIN" if memory == 4 else ""

    def cells(label, version="", part="", number="", description=""):
        return f"{label:<17}{version:<9}{part:<13}{number:<18}{description}".rstrip(" ")

    return [
        "Hardware inventory:",
        cells("Item", "Version", "Part number", "Serial number", "Description"),
        cells("Chassis", number=serial, description="VSRX"),
        "Midplane",
        "System IO",
        cells("Routing Engine", description=f"VSRX-2CPU-{memory}G memory"),
        cells("FPC 0", part=marker, number=marker, description="FPC"),
        cells("  PIC 0", description="VSRX DPDK GE"),
        "Power Supply 0",
    ]


def body(lines, newline="\n"):
    return (newline.join(lines) + newline).encode("ascii")


def project(raw):
    return parse(PROFILE, KEY, raw)


def nonempty(row):
    return {k: v for k, v in row.items() if v}


class SerialRoles(unittest.TestCase):
    @staticmethod
    def device(index, description, *, serial=None):
        serial = serial or f"AB{index:03d}"
        rows = fixture(8)[:2] + [f"{'Chassis':<39}{serial:<18}{description}"]
        data = body(rows)
        return {
            "platform": PROFILE,
            "name": f"sample-{index}",
            "host": f"192.0.2.{index}",
            "results": [
                {
                    "dataset": KEY,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "status": "ok",
                    "rows": project(data),
                }
            ],
        }

    def test_description_aliases_stay_visible_without_becoming_identity(self):
        for model, word, suffix in (
            ("JNP204 [MX204]", "JNP204", "[MX204]"),
            ("Virtual Chassis", "Virtual", "Chassis"),
        ):
            with self.subTest(model=model):
                devices = [self.device(i, model) for i in (1, 2)]
                for item in devices:
                    [row] = item["results"][0]["rows"]
                    self.assertEqual(row["chassis_serial_number"], word)
                    self.assertEqual(row["chassis_description"], suffix)
                    self.assertEqual(facts.identity(item)["serials"], [])
                    self.assertEqual(list(facts.components(item)), [])
                    self.assertEqual(row["chassis_serial_number"], word)
                info = facts.inventory_facts({"id": "demo", "devices": devices})
                self.assertFalse(info["identity_review"])

    def test_exclusion_is_local_to_the_chassis_role(self):
        device = self.device(1, "Virtual Chassis")
        row = device["results"][0]["rows"][0]
        row["fpc_serial_number"] = "CARD001"
        device["results"].append(
            {
                "dataset": "version",
                "status": "ok",
                "sha256": "c" * 64,
                "rows": [{"serial_number": "DEVICE001"}],
            }
        )
        self.assertEqual(facts.identity(device)["serials"], ["DEVICE001"])
        [part] = list(facts.components(device))
        self.assertEqual((part["label"], part["serials"]), ("fpc", ["CARD001"]))

    def test_real_chassis_values_still_participate_in_collision_review(self):
        devices = [self.device(i, "MX480", serial="SAMPLE01") for i in (1, 2)]
        info = facts.inventory_facts({"id": "demo", "devices": devices})
        self.assertEqual(
            [d["serials"] for d in info["devices"]], [["SAMPLE01"], ["SAMPLE01"]]
        )
        [warning] = info["identity_review"]
        self.assertEqual(
            (warning["kind"], warning["value"]), ("shared_serial", "SAMPLE01")
        )
        self.assertEqual(
            [c["serials"] for c in info["components"]], [["SAMPLE01"], ["SAMPLE01"]]
        )

    def test_malformed_or_placeholder_identifiers_never_combine_into_a_serial(self):
        for value in ("BUILTIN", "unknown", "0", "Virtual", ["label-1", "label-2"]):
            with self.subTest(value=value):
                device = self.device(1, "MX480")
                device["results"][0]["rows"][0]["chassis_serial_number"] = value
                self.assertEqual(facts.identity(device)["serials"], [])
                self.assertFalse(list(facts.components(device)))


class VirtualInventory(unittest.TestCase):
    def test_slot_order_and_all_columns_follow_the_existing_declaration(self):
        self.assertEqual(command_for(PROFILE, KEY), "show chassis hardware")
        keys = columns(PROFILE, KEY)
        self.assertEqual(len(keys), 69)
        for memory in (4, 8):
            with self.subTest(memory=memory):
                values = project(body(fixture(memory)))
                self.assertTrue(all(tuple(row) == tuple(keys) for row in values))
                card = {"fpc_number": "0", "fpc_description": "FPC"}
                if memory == 4:
                    card.update(fpc_part="BUILTIN", fpc_serial_number="BUILTIN")
                self.assertEqual(
                    list(map(nonempty, values)),
                    [
                        {
                            "chassis_serial_number": SERIAL,
                            "chassis_description": "VSRX",
                        },
                        {"re_description": f"VSRX-2CPU-{memory}G memory"},
                        card,
                        {"pic_number": "0", "pic_description": "VSRX DPDK GE"},
                        {"ps_number": "0"},
                    ],
                )

    def test_full_record_survives_supported_line_endings_and_right_padding(self):
        for memory in (4, 8):
            lines = fixture(memory)
            expected = project(body(lines))
            for line_break in ("\n", "\r\n", "\r\r\n"):
                with self.subTest(memory=memory, newline=line_break):
                    self.assertEqual(
                        project(body([s + "  " for s in lines], line_break)), expected
                    )

    def test_no_partial_reordered_or_combined_table_is_accepted(self):
        for memory in (4, 8):
            lines = fixture(memory)
            for index, value in enumerate(lines):
                for altered in (
                    lines[:index] + lines[index + 1 :],
                    lines[:index] + [value] + lines[index:],
                    lines[:index] + [" " + value] + lines[index + 1 :],
                    lines[:index] + [value + " !"] + lines[index + 1 :],
                ):
                    with (
                        self.subTest(memory=memory, row=index),
                        self.assertRaises(ValueError),
                    ):
                        project(body(altered))
            for index in range(1, len(lines)):
                pair = lines.copy()
                pair[index - 1], pair[index] = pair[index], pair[index - 1]
                with self.subTest(swap=index), self.assertRaises(ValueError):
                    project(body(pair))
            for other in (
                lines + lines,
                lines[:-1],
                lines + ["{master:0}"],
                lines + ["--More--"],
            ):
                with self.assertRaises(ValueError):
                    project(body(other))

    def test_ambiguous_cells_and_placeholders_cannot_become_identity(self):
        original = fixture(4)

        def changed(i, new):
            return original[:i] + [new] + original[i + 1 :]

        for sample in (
            fixture(4, serial="0" * 12),
            fixture(4, serial="BUILTIN"),
            fixture(4, serial=SERIAL[:11]),
            fixture(4, serial=SERIAL + "0"),
            fixture(4, serial=SERIAL[:4] + " " + SERIAL[5:]),
            changed(6, fixture(8)[6]),
            changed(5, fixture(8)[5]),
            changed(6, original[6].replace("BUILTIN", "       ", 1)),
            changed(6, original[6].replace("BUILTIN", "OTHER  ")),
            changed(6, original[6].replace("FPC 0", "FPC 1")),
            changed(7, original[7].replace("PIC 0", "PIC 1")),
            changed(7, original[7].lstrip()),
            changed(2, original[2].replace(" " + SERIAL, SERIAL + " ")),
            [" ".join(row.split()) for row in original],
        ):
            with self.subTest(case=sample), self.assertRaises(ValueError):
                project(body(sample))

    def test_field_binding_drift_stops_the_virtual_reader(self):
        fields = columns(PROFILE, KEY)
        with self.assertRaisesRegex(ValueError, "template_unavailable"):
            junos_inventory.virtual_srx(
                "\n".join(fixture(4)), [x.upper() for x in fields if x != "fpc_part"]
            )

    def test_wrong_junos_reader_rejections(self):
        for key in profile_commands(PROFILE):
            if key != KEY:
                for memory in (4, 8):
                    with (
                        self.subTest(memory=memory, dataset=key),
                        self.assertRaises(ValueError),
                    ):
                        parse(PROFILE, key, body(fixture(memory)))

    def test_file_capture_and_replay_do_not_promote_builtin_or_empty_slots(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch("socket.socket", side_effect=AssertionError("offline")),
        ):
            root = Path(directory)
            configs = []
            for memory in (4, 8):
                name = "test-" + str(memory)
                folder = root / "captures" / name
                folder.mkdir(parents=True)
                response = body(fixture(memory, serial=f"0a0b0c0d0e0{memory}"))
                (folder / "inventory.txt").write_bytes(response)
                configs.append(
                    {
                        "name": name,
                        "host": f"192.0.2.{memory}",
                        "platform": PROFILE,
                        "datasets": [KEY],
                    }
                )
            out = root / "run"
            result = run(inventory({"devices": configs}), Files(root / "captures"), out)
            self.assertEqual(verify(out), result)
            for index, device in enumerate(result["devices"]):
                table = device["results"][0]
                self.assertEqual(table["status"], "ok")
                original = (
                    root / "captures" / device["name"] / "inventory.txt"
                ).read_bytes()
                self.assertEqual(table["sha256"], hashlib.sha256(original).hexdigest())
                self.assertEqual(
                    (out / "raw" / f"{index}-inventory.bin").read_bytes(), original
                )
                serial = original.splitlines()[2].split()[1].decode("ascii")
                self.assertEqual(facts.identity(device)["serials"], [serial])
                [component] = list(facts.components(device))
                self.assertEqual(
                    (component["label"], component["row"], component["serials"]),
                    ("chassis", 1, [serial]),
                )
                proof = inspect_result(out, device["name"], KEY, offset=2, limit=2)
                self.assertEqual(proof["rows"], table["rows"][2:4])
