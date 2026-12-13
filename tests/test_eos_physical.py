"""Synthetic, non-device fixtures for the fixed-width EOS inventory reader.

See tests/verify_eos_inventory_sources.py for separate upstream row checks.
"""

import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import textfsm

from relaymap.catalog import _template, parse
from relaymap.engine import Files, run, verify
from relaymap.inventory import Device

EOS = "arista_eos"
KEY = "inventory"


def table(headers, widths, rows):
    def line(cells):
        return (
            "  "
            + " ".join(f"{v:<{w}}" for v, w in zip(cells, widths, strict=True)).rstrip()
        )

    return [line(headers), line(["-" * w for w in widths]), *(line(r) for r in rows)]


def capture(chassis_split=False, card=True, auxiliary=False):
    # Illustrative values. The labels and column layouts come from the
    # independently pinned inventory examples 3–10.
    model, description = "DCS-SAMPLE", "Example chassis"
    if chassis_split:
        first = [
            *table(["Model"], [24], [[model]]),
            "",
            *table(["Description"], [56], [[description]]),
        ]
    else:
        first = table(["Model", "Description"], [24, 52], [[model, description]])
    hardware = ["HW Version", "Serial Number", "Mfg Date", "Epoch"]
    items = [
        ["System information", *first],
        table(
            hardware, [11, 14, 10, 5], [["11.00", "CHASSIS1", "2024-02-29", "01.00"]]
        ),
    ]
    if card:
        items.append(
            [
                "System has 1 card slots",
                *table(
                    ["Module", "Model", *hardware],
                    [13, 12, 13, 16, 13, 5],
                    [
                        [
                            "Supervisor1",
                            "SUP-TEST",
                            "11.00",
                            "BOARD1",
                            "2024-01-01",
                            "01.00",
                        ]
                    ],
                ),
            ]
        )
    items.extend(
        [
            [
                "System has 2 power supply slots",
                *table(
                    ["Slot", "Model", "Serial Number"],
                    [4, 16, 16],
                    [["1", "PS-A", "PWR01"], ["2", "PS-B", "PWR02"]],
                ),
            ],
            [
                "System has 2 fan modules",
                *table(
                    ["Module", "Number of Fans", "Model", "Serial Number"],
                    [7, 15, 16, 16],
                    [["1", "2", "FAN-A", "N/A"], ["2", "2", "FAN-A", "N/A"]],
                ),
            ],
            [
                "System has 9 ports",
                *table(
                    ["Type", "Count"],
                    [18, 4],
                    [
                        ["Management", "1"],
                        ["Switched", "6"],
                        ["SwitchedBootstrap", "2"],
                    ],
                ),
            ],
        ]
    )
    optics = ["Port", "Manufacturer", "Model", "Serial Number", "Rev"]
    widths = [4, 16, 16, 16, 4]
    items.append(
        [
            "System has 8 switched transceiver slots",
            *table(
                optics,
                widths,
                [
                    ["1", "Arista Networks", "MODULE-A", "OPTIC1", "0001"],
                    ["2", "Not Present", "", "", ""],
                    ["3", "FS", "MODULE-B", "OPTIC3", ""],
                    ["5", "Arista Networks", "MODULE-C", "OPTIC5", "1E"],
                    ["6", "TEST", "MODULE-D", "123456789", "A"],
                    ["8", "Arista Networks", "MODULE-E", "OPTIC8", "A1"],
                ],
            ),
        ]
    )
    if auxiliary:
        items.append(
            [
                "System has 2 auxiliary transceiver slots",
                *table(
                    optics,
                    widths,
                    [
                        ["9", "Not Present", "", "", ""],
                        ["10", "Not Present", "", "", ""],
                    ],
                ),
            ]
        )
    items.append(
        [
            "System has 1 storage device",
            *table(
                ["Mount", "Type", "Model", "Serial Number", "Rev", "Size (GB)"],
                [10, 4, 14, 13, 3, 9],
                [["/mnt/flash", "eMMC", "DRIVE", "STORE", "0.0", "8"]],
            ),
        ]
    )
    return ("\n\n".join("\n".join(lines) for lines in items) + "\n").encode("ascii")


def read(raw):
    return parse(EOS, KEY, raw)


def earlier_display():
    # Arista's command reference has a dated chassis without an Epoch,
    # two port types, and no storage table. Preserve the gaps between slots.
    groups = capture(card=False).decode().strip().split("\n\n")
    groups[1] = "\n".join(
        table(
            ["HW Version", "Serial Number", "Mfg Date"],
            [11, 14, 10],
            [["11.00", "CHASSIS1", "2024-02-29"]],
        )
    )
    groups[4] = "System has 7 ports\n" + "\n".join(
        table(["Type", "Count"], [16, 4], [["Management", "1"], ["Switched", "6"]])
    )
    groups[5] = "System has 8 transceiver slots\n" + "\n".join(
        table(
            ["Port", "Manufacturer", "Model", "Serial Number", "Rev"],
            [4, 16, 16, 16, 4],
            [
                ["1", "Arista Networks", "MODULE-A", "OPTIC1", "0001"],
                ["8", "Arista Networks", "MODULE-E", "OPTIC8", "0002"],
            ],
        )
    )
    return "\n\n".join(groups[:6]).encode("ascii")


class EarlierLayouts(unittest.TestCase):
    def test_compact_reader_preserves_the_original_fields_and_sparse_slots(self):
        fixed = earlier_display()
        compact = "\n".join(
            line if line.startswith("System ") else " " + " ".join(line.split())
            for line in fixed.decode().splitlines()
            if line.strip()
        ).encode("ascii")
        template = textfsm.TextFSM(io.StringIO(_template(EOS, KEY)))
        expected = [
            {key.lower(): value for key, value in row.items()}
            for row in template.ParseTextToDicts(compact.decode())
        ]
        self.assertEqual(len(expected), 9)
        self.assertEqual([r["port"] for r in expected[-2:]], ["1", "8"])
        self.assertEqual(read(compact), expected)
        self.assertEqual(read(fixed), expected)
        for raw in (fixed, compact):
            for source, change in (
                (b"2 fan modules", b"3 fan modules"),
                (b"2 power supply slots", b"1 power supply slots"),
                (b"7 ports", b"8 ports"),
                (b"8 transceiver slots", b"7 transceiver slots"),
            ):
                with self.subTest(source=source), self.assertRaises(ValueError):
                    read(raw.replace(source, change))
        # Space-separated rows without independent column boundaries must
        # still agree with every template cell, including the full revision.
        with self.assertRaises(ValueError):
            read(compact.replace(b"0002", b"1E"))


class FixedWidthInventory(unittest.TestCase):
    def test_card_boundary_and_complete_revision_text(self):
        rows = read(capture(auxiliary=True))
        self.assertEqual(len(rows), 14)
        self.assertEqual(rows[0]["pid"], "DCS-SAMPLE")
        self.assertEqual(
            rows[1],
            {
                "port": "",
                "pid": "SUP-TEST",
                "descr": "Supervisor1",
                "sn": "BOARD1",
                "vid": "11.00",
            },
        )
        self.assertEqual(
            rows[2], {"port": "1", "pid": "PS-A", "descr": "", "sn": "PWR01", "vid": ""}
        )
        self.assertEqual(
            [(r["descr"], r["port"]) for r in rows[6:9]],
            [("Management", "1"), ("Switched", "6"), ("SwitchedBootstrap", "2")],
        )
        self.assertEqual(
            [(r["port"], r["sn"], r["vid"]) for r in rows[9:]],
            [
                ("1", "OPTIC1", "0001"),
                ("3", "OPTIC3", ""),
                ("5", "OPTIC5", "1E"),
                ("6", "123456789", "A"),
                ("8", "OPTIC8", "A1"),
            ],
        )
        self.assertEqual(rows, read(capture()))
        self.assertFalse(any(r["sn"] == "STORE" for r in rows))

    def test_model_table_boundaries_and_line_endings(self):
        a = capture(chassis_split=True, card=False)
        expected = read(capture(card=False))
        self.assertEqual(read(a), expected)
        self.assertEqual(expected[0]["descr"], "Example chassis")
        for newline in (b"\r\n", b"\r\r\n"):
            self.assertEqual(read(a.replace(b"\n", newline)), expected)

    def test_require_aligned_complete_sections_and_declared_totals(self):
        raw = capture(auxiliary=True)
        for before, after in [
            (b"System information", b"System information incomplete"),
            (b"  Model ", b"   Model "),
            (b"2024-02-29", b"2023-02-29"),
            (b"  CHASSIS1", b" CHASSIS1 "),
            (b"CHASSIS1", b"00000000"),
            (b"1 card slots", b"2 card slots"),
            (b"2 power supply slots", b"1 power supply slots"),
            (b"2 fan modules", b"3 fan modules"),
            (b"9 ports", b"10 ports"),
            (b"SwitchedBootstrap", b"Switched         "),
            (b"SwitchedBootstrap", b"Unknown          "),
            (b"8 switched transceiver", b"7 switched transceiver"),
            (b"  9    Not Present", b"  8    Not Present"),
            (b"  3    FS", b"  2    FS"),
            (b"  3    FS", b"  03   FS"),
            (b"  3    FS", b"  1/3  FS"),
            (b"OPTIC1", b"      "),
            (b"OPTIC3", b"      "),
            (b"Arista Networks", b"Arista\tNetworks"),
            (b"0001\n", b"0001x\n"),
            (b"1 storage device", b"2 storage devices"),
            (b"/mnt/flash", b"          "),
        ]:
            self.assertIn(before, raw)
            with (
                self.subTest(before=before, after=after),
                self.assertRaises(ValueError),
            ):
                read(raw.replace(before, after, 1))
        for index, line in enumerate(raw.splitlines(keepends=True)):
            if b"Module" in line or b"Slot Model" in line or b"Rev" in line:
                with self.subTest(index=index), self.assertRaises(ValueError):
                    read(raw.replace(line, b"", 1))
        for bad in (
            raw + raw,
            raw + b"unexpected\n",
            raw.split(b"System has 1 storage device")[0],
        ):
            with self.assertRaises(ValueError):
                read(bad)

    def test_template_corroboration_is_checked(self):
        raw = capture()
        template = textfsm.TextFSM(io.StringIO(_template(EOS, KEY)))
        upstream = template.ParseTextToDicts(raw.decode("ascii").strip("\n"))
        self.assertGreater(len(upstream), 9)
        for index, column in [(0, "SN"), (1, "PID"), (-1, "PORT"), (-1, "SN")]:
            changed = [r.copy() for r in upstream]
            changed[index][column] = "CHANGED"
            with (
                self.subTest(index=index, column=column),
                patch.object(textfsm.TextFSM, "ParseTextToDicts", return_value=changed),
                self.assertRaises(ValueError),
            ):
                read(raw)

    def test_offline_replay_keeps_bytes_and_partial_receipts(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )
        items = []
        replies = root / "inputs"
        raw = capture()
        for i, body in enumerate((raw, raw.replace(b"9 ports", b"7 ports"))):
            name = f"fixture-{i}"
            items.append(Device(name, f"192.0.2.{i + 1}", EOS, (KEY,)))
            folder = replies / name
            folder.mkdir(parents=True)
            (folder / "inventory.txt").write_bytes(body)
        path = root / "run"
        saved = run(items, Files(replies), path)
        self.assertEqual(verify(path), saved)
        ok, gap = (device["results"][0] for device in saved["devices"])
        self.assertEqual(ok["rows"], read(raw))
        self.assertEqual(ok["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(
            (gap["status"], gap["error"], gap["rows"]),
            ("failed", "incomplete_output", []),
        )
