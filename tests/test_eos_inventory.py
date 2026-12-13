"""Synthetic cEOSLab inventory cells in the published fixed-width layout."""

import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import textfsm

from relaymap import facts
from relaymap.catalog import _template, parse
from relaymap.engine import Files, run, verify
from relaymap.inventory import Device

EOS = "arista_eos"
KEY = "inventory"
# The public fixture and the column mapping are cited in docs/catalog.md.
# This deliberately artificial identifier and the counts are test data.
SERIAL = "TEST" * 8
HEAD = [
    "System information",
    "  Model                    Description",
    "  ------------------------ ----------------------------------------------------",
    "  cEOSLab                  cEOSLab",
    "",
    "  HW Version  Serial Number                    Mfg Date   Epoch",
    "  ----------- -------------------------------- ---------- -----",
    " " * 14 + SERIAL,
    "",
]
PORTS = [
    "System has 12 ports",
    "  Type               Count",
    "  ------------------ ----",
    "  Management         1",
    "  Switched           9",
    "  SwitchedBootstrap  2",
]
SAMPLE = HEAD + PORTS


def frame(lines):
    return ("\n".join(lines) + "\n").encode("ascii")


def inventory(lines):
    return parse(EOS, KEY, frame(lines))


class VirtualInventory(unittest.TestCase):
    def test_reported_chassis_and_summary_cells(self):
        # NTC 9.1.0 sees no dated serial row and never enters its Ports state.
        upstream = textfsm.TextFSM(io.StringIO(_template(EOS, KEY)))
        (native,) = upstream.ParseTextToDicts(frame(SAMPLE).decode())
        self.assertEqual(native["PID"], "SwitchedBootstrap")
        self.assertEqual(native["SN"], "")
        rows = inventory(SAMPLE)
        self.assertEqual(
            rows[0],
            {"pid": "cEOSLab", "descr": "cEOSLab", "sn": SERIAL, "vid": "", "port": ""},
        )
        for row in rows:
            self.assertEqual(set(row), {k.lower() for k in upstream.header})
        self.assertEqual(
            [(r["descr"], r["port"]) for r in rows[1:]],
            [("Management", "1"), ("Switched", "9"), ("SwitchedBootstrap", "2")],
        )
        for row in rows[1:]:
            self.assertFalse(row["sn"] or row["pid"] or row["vid"])
        self.assertEqual(parse(EOS, KEY, frame(SAMPLE).replace(b"\n", b"\r\n")), rows)
        self.assertEqual(inventory([line + "   " for line in SAMPLE]), rows)

    def test_omit_only_absent_types_and_reconcile_counts(self):
        for count, line in ((3, PORTS[5]), (10, PORTS[4])):
            rows = inventory(HEAD + [f"System has {count} ports", *PORTS[1:4], line])
            self.assertEqual(len(rows), 3)
            self.assertEqual(rows[-1]["descr"], line.split()[0])
            self.assertEqual(sum(int(row["port"]) for row in rows[1:]), count)

    def test_a_missing_or_displaced_serial_is_not_an_identifier(self):
        for cell in (
            "",
            " " * 14,
            " " * 14 + "0" * 32,
            " " * 14 + "N/A",
            " " * 14 + SERIAL[:-1],
            " " * 14 + SERIAL + "A",
            " " * 13 + SERIAL,
            " " * 15 + SERIAL,
            " " * 14 + SERIAL[:-1] + "?",
            " " * 14 + SERIAL + " 2025-01-01",
            "  01.01       " + SERIAL + " 2025-01-01",
        ):
            with self.subTest(cell=cell), self.assertRaises(ValueError):
                inventory([*SAMPLE[:7], cell, *SAMPLE[8:]])

    def test_incomplete_duplicate_and_mislabelled_tables_are_refused(self):
        for i in range(len(SAMPLE)):
            with self.subTest(drop=i), self.assertRaises(ValueError):
                inventory(SAMPLE[:i] + SAMPLE[i + 1 :])
            with self.subTest(repeat=i), self.assertRaises(ValueError):
                inventory(SAMPLE[:i] + [SAMPLE[i]] + SAMPLE[i:])
        for index, value in (
            (1, HEAD[1].replace("Model", "Description")),
            (2, HEAD[2][1:]),
            (3, HEAD[3].replace("cEOSLab", "other", 1)),
            (3, "  cEOSLab                  other"),
            (5, HEAD[5].replace("Serial Number", "Serial")),
            (6, HEAD[6][1:]),
            (9, "System has 13 ports"),
            (9, "System has 012 ports"),
            (10, PORTS[1].replace("Type", "Count")),
            (11, PORTS[2][:-1]),
            (12, "  Management         0"),
            (13, "  Switched           0009"),
            (13, "  Switched           8"),
            (14, "  Switched           2"),
            (14, "  SwitchedBootstrap  -2"),
            (14, "  SwitchedBootstrap  2 trailing"),
        ):
            with self.subTest(index=index, value=value), self.assertRaises(ValueError):
                inventory([*SAMPLE[:index], value, *SAMPLE[index + 1 :]])
        for lines in (
            SAMPLE + SAMPLE,
            SAMPLE + ["  unexpected"],
            SAMPLE[:-2] + SAMPLE[-2:][::-1],
            SAMPLE + ["--More--"],
        ):
            with self.assertRaises(ValueError):
                inventory(lines)
        for profile, key in (
            (EOS, "arp"),
            (EOS, "interfaces"),
            ("cisco_ios", KEY),
            ("cisco_nxos", KEY),
            ("juniper_junos", KEY),
        ):
            with self.subTest(profile=profile, key=key), self.assertRaises(ValueError):
                parse(profile, key, frame(SAMPLE))

    def test_header_alone_cannot_establish_arp_coverage(self):
        with self.assertRaisesRegex(ValueError, "unrecognized_output"):
            parse(EOS, "arp", b"Address         Age (sec)  Hardware Addr   Interface\n")

    def test_changed_template_results_require_review(self):
        template = textfsm.TextFSM(io.StringIO(_template(EOS, KEY)))
        (record,) = template.ParseTextToDicts(frame(SAMPLE).decode())
        for returned in (
            [],
            [record, record],
            [{**record, "PID": "Management"}],
            [{**record, "SN": SERIAL}],
            [{**record, "DESCR": "11"}],
            [{k: v for k, v in record.items() if k != "VID"}],
        ):
            with (
                self.subTest(returned=returned),
                patch.object(
                    textfsm.TextFSM, "ParseTextToDicts", return_value=returned
                ),
                self.assertRaisesRegex(ValueError, "incomplete_output"),
            ):
                inventory(SAMPLE)

    def test_offline_replay_keeps_the_original_bytes_and_device_boundary(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        replies = root / "input"
        folder = replies / "example"
        folder.mkdir(parents=True)
        body = frame(SAMPLE)
        (folder / "inventory.txt").write_bytes(body)
        out = root / "snapshot"
        snapshot = run(
            [Device("example", "192.0.2.17", EOS, (KEY,))], Files(replies), out
        )
        self.assertEqual(verify(out), snapshot)
        (device,) = snapshot["devices"]
        (reply,) = device["results"]
        self.assertEqual(reply["status"], "ok")
        self.assertEqual(reply["sha256"], hashlib.sha256(body).hexdigest())
        self.assertEqual((out / "raw/0-inventory.bin").read_bytes(), body)
        self.assertEqual(reply["rows"], inventory(SAMPLE))
        self.assertEqual(facts.identity(device)["serials"], [])
        self.assertEqual(
            [x["serials"] for x in facts.components(device) if x["serials"]], [[SERIAL]]
        )
