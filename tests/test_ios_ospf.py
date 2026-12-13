"""IOS OSPF detail. Only synthetic documentation addresses, no device access.

The classic layout follows the pinned NTC fixture. The separate packet
layouts follow the Cisco references and Genie specimens in docs/ios-ospf.md.
"""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.engine import Files, run, verify
from relaymap.facts import peers
from relaymap.inventory import inventory

PROFILE = "cisco_ios"
KEY = "ospf"
HELLO = "Options is 0x12 in Hello (E-bit, L-bit)"
DBD = "Options is 0x52 in DBD (E-bit, L-bit, O-bit)"
LLS = "LLS Options is 0x1 (LR)"


def lines(*, state="FULL", lls=True, classic=False, index="1/3/3", uptime="3d16h"):
    result = [
        "Neighbor 192.0.2.9, interface address 198.51.100.9",
        "In the area 0 via interface GigabitEthernet0/1",
        f"Neighbor priority is 1, State is {state}, 6 state changes",
        "DR is 198.51.100.9 BDR is 198.51.100.8",
    ]
    if classic:
        result += [
            "Options is 0x42",
            LLS + ", last OOB-Resync 00:03:08 ago",
        ]
    else:
        result.append(HELLO if lls else "Options is 0x2 in Hello (E-bit)")
        if state == "FULL":
            result.append(DBD if lls else "Options is 0x42 in DBD (E-bit, O-bit)")
        if lls:
            result.append(LLS)
    packet = "/".join("0x0(0)" for _ in index.split("/"))
    result += [
        "Dead timer due in 00:00:38",
        f"Neighbor is up for {uptime}",
        f"Index {index}, retransmission queue length 0, number of retransmission 3",
        f"First {packet} Next {packet}",
        "Last retransmission scan length is 0, maximum is 1",
        "Last retransmission scan time is 0 msec, maximum is 0 msec",
    ]
    return result


def encoded(block):
    return "\r\n".join(
        line if line.startswith("Neighbor 192.") else "    " + line for line in block
    ).encode()


def decode(block):
    return parse(PROFILE, KEY, encoded(block))


class NeighborDetail(unittest.TestCase):
    def test_classic_rows_preserve_their_original_packet_and_timer_fields(self):
        (data,) = decode(lines(classic=True, index="1/1", uptime="00:09:46"))
        self.assertEqual(data["options"], "0x42")
        self.assertEqual(data["lls_options"], "0x1 (LR)")
        self.assertEqual(data["last_oob_resync"], "00:03:08")
        self.assertEqual(data["rq_index"], "1/1")

    def test_hello_and_dbd_are_distinct_and_use_the_existing_field_set(self):
        (entry,) = decode(lines())
        index = Path(__file__).resolve().parents[1] / "relaymap" / "source-index.json"
        (binding,) = [
            item
            for item in json.loads(index.read_bytes())["fixed"]
            if (item["profile"], item["dataset"]) == (PROFILE, KEY)
        ]
        self.assertEqual(len(entry), 23)
        self.assertEqual(set(entry), set(binding["fields"]))
        self.assertEqual(entry["neighbor_id"], "192.0.2.9")
        self.assertEqual(entry["address"], "198.51.100.9")
        self.assertEqual(entry["interface"], "GigabitEthernet0/1")
        self.assertEqual(entry["options"], HELLO + "\n" + DBD)
        self.assertEqual(entry["lls_options"], "0x1 (LR)")
        self.assertEqual(entry["last_oob_resync"], "")
        self.assertEqual(entry["rq_index"], "1/3/3")
        self.assertEqual(entry["up_time"], "3d16h")
        self.assertEqual(entry["rq_length"], "0")
        self.assertEqual(entry["retransmission_number"], "3")
        self.assertEqual(entry["max_retransmission_scan_length"], "1")

    def test_packet_and_time_variants_do_not_leak_between_neighbors(self):
        first = lines()
        second = lines(state="2WAY", lls=False, index="1/3", uptime="1w0d")
        second[0] = second[0].replace(".9", ".10")
        third = lines(lls=False, index="2/2", uptime="16:31:06")
        third[0] = third[0].replace(".9", ".11")
        a, b, c = decode(first + [""] + second + third)
        self.assertEqual([r["state"] for r in (a, b, c)], ["FULL", "2WAY", "FULL"])
        self.assertEqual(b["options"], second[4])
        self.assertEqual(c["options"], "\n".join(third[4:6]))
        self.assertEqual(b["up_time"], "1w0d")
        self.assertEqual(c["up_time"], "16:31:06")
        self.assertEqual(b["lls_options"], c["lls_options"])
        self.assertEqual(c["lls_options"], "")

    def test_single_missing_or_repeated_line_refuses_the_whole_response(self):
        block = lines()
        for n, line in enumerate(block):
            for replacement in ([], [line, line]):
                with (
                    self.subTest(line=n, copies=len(replacement)),
                    self.assertRaises(ValueError),
                ):
                    decode(block + block[:n] + replacement + block[n + 1 :])

    def test_equal_masks_preserve_both_packet_roles(self):
        # Netests first neighbor and the linked Cisco ASR example.
        data = lines(lls=False)
        data[5] = "Options is 0x2 in DBD (E-bit)"
        (row,) = decode(data)
        self.assertEqual(row["options"].splitlines(), data[4:6])
        self.assertEqual(row["lls_options"], "")
        with self.assertRaises(ValueError):
            decode(data[:5] + data[6:])

    def test_two_spaces_before_backup_router_keep_both_addresses(self):
        source = lines(state="2WAY", lls=False, uptime="1d12h")
        ordinary = decode(source)
        source[3] = source[3].replace(" BDR", "  BDR")
        self.assertEqual(decode(source), ordinary)
        self.assertEqual(
            (ordinary[0]["dr"], ordinary[0]["bdr"]), ("198.51.100.9", "198.51.100.8")
        )
        source[3] = source[3].replace("  BDR", " extra BDR")
        with self.assertRaises(ValueError):
            decode(source)

    def test_classic_and_packet_blocks_reject_truncated_or_leaked_rows(self):
        first = lines(classic=True, index="1/1", uptime="00:09:46")
        second = lines(lls=False)
        second[0] = second[0].replace(".9", ".10")
        a, b = decode(first + second)
        self.assertEqual(a["options"], "0x42")
        self.assertEqual(b["options"].splitlines(), second[4:6])
        self.assertEqual((b["lls_options"], b["last_oob_resync"]), ("", ""))
        for n in (0, 1, 2, 3, 4, 6, 7, 8, 9, 10, 11):
            with self.subTest(line=n), self.assertRaises(ValueError):
                decode(first[:n] + first[n + 1 :] + second)

    def test_unmapped_context_and_inconsistent_cells_are_withheld(self):
        original = lines()
        for pos, replacement in (
            (0, original[0] + ", interface-id 24"),
            (1, original[1] + ", BFD enabled"),
            (4, DBD),
            (5, HELLO),
            (5, "Options is 0x42 in DBD (E-bit, O-bit)"),
            (7, original[7].replace("38", "87")),
            (8, original[8].replace("16h", "26h")),
            (9, original[9].replace("1/3/3", "1/3")),
            (10, original[10].split(" Next")[0]),
            (11, original[11] + " " + original[12]),
        ):
            changed = original.copy()
            changed[pos] = replacement
            with self.subTest(line=pos), self.assertRaises(ValueError):
                decode(changed)
        with self.assertRaises(ValueError):
            decode(original[:4] + ["SR adj label 16"] + original[4:])
        with self.assertRaises(ValueError):
            decode(original + ["SR adj label 16"])

    def test_discovery_uses_the_captured_peer_address_and_replays(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        devices = inventory(
            {
                "devices": [
                    {
                        "name": "seed",
                        "host": "203.0.113.1",
                        "platform": PROFILE,
                        "datasets": [KEY],
                    },
                    *[
                        {
                            "name": name,
                            "host": address,
                            "platform": PROFILE,
                            "datasets": [KEY],
                            "seed": False,
                            "via": [KEY],
                        }
                        for name, address in (
                            ("peer", "198.51.100.9"),
                            ("identity", "192.0.2.9"),
                        )
                    ],
                ]
            }
        )
        root = folder / "input"
        (root / "seed").mkdir(parents=True)
        raw = encoded(lines())
        file = root / "seed" / "ospf.txt"
        file.write_bytes(raw)
        out = folder / "first"
        snap = run(devices, Files(root), out, workers=1)
        self.assertEqual(snap, verify(out))
        self.assertEqual((out / "raw" / "0-ospf.bin").read_bytes(), raw)
        self.assertEqual([r["round"] for r in snap["discovery"]], [1, 2, None])
        (proof,) = snap["discovery"][1]["evidence"]
        self.assertEqual(proof["sha256"], hashlib.sha256(raw).hexdigest())
        (peer,) = peers(snap["devices"][0])
        self.assertEqual(
            (peer["peer"], peer["neighbor_id"]), ("198.51.100.9", "192.0.2.9")
        )
        file.write_bytes(encoded(lines() + lines()[:-1]))
        fresh = run(devices, Files(root), folder / "second", workers=1)
        self.assertEqual(fresh, verify(folder / "second"))
        self.assertEqual([r["round"] for r in fresh["discovery"]], [1, None, None])
        self.assertEqual(fresh["devices"][0]["results"][0]["rows"], [])
        self.assertEqual(verify(out), snap)
