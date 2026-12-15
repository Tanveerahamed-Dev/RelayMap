"""Offline synthetic controls for printed IOS VRF lists and recovery positions."""

import copy
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import recorded_vrf_detail as detail
from relaymap.archive_reader import MAX_LINE, encoded, sha
from relaymap.catalog import parse

IOS = "cisco_ios"
NEW = "  New CLI format, supports multiple address-families"
OLD = "  Old CLI format, supports IPv4 only"
LAST = "Address family ipv4 multicast not active"
V4 = (("65000:1", "65000:2"), ("65000:3", "65000:1"))
V6 = (("65000:1", "65000:4", "65000:5"), ("65000:6", "65000:1"))
NONE = ((), ())


def grid(*labels):
    data = "    " + " ".join(f"{label:<24}" for label in labels)
    return data.rstrip() if len(labels) == 3 and labels[0].startswith("RT:") else data


def family(version, table, targets):
    result = [
        f"Address family ipv{version} unicast (Table ID = 0x{table:X}):",
        "  Flags: 0x0",
    ]
    for kind, values in zip(("Export", "Import"), targets, strict=True):
        title = f"{kind} VPN route-target communities"
        if values:
            result.extend(["  " + title, grid(*["RT:" + v for v in values])])
        else:
            result.append("  No " + title)
    return result + [
        "  No import route-map",
        "  No global export route-map",
        "  No export route-map",
        "  VRF label distribution protocol: not configured",
        "  VRF label allocation mode: per-prefix",
    ]


def section(name="BLUE", number=1, ports=("Lo1", "Gi0/4.200"), v4=V4, v6=None):
    items = [
        f"VRF {name} (VRF Id = {number}); default RD 65000:1; default VPNID <not set>",
        NEW,
        "  Flags: 0x180C",
        "  Interfaces:",
    ]
    items.extend(grid(*ports[i : i + 3]) for i in range(0, len(ports), 3))
    items.extend(family(4, number, v4))
    if v6 is None:
        items.append("Address family ipv6 unicast not active")
    else:
        # The printed IPv6 identifier need not end in the owner's identifier.
        items.extend(family(6, 0x1E000010 + number, v6))
    return "\n".join([*items, LAST])


def read(text):
    return parse(IOS, "vrfs", text.encode("ascii"))


def stitched():
    ordinary = section(ports=("Et0/1",), v4=NONE)
    anchor = "  No import route-map"
    block = "\n".join(
        [
            "  Export VPN route-target stitching communities",
            grid("RT:65100:77"),
            "  Import VPN route-target stitching communities",
            grid("RT:65100:88"),
            anchor,
        ]
    )
    return (
        ordinary.replace(anchor, block) + "\nAddress family ipv6 multicast not active"
    )


class PrintedCells(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def check(self, text):
        before = read(text)
        original = copy.deepcopy(before)
        result = detail.resolve(IOS, text.encode("ascii"), before)
        self.assertEqual(before, original)
        self.assertEqual(before, read(text))
        return result

    def held(self, text):
        rows = read(text)
        with self.assertRaisesRegex(ValueError, "^vrf_detail_loss_unconfirmed$"):
            detail.resolve(IOS, text.encode("ascii"), rows)

    def test_exact_owner_family_order_and_positions_preserve_existing_cells(self):
        blue = section(ports=("Lo1", "Et1/2", "Tu9", "Gi1/2.8"), v6=V6)
        red = section("RED", 2, ("BD3",), (("65000:8",), ("65000:9",)))
        text = "\n" + red + "\n\n" + blue + "\n"
        original = read(text)
        self.assertEqual(original[1]["interfaces"], ["Gi1/2.8"])
        self.assertEqual(original[1]["rt_export"], [])
        self.assertEqual(original[1]["rt_import"], [])
        rows, proof = self.check(text)
        self.assertEqual(rows[0], original[0])
        self.assertEqual(
            rows[1],
            {
                **original[1],
                "interfaces": ["Lo1", "Et1/2", "Tu9", "Gi1/2.8"],
                "rt_export": [*V4[0], *V6[0]],
                "rt_import": [*V4[1], *V6[1]],
            },
        )
        wanted = [
            ("interfaces", None, 5, 1, 3),
            ("rt_export", "ipv4 unicast", 10, 1, 2),
            ("rt_import", "ipv4 unicast", 12, 1, 2),
            ("rt_export", "ipv6 unicast", 21, 3, 3),
            ("rt_import", "ipv6 unicast", 23, 3, 2),
        ]
        offset = len(red.splitlines()) + 2
        self.assertEqual(
            proof,
            {
                "original_rows_sha256": sha(encoded(original)),
                "corrected_rows": 1,
                "added_interfaces": 3,
                "added_rt_import": 4,
                "added_rt_export": 5,
                "cells": [
                    {
                        "row": 2,
                        "field": k,
                        "family": f,
                        "line": offset + line,
                        "first": p,
                        "labels": n,
                    }
                    for k, f, line, p, n in wanted
                ],
            },
        )
        for cell in proof["cells"]:
            line = text.splitlines()[cell["line"] - 1]
            start = cell["first"] - 1
            self.assertEqual(
                rows[1][cell["field"]][start : start + cell["labels"]],
                [value.removeprefix("RT:") for value in line.split()],
            )
        for label in (b"RED", b"BLUE", b"65000:", b"Gi1", b"Lo1", b"Et1", b"Tu9"):
            self.assertNotIn(label, encoded(proof))
        for ending in ("\r\n", "\r\r\n"):
            self.assertEqual(self.check(text.replace("\n", ending)), (rows, proof))

    def test_singletons_and_duplicate_targets_across_families_stay_in_order(self):
        v4 = (("65000:1",), V4[1])
        v6 = (V4[0], ("65000:3",))
        rows, proof = self.check(section(ports=("Lo1",), v4=v4, v6=v6))
        self.assertEqual(rows[0]["rt_export"], ["65000:1", "65000:1", "65000:2"])
        self.assertEqual(rows[0]["rt_import"], ["65000:3", "65000:1", "65000:3"])
        self.assertEqual(
            [(item["field"], item["first"]) for item in proof["cells"]],
            [("rt_import", 1), ("rt_export", 2)],
        )
        self.assertEqual(proof["added_interfaces"], 0)

    def test_old_style_and_continuations_keep_every_printed_occurrence(self):
        ports = tuple(f"Lo{i}" for i in range(11))
        text = section(ports=ports, v4=NONE).replace(NEW, OLD)
        rows, proof = self.check(text)
        self.assertEqual(rows[0]["interfaces"], list(ports))
        self.assertEqual([cell["first"] for cell in proof["cells"]], [1, 4, 7, 10])
        self.assertEqual(proof["added_interfaces"], 11)
        self.assertEqual(proof["added_rt_import"], 0)
        self.assertEqual(proof["added_rt_export"], 0)

    def test_separate_stitching_only_after_two_explicit_ordinary_negatives(self):
        first = section("RED", 2, ("Lo9",), (("65000:1",), ("65000:2",)))
        text = first + "\n\n" + stitched()
        native = read(text)
        self.assertEqual(native[1]["rt_export"], ["65100:77"])
        self.assertEqual(native[1]["rt_import"], ["65100:88"])
        current, proof = self.check(text)
        self.assertEqual(
            current, [native[0], {**native[1], "rt_export": [], "rt_import": []}]
        )
        self.assertEqual(
            proof,
            {
                "original_rows_sha256": sha(encoded(native)),
                "corrected_rows": 1,
                "added_interfaces": 0,
                "added_rt_export": 0,
                "added_rt_import": 0,
                "cells": [],
                "separated_rt_export": 1,
                "separated_rt_import": 1,
                "separated_cells": [
                    {
                        "row": 2,
                        "field": field,
                        "family": "ipv4 unicast",
                        "first": 1,
                        "labels": 1,
                        "line": text.splitlines().index(
                            grid("RT:" + native[1][field][0])
                        )
                        + 1,
                    }
                    for field in ("rt_export", "rt_import")
                ],
            },
        )
        for private in (b"BLUE", b"Et0/1", b"65100:", b"RED", b"Lo9"):
            self.assertNotIn(private, encoded(proof))
        for ending in ("\r\n", "\r\r\n"):
            self.assertEqual(self.check(text.replace("\n", ending)), (current, proof))

    def test_incomplete_stitching_cannot_replace_ordinary_values(self):
        text = stitched()
        for before, after in (
            ("  No Export VPN route-target communities\n", ""),
            ("  No Import VPN route-target communities\n", ""),
            (
                "  No Export VPN route-target communities",
                "  Export VPN route-target communities\n" + grid("RT:65000:3"),
            ),
            (
                "  Import VPN route-target stitching communities",
                "  Import VPN route-target communities",
            ),
            (grid("RT:65100:77"), grid("RT:65100:77") + "\n" + grid("RT:65100:89")),
            (grid("RT:65100:88"), grid("RT:65100:88", "RT:65100:89")),
            (grid("RT:65100:77"), grid("RT:65100:77")[:-1]),
            ("Address family ipv6 multicast not active", ""),
            ("Address family ipv4 multicast not active", ""),
        ):
            self.assertIn(before, text)
            with self.subTest(before=before, after=after):
                self.held(text.replace(before, after, 1))

    def test_no_loss_preserves_native_results_including_other_layouts(self):
        data = (
            Path(__file__).resolve().parents[1]
            / "examples/routing/responses/edge/vrfs.txt"
        )
        for text in (
            data.read_text(encoding="ascii"),
            section(ports=("Lo1",), v4=NONE),
            section(ports=("Lo1",), v4=NONE).replace(
                NEW, "  Description: test\n" + NEW
            ),
            section(ports=("Lo1",), v4=NONE).replace(
                "  Interfaces:\n" + grid("Lo1"), "  No interfaces"
            ),
        ):
            self.assertEqual(self.check(text), (read(text), None))

    def test_no_rescue_of_malformed_or_unsupported_native_input(self):
        text = section()
        for body in (
            b"",
            b"\n",
            b"invalid",
            b"\xff",
            b"\n" * 65536,
            b"x" * (MAX_LINE + 1),
            b"x" * 4097 + b"\n" + text.encode("ascii"),
            text.replace("\n", "\r\r\r\n", 1).encode("ascii"),
            text.replace("  Interfaces:", "\tInterfaces:").encode("ascii"),
            text.encode("ascii") + b"\x00",
            text,
            None,
        ):
            with self.assertRaisesRegex(ValueError, "^vrf_detail_loss_unconfirmed$"):
                detail.resolve(IOS, body, read(text))
        for change in (
            {"interfaces": ["Lo1"]},
            {"rt_import": ["65000:2"]},
            {"description": "borrowed"},
            {"vrf": "RED"},
            {"unused": ""},
        ):
            with self.assertRaisesRegex(ValueError, "^vrf_detail_loss_unconfirmed$"):
                detail.resolve(IOS, text.encode(), [{**read(text)[0], **change}])
        for profile, rows in ((IOS, []), (IOS, None), ("cisco_nxos", read(text))):
            with self.assertRaisesRegex(ValueError, "^vrf_detail_loss_unconfirmed$"):
                detail.resolve(profile, text.encode(), rows)
        for failure in (OSError, ImportError):
            with patch.object(detail, "files", side_effect=failure):
                self.held(text)
        with patch.object(detail, "_PIN", "0" * 64):
            self.held(text)

    def test_unproved_grid_or_section_damage_withholds_the_whole_reply(self):
        text = section(v6=V6)
        pair = grid("Lo1", "Gi0/4.200")
        triple = grid("RT:65000:1", "RT:65000:4", "RT:65000:5")
        for before, after in (
            (NEW, OLD),
            ("Id = 1", "Id = 2"),
            ("Id = 1", "Id = 01"),
            ("0x1E000011", "0x1"),
            ("0x1E000011", "0x0"),
            ("0x1E000011", "0x00000001"),
            ("0x1E000011", "0x123456789"),
            ("default RD 65000:1", "default RD 65536:1"),
            ("default VPNID <not set>", "default VPNID 1:1"),
            (pair, pair[:-1]),
            (pair, " " + pair),
            (pair, pair.replace(" ", "", 1)),
            (pair, grid("Lo1", "Lo1")),
            (pair, grid("Et1/02", "Lo1")),
            (pair, grid("Lo1", "Et1/2.0")),
            (pair, grid("Lo1", "Lo4294967296")),
            (pair, grid("Lo1", "unknown")),
            (pair, pair + "\n" + grid("Tu9")),
            (triple, triple[:-1]),
            (triple, triple + " "),
            ("RT:65000:2", "RT:65000:1"),
            ("RT:65000:2", "RT:65536:1"),
            ("RT:65000:2", "RT:00123:1"),
            ("RT:65000:2", "RX:65000:1"),
            ("RT:65000:2", "RT:65000:X"),
            ("RT:65000:2", "RT:65000:9 RT:1:1"),
            ("ipv6 unicast", "ipv4 unicast"),
            ("ipv4 unicast", "ipv6 unicast"),
            ("  No global export route-map\n", ""),
            (LAST, ""),
            (LAST, LAST + "\n" + LAST),
        ):
            self.assertIn(before, text)
            with self.subTest(before=before, after=after):
                self.held(text.replace(before, after, 1))

    def test_repeated_owners_or_ports_cannot_supply_other_sections(self):
        text = section(v6=V6)
        for sibling in (
            section("blue", 2, ("Lo2",)),
            section("RED", 1, ("Lo2",)),
            section("RED", 2, ("Lo1",)),
            section("RED", 2, ("Lo2",), v6=V6).replace("0x1E000012", "0x1E000011"),
            section("RED", 2, ("Lo2",), v4=NONE).replace(LAST, ""),
        ):
            self.held(text + "\n\n" + sibling)

    def test_trace_singletons_across_malformed_headings_even_without_other_loss(self):
        single = section(ports=("Lo1",), v4=(("65000:1",), ("65000:2",)))
        # The native machine stays in export mode after a damaged import
        # heading. The same two labels are present but in the wrong list.
        wrong = single.replace("Import VPN", "Imporx VPN")
        self.assertEqual(read(wrong)[0]["rt_export"], ["65000:1", "65000:2"])
        self.held(wrong)
        self.held(section(v4=NONE).replace("Interfaces:", "Interfaces::"))
        self.held(single.replace(grid("RT:65000:1"), ""))

    def test_clipped_or_conflicting_native_rows_cannot_qualify_an_inventory(self):
        single = section(ports=("Lo1",), v4=(("65000:1",), ("65000:2",)))
        empty = section("RED", 2, ("Lo2",), v4=NONE)
        for text in (single, empty, section(), section(v6=V6)):
            lines = text.splitlines()
            for n in range(1, len(lines)):
                clipped = "\n".join(lines[:n])
                try:
                    read(clipped)
                except ValueError:
                    continue
                with self.subTest(prefix=n):
                    self.held(clipped)
        for damaged in (
            single + "\n\n" + single,
            single + "\n" + single.replace("BLUE", "blue"),
            empty + "\n" + "\n".join(single.splitlines()[:2]),
            single.replace("Import VPN", "Export VPN"),
            single.replace("RT:65000:2", "RT:65000:-"),
            single.replace("ipv4 unicast (Table ID = 0x1):", "ipv4 unicast not active"),
            empty.replace(grid("Lo2"), ""),
        ):
            self.held(damaged)

    def test_short_gigabit_name_must_be_the_only_interface(self):
        normal = section(ports=("Gi1",), v4=NONE)
        self.assertEqual(self.check(normal), (read(normal), None))
        for members in (
            ["    Gi2", grid("Gi1")],
            [grid("Gi1"), "    Gi2"],
            ["    Gi2", grid("Lo1"), grid("Gi1")],
        ):
            with self.subTest(members=members):
                self.held(normal.replace(grid("Gi1"), "\n".join(members)))

    def test_older_empty_section_shares_all_table_identifier_checks(self):
        basic = (
            "VRF GRAY (VRF Id = 3); default RD <not set>; default VPNID <not set>\n"
            "  No interfaces\n"
            "Address family ipv4 (Table ID = 3 (0x3)):\n"
            "  No Export VPN route-target communities\n"
            "  No Import VPN route-target communities\n"
            "  No import route-map\n"
            "  No export route-map\n"
            "  VRF label distribution protocol: not configured\n"
            "  VRF label allocation mode: per-prefix\n"
            "Address family ipv6 not active"
        )
        dual = section(ports=("Lo1",), v4=NONE, v6=NONE)
        for first, last in ((basic, dual), (dual, basic)):
            text = first + "\n\n" + last
            self.assertEqual(self.check(text), (read(text), None))
            self.held(text.replace("0x1E000011", "0x3"))
            self.held(text.replace("0x1E000011", "0x00000003"))
            self.held(text.replace("3 (0x3)", "3 (0x4)"))


if __name__ == "__main__":
    unittest.main()
