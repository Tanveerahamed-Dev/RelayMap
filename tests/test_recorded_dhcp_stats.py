"""Simulated IOS switch state and independent DHCP snooping counter observations."""

import unittest
from unittest.mock import patch

from relaymap import recorded_dhcp_stats as reader
from relaymap.archive_reader import encoded, sha
from relaymap.catalog import profile_commands

STATS = reader.STATS
STATUS = reader.STATUS
ADDRESS = "0000.5e00.5301"


def panel(smartlog=False):
    """Use a documentation MAC and construct both saved arrangements separately."""
    lines = ["Switch DHCP snooping is disabled"]
    if not smartlog:
        lines.append("Switch DHCP gleaning is disabled")
    lines.extend(
        [
            "DHCP snooping is configured on following VLANs:",
            "none",
            "DHCP snooping is operational on following VLANs:",
            "none",
        ]
    )
    if smartlog:
        lines.extend(
            [
                "Smartlog is configured on following VLANs:",
                "none",
                "Smartlog is operational on following VLANs:",
                "none",
            ]
        )
    lines.extend(
        [
            "DHCP snooping is configured on the following L3 Interfaces:",
            "",
            "Insertion of option 82 is enabled",
            "   circuit-id default format: vlan-mod-port",
            f"   remote-id: {ADDRESS} (MAC)",
            "Option 82 on untrusted port is not allowed",
            "Verification of hwaddr field is enabled",
            "Verification of giaddr field is enabled",
            "DHCP snooping trust/rate is configured on the following Interfaces:",
            "",
            "Interface                  Trusted    Allow option    Rate limit (pps)",
            "    ".join("-" * size for size in (23, 7, 12, 16)) + " " * 3,
        ]
    )
    return lines


def counters(forwarded=0, dropped=0, untrusted=0):
    return [
        f" Packets Forwarded                                     = {forwarded}",
        f" Packets Dropped                                       = {dropped}",
        f" Packets Dropped From untrusted ports                  = {untrusted}",
    ]


def body(lines, newline="\r\n"):
    return newline.join([*lines, "", ""]).encode("ascii")


class DhcpDisplays(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def reject(self, dataset, raw):
        with self.assertRaisesRegex(ValueError, "^[a-z_]+$"):
            reader.parse(dataset, raw)

    def test_only_exact_ios_recordings(self):
        for dataset, base in (
            (STATUS, "show ip dhcp snooping"),
            (STATS, "show ip dhcp snooping statistics"),
        ):
            self.assertNotIn(dataset, profile_commands("cisco_ios"))
            self.assertIsNone(reader.identify("cisco@ios", base))
            # Patch the digest only. Neither public base is an active request.
            with patch.dict(reader._REQUESTS, {sha(base.encode()): dataset}):
                self.assertEqual(reader.identify("cisco@ios", base), dataset)
                for family in (None, "cisco@ios-xe", "cisco@nx-os", "ios"):
                    self.assertIsNone(reader.identify(family, base))
                for other in (
                    base[:-1],
                    base + " ",
                    base.upper(),
                    base + "\n",
                    None,
                    b"",
                    1,
                    " " * 129,
                ):
                    self.assertIsNone(reader.identify("cisco@ios", other))

    def test_switch_disabled_is_a_boolean_observation(self):
        for aux in (True, False):
            for newline in ("\n", "\r\n"):
                raw = body(panel(aux), newline)
                (row,) = reader.parse(STATUS, raw)
                self.assertEqual(set(row), {"enabled"})
                self.assertIs(row["enabled"], False)
                (note,) = reader.annotations(STATUS, raw, [row])
                self.assertEqual(note, {"state": "disabled"})
                self.assertNotIn(ADDRESS.encode(), encoded([row, note]))
                for false_like in (0, "False", None, True, []):
                    with self.assertRaisesRegex(
                        ValueError, "^dhcp_snooping_projection_mismatch$"
                    ):
                        reader.annotations(STATUS, raw, [{"enabled": false_like}])

    def test_all_counters_including_zero_are_values(self):
        for a, b, c in ((0, 0, 0), (122, 0, 0), (0, 91, 7), (2**32 - 1, 10, 10)):
            raw = body(counters(a, b, c))
            rows = reader.parse(STATS, raw)
            self.assertEqual(
                rows,
                [
                    {
                        "packets_forwarded": str(a),
                        "packets_dropped": str(b),
                        "packets_dropped_from_untrusted_ports": str(c),
                    }
                ],
            )
            self.assertEqual(
                reader.annotations(STATS, raw, rows), [{"state": "counters_displayed"}]
            )
            for key in reader.COLUMNS[STATS]:
                for value in ("", "7" + rows[0][key], int(rows[0][key])):
                    with self.assertRaisesRegex(
                        ValueError, "^dhcp_snooping_projection_mismatch$"
                    ):
                        reader.annotations(STATS, raw, [{**rows[0], key: value}])

    def test_reject_partial_and_contradictory_status(self):
        for aux in (True, False):
            template = panel(aux)
            source = body(template)
            for old, new in (
                ("is disabled", "is enabled"),
                ("none", "7"),
                ("not allowed", "allowed"),
                ("option 82", "option"),
                ("MAC", ""),
                (ADDRESS, "0000.0000.0000"),
                (ADDRESS, "0100.5e00.5302"),
                (ADDRESS, "ffff.ffff.ffff"),
                (ADDRESS, "0000.5e00.530"),
                (ADDRESS, "0000.5e00.53gf"),
            ):
                self.reject(STATUS, source.replace(old.encode(), new.encode(), 1))
            self.reject(STATUS, body(template + ["extra"]))
            self.reject(STATUS, body([*template[:1], panel()[1], *template[1:]]))
        self.reject(STATUS, body(panel()[1:]))
        self.reject(STATUS, body([*panel()[:1], *panel()[2:]]))
        self.reject(STATUS, body([*panel(), *panel(True)]))

    def test_statistics_reject_noncanonical_or_inconsistent_counts(self):
        for index in range(3):
            for bad in ("-1", "+2", "2.0", "01", " 2", "1 ", "", 2**32, "9" * 90):
                counts = [20, 15, 7]
                counts[index] = bad
                self.reject(STATS, body(counters(*counts)))
        self.reject(STATS, body(counters(0, 0, 1)))
        self.reject(STATS, body(counters(5, 5, 6)))
        self.reject(STATS, body(counters()).replace(b"= ", b"="))
        self.reject(STATS, body(counters()).replace(b"  =", b" =", 1))

    def test_truncation_duplicate_reorder_and_foreign_lines(self):
        for dataset, lines in (
            (STATUS, panel()),
            (STATUS, panel(True)),
            (STATS, counters(3, 123, 12)),
        ):
            raw = body(lines)
            self.reject(STATS if dataset == STATUS else STATUS, raw)
            self.reject("snooping", raw)
            for n in range(len(raw)):
                self.reject(dataset, raw[:n])
            for i, line in enumerate(lines):
                self.reject(dataset, body(lines[:i] + lines[i + 1 :]))
                self.reject(dataset, body(lines[:i] + [line] + lines[i:]))
                if i and line != lines[i - 1]:
                    other = lines.copy()
                    other[i], other[i - 1] = other[i - 1], other[i]
                    self.reject(dataset, body(other))
            for bad in (
                b"--More--",
                b"%",
                b" extra",
                b"\x1b",
                b"\x00",
                b"\xff",
                b"\n",
                b" ",
            ):
                self.reject(dataset, bad + raw)
                self.reject(dataset, raw + bad)
            self.reject(dataset, raw.replace(b"\r\n", b"\n", 1))
            self.reject(dataset, raw.replace(b"\r\n", b"\r\r\n", 1))
            for invalid in (None, "", 1, True, bytearray(raw), b"a" * 1025):
                self.reject(dataset, invalid)
