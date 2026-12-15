"""Generated, in-memory UDLD sections. No capture or terminal request is sent."""

import unittest
from copy import deepcopy
from unittest.mock import patch

from relaymap import recorded_udld as reader
from relaymap.archive_reader import sha
from relaymap.catalog import profile_commands


def section(interface, admin="Disabled"):
    return (
        f"\nInterface {interface}\n---\n"
        f"Port enable administrative configuration setting: {admin}\n"
        "Port enable operational state: Disabled\n"
        "Current bidirectional state: Unknown\n"
    )


def remark(interface):
    return f"Interface {interface}: no UDLD subblock.\n\n"


def bank(index=0, kind="Et", ports=range(4)):
    return "".join(section(f"{kind}{index}/{i}") for i in ports)


def panel(member=1, missing=False):
    def item(kind, number):
        interface = f"{kind}{member}/0/{number}"
        if missing:
            return remark(interface)
        if kind == "Te" and number == 1:
            return section(interface, "Follows device default")
        return section(interface)

    return "".join(item("Gi", n) for n in range(1, 29)) + item("Te", 1) + item("Te", 2)


def body(*parts, eol="\n"):
    text = "".join(parts) if parts else bank()
    if not text.endswith("\n\n"):
        text += "\n"
    return text.replace("\n", eol).encode("ascii")


class UdldStatus(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def rejected(self, data):
        with self.assertRaisesRegex(ValueError, "^[a-z_]+$"):
            reader.parse(data)

    def test_fingerprint_is_ios_specific_and_offline_only(self):
        self.assertNotIn(reader.DATASET, profile_commands("cisco_ios"))
        public = "show udld"
        marker = " " * 17
        for value in (public, public.upper(), "", None, 0, b"", marker, "é" * 17):
            self.assertFalse(reader.identify("cisco@ios", value))
        with patch.object(reader, "_REQUEST", sha(marker.encode())):
            self.assertTrue(reader.identify("cisco@ios", marker))
            for family in ("cisco@ios-xe", "cisco@nx-os", "cisco@sg", "ios", None):
                self.assertFalse(reader.identify(family, marker))
            self.assertFalse(reader.identify("cisco@ios", marker[:-1]))
            self.assertFalse(reader.identify("cisco@ios", marker + "\n"))

    def test_three_printed_roles_are_distinct(self):
        for newline in ("\r\n", "\n"):
            raw = body(panel(), eol=newline)
            rows = reader.parse(raw)
            self.assertEqual(len(rows), 30)
            self.assertTrue(all(tuple(r) == reader.COLUMNS for r in rows))
            self.assertEqual(
                rows[-2],
                {
                    "interface": "Te1/0/1",
                    "port_enable_administrative_configuration_setting": "Follows device default",
                    "port_enable_operational_state": "Disabled",
                    "current_bidirectional_state": "Unknown",
                },
            )
            self.assertEqual(
                rows[-1]["port_enable_administrative_configuration_setting"], "Disabled"
            )
            self.assertEqual(
                reader.annotations(raw, rows),
                [{"state": "udld_disabled_displayed"}] * 30,
            )
            self.assertEqual(reader.subblock_mentions(raw, rows), [])

    def test_remarks_before_or_after_a_group_are_never_status_rows(self):
        for missing in (1, 2):
            raw = body(panel(1, missing == 1), panel(2, missing == 2))
            rows = reader.parse(raw)
            mentions = reader.subblock_mentions(raw, rows)
            self.assertEqual(len(rows), 30)
            self.assertEqual(len(mentions), 30)
            self.assertTrue({r["interface"] for r in rows}.isdisjoint(mentions))
            self.assertEqual(mentions[0], f"Gi{missing}/0/1")
            self.assertEqual(mentions[-1], f"Te{missing}/0/2")
            self.assertEqual(rows[0]["interface"], f"Gi{3 - missing}/0/1")
        self.rejected(body(panel(missing=True)))
        self.rejected(body(panel(1, True), panel(2, True)))

    def test_port_numbering_and_physical_order(self):
        raw = body(bank(0, "Gi", (2, 0, 1, 3)), bank(1, "Gi"))
        rows = reader.parse(raw)
        self.assertEqual(
            [r["interface"] for r in rows[:4]], ["Gi0/2", "Gi0/0", "Gi0/1", "Gi0/3"]
        )
        large = "".join(section(f"Gi1/0/{number}") for number in range(1, 53))
        self.assertEqual(len(reader.parse(body(large))), 52)
        self.assertEqual(len(reader.parse(body(*(bank(i) for i in range(6))))), 24)
        for raw in (
            body(bank(1)),
            body(bank(), bank(2)),
            body(bank(), bank()),
            body(bank(0, ports=(0, 1, 3, 2))),
            body(bank(0, "Gi")),
            body(bank(), bank(1, "Gi")),
            body(bank(0, "Te")),
            body(bank(), panel(2)),
            body(bank(), remark("Et1/0")),
            body(panel(2)),
            body(panel(), panel(1, True)),
            body(panel(1, True), panel(3)),
            body(*(bank(i) for i in range(7))),
            body(large.replace(section("Gi1/0/52"), "")),
        ):
            self.rejected(raw)

    def test_no_missing_or_duplicate_items(self):
        raw = body(panel(), panel(2, True))
        for needle in (
            section("Gi1/0/14"),
            section("Te1/0/1", "Follows device default"),
            remark("Gi2/0/28"),
            remark("Te2/0/2"),
        ):
            data = needle.encode()
            self.assertIn(data, raw)
            for replacement in (b"", data + data):
                self.rejected(raw.replace(data, replacement))
        for old, new in (
            (b"Gi1/0/2\n", b"Gi1/0/1\n"),
            (b"Gi2/0/5:", b"Gi1/0/5:"),
            (b"Gi2/0/6:", b"Gi2/0/06:"),
            (b"Te2/0/2:", b"Gi2/0/2:"),
            (b"Gi1/0/15", b"Gi1/1/15"),
            (b"Te1/0/1", b"Te1/1"),
            (remark("Gi2/0/12").encode(), section("Gi2/0/12").encode()),
        ):
            self.assertIn(old, raw)
            self.rejected(raw.replace(old, new, 1))

    def test_fields_require_the_supported_display(self):
        raw = body()
        for old, new in (
            (b"Et0/3", b"Et0/03"),
            (b"Et0/2", b"Et0/1"),
            (b"Et0/2", b"Et0/999999"),
            (b"Et0/1", b"et0/1"),
            (b"---", b"--"),
            (b"Disabled", b"Enabled"),
            (b"state: Disabled", b"state: Enabled"),
            (b"Unknown", b"Bidirectional"),
            (b"Unknown", b""),
            (b"Unknown", b"Unknown "),
            (b"operational", b"administrative"),
            (b"---\n", b"---\n---\n"),
            (b"---\n", b""),
            (b"\n\nInterface", b"\nInterface"),
        ):
            self.assertIn(old, raw)
            self.rejected(raw.replace(old, new, 1))
        for line in set(raw.splitlines(keepends=True)):
            self.rejected(raw.replace(line, b"", 1))

    def test_no_partial_section_or_terminal_damage(self):
        raw = body()
        for i in range(len(raw)):
            self.rejected(raw[:i])
        for extra in (
            b"\n",
            b" ",
            b"\r",
            b"\xff",
            b"\x1b",
            b"\0",
            b"\t",
            b"!",
            b"--More--",
            b"%",
        ):
            self.rejected(raw + extra)
            self.rejected(extra + raw)
            self.rejected(raw[:14] + extra + raw[14:])
        for broken in (b"\r\n", b"\r\r\n", b"\r\r\r\n"):
            self.rejected(raw.replace(b"\n", broken, 1))
        for bad in (
            None,
            [],
            "",
            b"",
            bytearray(raw),
            b"\n\n",
            b"x" * 65537,
            b"\n" * 641,
        ):
            self.rejected(bad)

    def test_projection_must_match_observed_order_and_values(self):
        data = body(panel(1, True), panel(2))
        rows = reader.parse(data)
        changes = [None, tuple(rows), rows[1:], list(reversed(rows)), rows + rows[:1]]
        for key in reader.COLUMNS:
            changed = deepcopy(rows)
            changed[3][key] += " "
            changes.append(changed)
        for fn in (reader.annotations, reader.subblock_mentions):
            for changed in changes:
                with self.assertRaisesRegex(ValueError, "^udld_projection_mismatch$"):
                    fn(data, changed)
