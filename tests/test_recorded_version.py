"""Simulated IOS Linux version displays. No archive values or live requests."""

import io
import unittest
from unittest.mock import patch

import textfsm

from relaymap import catalog
from relaymap import recorded_version as reader

IOS = "cisco_ios"
REASON = "incomplete_output"
# The platform token and experimental version shape are shown in the
# referenced public Cisco community example. This whole device is synthetic.
SAMPLE = (
    "Cisco IOS Software, Linux Software (I86BI_LINUX-P-M), Experimental Version 15.0(20121031:154527) [synthetic-example 102]",
    "Copyright (c) 1986-2012 by Cisco Systems, Inc.",
    "Compiled Wed 31-Oct-12 16:00 by example",
    "ROM: Bootstrap program is Linux",
    "example-01 uptime is 1 day, 1 hour, 5 minutes",
    "System returned to ROM by reload at 0",
    'System image file is "unix:/example/ios-image"',
    "Linux Unix (Intel-x86) processor with 1000000K bytes of memory.",
    "Processor board ID 12345678",
    "2 Ethernet interfaces",
    "1024K bytes of NVRAM.",
    "Configuration register is 0x0",
)


def packet(lines=SAMPLE, separator=b"\n"):
    return separator.join(s.encode("ascii") for s in lines) + separator


def variant(old, new):
    return packet().replace(old.encode(), new.encode())


def extended(notice):
    return packet(
        [
            SAMPLE[0].replace("I86BI_LINUX-P-M", "I86BI_LINUXL2-IPBASEK9-M"),
            *SAMPLE[1:6],
            "System restarted at 14:24:38 UTC Thu Nov 01 2012",
            SAMPLE[6],
            "Last reload reason: Unknown reason",
            *notice,
            *SAMPLE[7:10],
            "2 Virtual Ethernet interfaces",
            *SAMPLE[10:],
        ]
    )


class RecordedVersion(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def test_only_two_empty_cells_are_recovered(self):
        raw = packet()
        with self.assertRaisesRegex(ValueError, "^incomplete_output$"):
            catalog.parse(IOS, "version", raw)
        (row,) = reader.recover(IOS, raw, REASON)
        parser = textfsm.TextFSM(io.StringIO(catalog._template(IOS, "version")))
        (native,) = parser.ParseTextToDicts(raw.decode())
        self.assertEqual(len(row), 18)
        changes = [k for k in row if row[k] != native[k.upper()]]
        self.assertEqual(changes, ["software_image", "version"])
        for k in changes:
            self.assertEqual(native[k.upper()], "")
        self.assertEqual(row["version"], "15.0(20121031:154527)")
        self.assertEqual(row["software_image"], "I86BI_LINUX-P-M")
        self.assertEqual(row["release"], "")
        self.assertEqual(row["hostname"], "example-01")
        self.assertEqual(row["running_image"], "/example/ios-image")
        self.assertEqual(row["serial"], ["12345678"])
        self.assertEqual(row["hardware"], [])
        self.assertEqual(row["mac_address"], [])
        self.assertEqual(row["uptime_hours"], "1")
        self.assertEqual(row["uptime_minutes"], "5")
        self.assertEqual(row["uptime_days"], "1")
        self.assertEqual(row["reload_reason"], "reload at 0")
        for nl in (b"\r\n", b"\r\r\n"):
            self.assertEqual(reader.recover(IOS, packet(separator=nl), REASON), [row])

    def test_original_error_and_profile_gate(self):
        for reason in (
            "pager",
            "unrecognized_output",
            "ambiguous_output",
            "incomplete_output ",
            "",
            None,
        ):
            self.assertIsNone(reader.recover(IOS, packet(), reason))
        for profile in (
            "cisco_nxos",
            "cisco_xr",
            "cisco_asa",
            "juniper_junos",
            "",
            None,
        ):
            self.assertIsNone(reader.recover(profile, packet(), REASON))
        for unsupported in (
            packet().decode(),
            bytearray(packet()),
            None,
            b"",
            b"0" * 16385,
            packet() + b"unexpected\n",
            extended(["unconfirmed"] * 12),
            extended([]),
            packet() + packet(),
        ):
            with self.subTest(kind=type(unsupported).__name__):
                self.assertIsNone(reader.recover(IOS, unsupported, REASON))
        with patch.object(catalog, "_template", return_value="altered"):
            self.assertIsNone(reader.recover(IOS, packet(), REASON))

    def test_no_alternate_parser_on_complete_standard_header(self):
        ordinary = variant("Experimental Version", "Version").replace(
            b") [synthetic-example 102]", b"), RELEASE SOFTWARE (fc1)"
        )
        (ordinary_row,) = catalog.parse(IOS, "version", ordinary)
        self.assertEqual(ordinary_row["release"], "fc1")
        self.assertIsNone(reader.recover(IOS, ordinary, REASON))

    def test_every_nonblank_line_must_have_an_ordered_role(self):
        for i, line in enumerate(SAMPLE):
            for replacement in ((), (line, line), ("extra",)):
                with self.subTest(position=i, lines=len(replacement)):
                    self.assertIsNone(
                        reader.recover(
                            IOS,
                            packet(SAMPLE[:i] + replacement + SAMPLE[i + 1 :]),
                            REASON,
                        )
                    )

    def test_controls_unverified_headers_and_clipped_displays(self):
        raw = packet()
        for case in (
            packet(separator=b"\r\r\r\n"),
            packet(separator=b"\r"),
            raw + b"\xff",
            raw + b"\0",
            raw + b"--More--",
            raw + b"% Invalid input\n",
            raw.replace(b"Linux", b"Lin\x1b[Kunix"),
            raw.replace(b"Linux", b"Lin--More--ux"),
            raw.replace(b"Linux", b"Lin-- More --ux"),
            raw.replace(b"[synthetic-example 102]", b""),
            raw.replace(b"154527", b"246001"),
            raw.replace(b"20121031", b"20120230"),
            raw.replace(b"Linux Software", b"Solaris Software"),
            raw.replace(b"31-Oct", b"31-Nov"),
            raw.replace(b"Wed 31-Oct", b"Tue 31-Oct"),
            raw.replace(b"0x0", b"0x1"),
            raw.replace(b"1986-2012", b"2015-2012"),
            raw.replace(b"20121031", b"20501031"),
            raw.replace(b"1 day", b"99999 days"),
            raw.replace(b"1 day", b"01 day"),
            raw.replace(b"1 hour", b"01 hour"),
            raw.replace(b"2 Ethernet", b"1 Ethernet"),
            raw.replace(b"2 Ethernet", b"0 Ethernet"),
            raw.replace(b"2 Ethernet interfaces", b"2 Ethernet interface"),
            raw.replace(b"12345678", b"00000000"),
            raw.replace(b"15.0(", b"00.0("),
            raw.replace(b" 102]", b" 000000]"),
            raw.replace(b"example-01", b"example..-."),
            raw.replace(
                b"Linux Unix (Intel-x86) processor with 1000000K",
                b"Linux Unix (Intel-x86) processor with 0K",
            ),
            raw.replace(b"1024K", b"0K"),
            raw.replace(b"I86BI_LINUX-P-M", b"I86BI_LINUXL2-IPBASEK9-M"),
            raw.replace(b"1 day", b"1 days"),
            raw.replace(b"1 hour", b"24 hours"),
            raw.replace(b"5 minutes", b"60 minutes"),
            raw.replace(b"example-01", b"two words"),
            raw.replace(b"12345678", b"1234567"),
            raw.replace(b"unix:/example/", b"unix:/../"),
            raw.replace(b" by example", b" by " + b"x" * 530),
            raw[:-2],
        ):
            self.assertIsNone(reader.recover(IOS, case, REASON))
