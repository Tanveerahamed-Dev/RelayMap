"""Synthetic process and routing-source observations. No live traffic or credentials."""

import json
import unittest
from unittest.mock import patch

from relaymap import recorded_protocols as reader
from relaymap.catalog import profile_commands

BANNER = "*** IP Routing is NSF aware ***"
UNSET = [
    "  Outgoing update filter list for all interfaces is not set",
    "  Incoming update filter list for all interfaces is not set",
]
SOURCES = [
    "  Routing Information Sources:",
    "    Gateway         Distance      Last Update",
]
APP = [
    'Routing Protocol is "application"',
    "  Sending updates every 0 seconds",
    "  Invalid after 0 seconds, hold down 0, flushed after 0",
    *UNSET,
    "  Maximum path: 32",
    "  Routing for Networks:",
    *SOURCES,
    "  Distance: (default is 4)",
]


def source(address="192.0.2.2", distance="110", age="00:00:58"):
    return f"    {address:<16}{distance:>8}      {age}"


OSPF = [
    'Routing Protocol is "ospf 1"',
    *UNSET,
    "  Router ID 192.0.2.1",
    "  Number of areas in this router is 2. 1 normal 0 stub 1 nssa",
    "  Maximum path: 4",
    "  Routing for Networks:",
    "    192.0.2.0 0.0.0.255 area 0",
    "  Passive Interface(s):",
    "    Ethernet0/1",
    *SOURCES,
    source(),
    "  Distance: (default is 110)",
]
BGP = [
    'Routing Protocol is "bgp 64512"',
    *UNSET,
    "  IGP synchronization is disabled",
    "  Automatic route summarization is disabled",
    "  Neighbor(s):",
    "    Address          FiltIn FiltOut DistIn DistOut Weight RouteMap",
    "    198.51.100.7",
    "  Maximum path: 2",
    *SOURCES,
    source("192.0.2.3", "20", "2d03h"),
    "  Distance: external 20 internal 200 local 200",
]
RIP = [
    'Routing Protocol is "rip"',
    *UNSET,
    "  Sending updates every 30 seconds, next due in 2 seconds",
    "  Invalid after 180 seconds, hold down 180, flushed after 240",
    "  Redistributing: rip",
    "  Default version control: send version 2, receive version 2",
    "    Interface  Send  Recv  Triggered RIP  Key-chain",
    "    Ethernet0/0 2 2",
    "  Automatic network summarization is not in effect",
    "  Maximum path: 4",
    "  Routing for Networks:",
    "    192.0.2.0",
    *SOURCES,
    source("192.0.2.4", "120"),
    "  Distance: (default is 120)",
]
EIGRP = [
    'Routing Protocol is "eigrp 101"',
    *UNSET,
    "  Default networks flagged in outgoing updates",
    "  Default networks accepted from incoming updates",
    "  EIGRP-IPv4 Protocol for AS(101)",
    "    Metric weight K1=1, K2=0, K3=1, K4=0, K5=0",
    "    Soft SIA disabled",
    "    NSF-aware route hold timer is 240",
    "    Router-ID: 192.0.2.5",
    "    Topology : 0 (base)",
    "      Active Timer: 3 min",
    "      Distance: internal 90 external 170",
    "      Maximum path: 4",
    "    Maximum hopcount 100",
    "    Maximum metric variance 1",
    "  Automatic Summarization: disabled",
    "  Maximum path: 4",
    "  Routing for Networks:",
    "    192.0.2.0/24",
    *SOURCES,
    source("192.0.2.6", "90"),
    "  Distance: internal 90 external 170",
]


def body(panel):
    return ("\n".join([BANNER, *panel]) + "\n").encode("ascii")


class Protocols(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("socket.getaddrinfo", side_effect=AssertionError("offline"))
        )

    def reject(self, lines):
        with self.assertRaisesRegex(ValueError, "^[a-z_]+$"):
            reader.parse(body(lines))

    def test_no_live_or_scope_expansion(self):
        self.assertNotIn(reader.DATASET, profile_commands("cisco_ios"))
        for family in ("cisco@ios", "cisco@ios-xe", "cisco@nx-os", None):
            for value in (
                "show ip protocols",
                "show ip protocols ",
                None,
                b"",
                " " * 512,
            ):
                self.assertFalse(reader.identify(family, value))
        self.assertNotEqual(reader._LEGACY, reader._NORMAL)

    def test_a_banner_or_diagnostic_is_never_a_process(self):
        for data, code in (
            (b"", "empty_output"),
            (body([]), "routing_protocol_banner_only"),
            (b"% Invalid input\n", "command_rejected"),
            (body(OSPF) + b"--More--", "pager"),
            (body(OSPF) + b"\x07", "unsupported_control"),
            (body(OSPF).replace(b"\n", b"\r\r\r\n", 1), "unsupported_control"),
            (body(OSPF) + b"a" * 4097, "line_too_long"),
            (b"a" * ((4 << 20) + 1), "response_limit"),
        ):
            with self.assertRaisesRegex(ValueError, "^" + code + "$"):
                reader.parse(data)

    def test_keep_source_entries_separate_from_peer_and_network_panels(self):
        raw = body(APP + OSPF + BGP)
        rows = reader.parse(raw)
        notes = reader.annotations(raw, rows)
        self.assertEqual([r["protocol"] for r in rows], ["application", "ospf", "bgp"])
        self.assertEqual([r["pid"] for r in rows], ["", "1", "64512"])
        self.assertEqual([r["num"] for r in rows], ["4", "110", ""])
        self.assertEqual([r["max"] for r in rows], ["32", "4", "2"])
        self.assertEqual(notes[0]["state"], "no_source_rows_displayed")
        self.assertEqual(
            notes[1]["routing_information_sources"],
            [{"gateway": "192.0.2.2", "distance": "110", "last_update": "00:00:58"}],
        )
        self.assertEqual(
            notes[2]["routing_information_sources"][0]["gateway"], "192.0.2.3"
        )
        self.assertEqual(rows[2]["external"], "20")
        for row in rows:
            self.assertEqual(tuple(row), reader.COLUMNS)
            self.assertTrue(all(isinstance(v, str) for v in row.values()))
        output = json.dumps([rows, notes])
        for detail in ("198.51.100.7", "192.0.2.0", "Ethernet0/1", "RouteMap"):
            self.assertNotIn(detail, output)
        for nl in (b"\r\n", b"\r\r\n"):
            self.assertEqual(reader.parse(raw.replace(b"\n", nl)), rows)
        with self.assertRaisesRegex(ValueError, "^protocol_projection_mismatch$"):
            reader.annotations(raw, rows[::-1])

    def test_eigrp_repeated_counts_and_rip_timers(self):
        rows = reader.parse(body(EIGRP + RIP))
        self.assertEqual(rows[0]["router_id"], "192.0.2.5")
        self.assertEqual(rows[0]["internal"], "90")
        self.assertEqual(rows[1]["next_update"], "2")
        self.assertEqual(rows[1]["flush_interval"], "240")
        self.assertNotIn("Key-chain", json.dumps(rows))
        for i, changed in (
            (5, "  EIGRP-IPv4 Protocol for AS(102)"),
            (-1, "  Distance: internal 90 external 171"),
            (17, "  Maximum path: 8"),
        ):
            trial = EIGRP[:]
            trial[i] = changed
            self.reject(trial)
        for i, changed in (
            (3, RIP[3].replace("2 seconds", "35 seconds")),
            (8, RIP[8] + " extra"),
        ):
            trial = RIP[:]
            trial[i] = changed
            self.reject(trial)

    def test_only_the_exact_repeated_source_layout_is_preserved(self):
        expected = source()
        repeated = OSPF[:-2] + [" " + expected, expected, OSPF[-1]]
        data = body(repeated)
        rows = reader.parse(data)
        (note,) = reader.annotations(data, rows)
        self.assertEqual(note["state"], "repeated_source_rows")
        a, b = note["routing_information_sources"]
        self.assertEqual(a, b)
        for damaged in (
            [expected, expected],
            [" " + expected],
            [" " + expected, source(age="00:00:59")],
            [" " + expected, source("192.0.2.8")],
            [" " + expected, expected, expected],
        ):
            self.reject(OSPF[:-2] + damaged + OSPF[-1:])

    def test_incomplete_or_foreign_sections_are_all_withheld(self):
        for panel in (APP, OSPF, EIGRP, BGP, RIP):
            self.reject(panel + panel)
            start = panel.index(SOURCES[0])
            for index in (0, 1, start, start + 1, len(panel) - 1):
                prefix = BGP if panel is APP else APP
                self.reject(prefix + panel[:index] + panel[index + 1 :])
            self.reject([*panel[:-1], panel[-1][:-1]])
            self.reject([*panel, "unaccounted"])
        for gateway in (
            source("224.0.0.2"),
            source("127.0.0.1"),
            source("192.0.2.256"),
            source(distance="111"),
            source(age="00:60:00"),
            source().strip(),
        ):
            self.reject(OSPF[:-2] + [gateway] + OSPF[-1:])
        self.reject(OSPF[:4] + [OSPF[4].replace("2.", "4.")] + OSPF[5:])
        self.reject(OSPF[:4] + [OSPF[4].replace("1 normal", "0 normal")] + OSPF[5:])
        self.reject([*BGP[:7], "    198.51.100.7 unexpected", *BGP[8:]])

    def test_duplicated_ancillary_roles_cannot_validate_a_complete_section(self):
        for panel, line in ((OSPF, 7), (BGP, 7), (RIP, 8), (RIP, 12), (EIGRP, 19)):
            self.reject([*panel[: line + 1], *panel[line:]])
        self.reject([*APP[:-1], source(distance="4"), APP[-1]])
        self.assertEqual(len(reader.parse(body([*BGP[:7], " " + BGP[7], *BGP[7:]]))), 1)

    def test_ancillary_wrapping_never_attaches_to_the_next_section(self):
        self.assertEqual(
            len(reader.parse(body(OSPF[:9] + [" " + OSPF[9]] + OSPF[9:]))), 1
        )
        self.reject(OSPF[:9] + [" " + OSPF[9]] + OSPF[10:])
        self.reject(OSPF[:9] + [OSPF[9]] + OSPF[9:])
        self.reject([*OSPF, BANNER, *RIP])
