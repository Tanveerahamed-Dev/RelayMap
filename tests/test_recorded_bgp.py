"""Synthetic records following the documented Cisco display roles. No network."""

import hashlib
import unittest
from copy import deepcopy
from unittest.mock import patch

from relaymap import recorded_bgp as reader
from relaymap.catalog import profile_commands
from relaymap.operation_sources import catalog

# These are display fixtures, not instructions to send to a device.
FIRST = "For address family: IPv4 Unicast"
TRAILER = [
    "For address family: IPv4 Multicast",
    "For address family: L2VPN E-VPN",
    "For address family: MVPNv4 Unicast",
]
IDLE = [
    "BGP neighbor is 192.0.2.1, remote AS 64496, external link",
    "  BGP version 4, remote router ID 0.0.0.0",
    "  BGP state = Idle",
    "  Neighbor sessions:",
    "    0 active, is not multisession capable (disabled)",
    "  Stateful switchover support enabled: NO",
    "  Do log neighbor state changes (via global configuration)",
    "  Default minimum time between advertisement runs is 30 seconds",
    "  Address tracking is enabled, the RIB does have a route to 192.0.2.1",
    "  Connections established 0; dropped 0",
    "  Last reset never",
    "  External BGP neighbor configured for connected checks (single-hop no-disable-connected-check)",
    "  Interface associated: (none) (peering address NOT in same link)",
    "  Transport(tcp) path-mtu-discovery is enabled",
    "  Graceful-Restart is disabled",
    "  SSO is disabled",
    "  No active TCP connection",
]
PANEL = [
    "  Stateful switchover support enabled: NO for session 1",
    "  Message statistics:",
    "    InQ depth is 0",
    "    OutQ depth is 0",
    "                  Sent       Rcvd",
    "    Opens:           1          1",
    "    Notifications:   0          0",
    "    Updates:         4          3",
    "    Keepalives:      2          2",
    "    Route Refresh:   0          0",
    "    Total:           7          6",
]
ACTIVE = [
    line.replace("192.0.2.1", "192.0.2.2").replace(" = Idle", " = Active")
    for line in IDLE[:5] + PANEL + IDLE[6:]
]


def body(records, tail=TRAILER):
    return ("\n".join([FIRST, *records, *tail]) + "\n").encode("ascii")


class Captures(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def denied(self, data):
        with self.assertRaisesRegex(ValueError, r"^[a-z_]+$"):
            reader.parse(data)

    def test_fingerprints_do_not_enable_base_or_live_requests(self):
        base = "show bgp all neighbors"
        index = catalog()["family_positions"]
        for family in ("cisco@ios", "cisco@ios-xe"):
            (item,) = [
                r
                for r in index[family]["cli"]
                if r["sha256"] == hashlib.sha256(base.encode()).hexdigest()
            ]
            self.assertEqual(item["rows"], [19, 26])
            self.assertFalse(reader.identify(family, base))
            for command in profile_commands("cisco_ios").values():
                self.assertFalse(reader.identify(family, command))
        self.assertNotIn(reader.DATASET, profile_commands("cisco_ios"))
        for key, both in (("_MAPPED", True), ("_LEGACY", False)):
            with patch.object(reader, key, hashlib.sha256(base.encode()).hexdigest()):
                self.assertTrue(reader.identify("cisco@ios", base))
                self.assertEqual(reader.identify("cisco@ios-xe", base), both)
                self.assertFalse(reader.identify("cisco@nx-os", base))
                for altered in (
                    base.upper(),
                    base + " ",
                    base[:-1],
                    "",
                    base.encode(),
                    None,
                ):
                    self.assertFalse(reader.identify("cisco@ios", altered))

    def test_distinct_states_and_empty_fields(self):
        raw = body(IDLE + ACTIVE)
        rows = reader.parse(raw)
        self.assertEqual(len(rows), 2)
        self.assertEqual(len(reader.COLUMNS), 22)
        for row in rows:
            self.assertEqual(tuple(row), reader.COLUMNS)
            self.assertTrue(all(type(v) is str for v in row.values()))
            self.assertEqual(row["af"], "IPv4 Unicast")
            self.assertEqual(row["remote_as"], "64496")
            for key in (
                "hold_time",
                "keepalive",
                "vrf",
                "local_as",
                "local_host",
                "last_write",
                "state",
                "time",
            ):
                self.assertEqual(row[key], "")
            self.assertEqual(row["sessions"], "0")
            self.assertEqual(row["router_id"], "0.0.0.0")
            self.assertEqual(row["reset"], "never")
        self.assertEqual([r["session_state"] for r in rows], ["Idle", "Active"])
        self.assertEqual(
            reader.annotations(raw, rows),
            [
                {"state": "idle", "statistics": "not_displayed"},
                {"state": "active", "statistics": "balanced"},
            ],
        )
        for sep in (b"\r\n", b"\r\r\n"):
            self.assertEqual(reader.parse(raw.replace(b"\n", sep)), rows)
        for key in ("neighbor", "remote_as", "session_state", "af"):
            forged = deepcopy(rows)
            forged[0][key] = ""
            with self.assertRaisesRegex(ValueError, "recorded_cell_mismatch"):
                reader.annotations(raw, forged)

    def test_unaccounted_message_totals_do_not_replace_peer_cells(self):
        original = body(ACTIVE)
        changed = original.replace(b"7          6", b"9          6")
        rows = reader.parse(original)
        self.assertEqual(reader.parse(changed), rows)
        (note,) = reader.annotations(changed, rows)
        self.assertEqual(note["statistics"], "unreconciled")
        self.denied(original.replace(b"7          6", b"0          6"))

    def test_complete_table_required_including_trailing_families(self):
        for index in range(len(PANEL)):
            reduced = ACTIVE[: 5 + index] + ACTIVE[6 + index :]
            self.denied(body(IDLE + reduced))
        for data in (
            body(IDLE + IDLE),
            body(IDLE[:6] + IDLE[7:]),
            body(ACTIVE + ACTIVE),
            body(IDLE + ACTIVE[:-1]),
            body(IDLE + ACTIVE[:1]),
            body(IDLE + ACTIVE, []),
            body(ACTIVE, TRAILER[:-1]),
            body(ACTIVE, [TRAILER[0], TRAILER[0]]),
            body([], TRAILER),
            body(IDLE) + b"extra\n",
            body(IDLE) + body(ACTIVE),
            b"\n".join(body(IDLE).splitlines()[1:]),
            b"1" * 4097,
        ):
            self.denied(data)

    def test_numeric_role_and_scope_guards(self):
        for old, new in [
            ("remote AS 64496", "remote AS 0"),
            ("remote AS 64496", "remote AS 4294967295"),
            (
                "remote AS 64496",
                "remote AS 64512, local AS 64512 no-prepend replace-as",
            ),
            ("remote AS 64496", "remote AS 64496.70000"),
            ("0 active", "1 active"),
            ("router ID 0.0.0.0", "router ID 192.0.2.9"),
            ("0; dropped 0", "1; dropped 0"),
            ("0; dropped 0", "0; dropped 5"),
            ("route to 192.0.2.1", "route to 192.0.2.55"),
            ("192.0.2.1", "224.0.0.1"),
            ("192.0.2.1", "192.0.2.400"),
            ("(none)", "Vlan4095"),
            (" = Idle", " = Established"),
            (" = Idle", " = Idle, up for 00:01:23"),
            (" = Idle", " = Idle, down for 00:88:11"),
            ("IPv4 Unicast", "IPv6 Unicast"),
            ("remote AS", "vrf BLUE, remote AS"),
        ]:
            sample = body(IDLE).replace(old.encode(), new.encode())
            self.assertNotEqual(sample, body(IDLE))
            self.denied(sample)

    def test_no_silent_normalization_or_consumption_of_foreign_rows(self):
        for extra in (
            b"\r",
            b"\r\r\r\n",
            b"\x1b[K",
            b"\0",
            b"\xff",
            b"--More--",
            b"\n% Invalid input\n",
        ):
            self.denied(body(IDLE).replace(b"\n", extra, 1))
        for row in (b"  Description: example", b"  extra", b"Foreign table"):
            self.denied(body(IDLE).replace(b"\n", b"\n" + row + b"\n", 2))
