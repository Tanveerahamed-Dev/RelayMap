"""Simulated saved responses. These fixtures never invoke a name service."""

import hashlib
import unittest
from unittest.mock import patch

from relaymap import recorded_hosts as observed
from relaymap.catalog import profile_commands
from relaymap.operation_sources import catalog

# Synthetic names and TEST-NET addresses. Classic headings and fixed columns
# follow Cisco's published show hosts field descriptions in the reader guide.
LOOKUP = "Name/address lookup uses static mappings"
DOMAIN = "Default domain is example.com"
SERVERS = "Name servers are 192.0.2.204, 192.0.2.205, 192.0.2.206"
CLASSIC = [
    DOMAIN,
    LOOKUP,
    "",
    "Codes: UN - unknown, EX - expired, OK - OK, ?? - revalidate",
    "       temp - temporary, perm - permanent",
    "       NA - Not Applicable None - Not defined",
    "",
    "Host                      Port  Flags      Age Type   Address(es)",
]
SERVICE = [
    "Name lookup view: Global",
    DOMAIN,
    "Name/address lookup uses domain service",
    SERVERS,
    *CLASSIC[2:],
]
DNS = [
    DOMAIN,
    SERVERS,
    "NAME  TTL  CLASS   TYPE      DATA/ADDRESS",
    "-----------------------------------------",
]
DNS_A = " edge.example.com  3600 IN A 192.0.2.7"
PTR = " 7.2.0.192.in-addr.arpa 300 IN PTR edge.example.com"


def host(name="edge_01", age="0", address="192.0.2.7"):
    return f"{name:<26}None  (perm, OK){age:>3}   IP    {address}"


def continuation(value="192.0.2.8"):
    return " " * 54 + value


def raw(lines):
    return "\n".join(lines).encode("ascii")


class RecordedHostTests(unittest.TestCase):
    def setUp(self):
        for func in (
            "socket",
            "create_connection",
            "getaddrinfo",
            "gethostbyname",
            "gethostbyaddr",
        ):
            self.enterContext(
                patch("socket." + func, side_effect=AssertionError("offline"))
            )

    def reject(self, lines):
        with self.assertRaisesRegex(ValueError, "^[a-z_]+$"):
            observed.parse(raw(lines))

    def check(self, lines):
        body = raw(lines)
        rows = observed.parse(body)
        notes = observed.annotations(body, rows)
        self.assertEqual(len(notes), len(rows))
        for row in rows:
            self.assertEqual(tuple(row), observed.COLUMNS)
            self.assertTrue(all(isinstance(v, str) for v in row.values()))
        for sep in (b"\r\n", b"\r\r\n"):
            self.assertEqual(observed.parse(body.replace(b"\n", sep)), rows)
        with self.assertRaisesRegex(ValueError, "^unsupported_control$"):
            observed.parse(body.replace(b"\n", b"\r\r\r\n", 1))
        return rows, notes

    def test_request_is_archive_only_and_family_specific(self):
        base = "show hosts"
        self.assertNotIn(observed.DATASET, profile_commands("cisco_ios"))
        db = catalog()["family_positions"]
        digest = hashlib.sha256(base.encode()).hexdigest()
        for family, indexes in (("cisco@ios", [38, 158]), ("cisco@ios-xe", [38, 169])):
            (row,) = [r for r in db[family]["cli"] if r["sha256"] == digest]
            self.assertEqual(row["rows"], indexes)
            self.assertFalse(observed.identify(family, base))
        with patch.object(observed, "_REQUEST", digest):
            self.assertTrue(observed.identify("cisco@ios", base))
            self.assertTrue(observed.identify("cisco@ios-xe", base))
            self.assertFalse(observed.identify("cisco@nx-os", base))
            for candidate in (None, base.encode(), base + " ", base.upper(), ""):
                self.assertFalse(observed.identify("cisco@ios", candidate))

    def test_resolver_headers_can_supply_settings_without_a_host_count(self):
        for lines in (CLASSIC, SERVICE, DNS):
            (row,), (note,) = self.check(lines)
            self.assertEqual(row["default_domain"], "example.com")
            self.assertFalse(row["Host"] or row["name"])
            self.assertEqual(note, {"state": "resolver_settings"})
        (row,), (note,) = self.check(["Default domain is not set", *DNS[1:]])
        self.assertEqual(row["default_domain"], "")
        self.assertEqual(note["state"], "resolver_domain_unset")
        self.assertEqual(
            row["name_servers"].splitlines(),
            ["192.0.2.204", "192.0.2.205", "192.0.2.206"],
        )
        (row,), _ = self.check(
            [*SERVICE[:3], "Name servers are 255.255.255.255", *SERVICE[4:]]
        )
        self.assertEqual(row["Name lookup view"], "Global")
        self.assertEqual(row["Name/address lookup"], "domain service")
        self.assertEqual(row["name_servers"], "255.255.255.255")

    def test_addresses_stay_with_their_printed_host_and_in_source_order(self):
        lines = [
            *CLASSIC,
            host(age="12"),
            continuation(),
            host("edge_02", "9", "192.0.2.3"),
            continuation("192.0.2.2"),
        ]
        rows, notes = self.check(lines)
        self.assertEqual(
            [n["state"] for n in notes],
            ["resolver_settings", "classic_host", "classic_host"],
        )
        _, first, second = rows
        self.assertEqual(
            [first[k] for k in ("Host", "Port", "Flags", "Age", "type")],
            ["edge_01", "None", "(perm, OK)", "12", "IP"],
        )
        self.assertEqual(first["Address(es)"].splitlines(), ["192.0.2.7", "192.0.2.8"])
        self.assertEqual(second["Address(es)"].splitlines(), ["192.0.2.3", "192.0.2.2"])
        self.assertEqual(second["Age"], "9")
        self.assertFalse(second["default_domain"] or second["name_servers"])
        with self.assertRaisesRegex(ValueError, "^host_projection_mismatch$"):
            observed.annotations(raw(lines), [rows[0], rows[2], rows[1]])

    def test_no_continuation_reparenting_or_unverified_cell_repair(self):
        for tail in (
            [continuation()],
            [host(), "", continuation()],
            [host(), continuation()[1:]],
            [host(), continuation("192.0.2.7")],
            [host(), continuation("192.0.2.300")],
            [host(), host("EDGE_01")],
            [host("wrong..alias")],
            [host(age="01")],
            [host(age="100")],
            [host(address="192.0.2.001")],
            [host(address="127.0.0.1")],
            [" " + host()],
            [host().replace("(perm, OK)", "(temp, OK)")],
            [host(), DNS_A],
            [host(), *CLASSIC],
            [host(), "--More--"],
            [host(), "\x1b[K"],
        ):
            self.reject([*CLASSIC, *tail])
        many = [host(), *(continuation("192.0.2." + str(n)) for n in range(10, 17))]
        self.assertEqual(
            len(observed.parse(raw([*CLASSIC, *many]))[1]["Address(es)"].splitlines()),
            8,
        )
        self.reject([*CLASSIC, *many, continuation("192.0.2.17")])

    def test_dns_roles_do_not_become_static_host_entries(self):
        (settings, direct, pointer), notes = self.check([*DNS, DNS_A, PTR])
        self.assertEqual(direct["name"], "edge.example.com")
        self.assertEqual(
            [direct[k] for k in ("ttl", "class", "type", "data")],
            ["3600", "IN", "A", "192.0.2.7"],
        )
        self.assertEqual(pointer["data"], direct["name"])
        self.assertEqual(pointer["type"], "PTR")
        self.assertFalse(direct["Host"] or pointer["Address(es)"] or settings["name"])
        self.assertEqual(
            [n["state"] for n in notes[1:]], ["address_record", "pointer_record"]
        )
        for last in (
            DNS_A,
            host(),
            DNS_A[:-1],
            DNS_A.replace("3600", "2147483648"),
            PTR.replace("192.", "999."),
            PTR.replace("in-addr.arpa", "example.com"),
            PTR.replace(" PTR ", " A "),
            PTR.replace("edge.example", "edge..example"),
        ):
            self.reject([*DNS, DNS_A, last])

    def test_repeated_owner_preserves_distinct_data_without_conflicting_ttls(self):
        other = DNS_A.replace("192.0.2.7", "192.0.2.8")
        rows, _ = self.check([*DNS, DNS_A, other])
        self.assertEqual([v["data"] for v in rows[1:]], ["192.0.2.7", "192.0.2.8"])
        self.reject([*DNS, DNS_A, other.replace("3600", "3601")])
        self.reject(
            [*DNS, DNS_A, other.replace("edge.", "EDGE.").replace("3600", "42")]
        )

    def test_truncated_or_contradictory_headers_are_held(self):
        for lines in (CLASSIC, SERVICE, DNS):
            for i, line in enumerate(lines):
                if line and not line.startswith("Name lookup view:"):
                    self.reject(lines[:i] + lines[i + 1 :])
            self.reject(lines + lines)
        for broken in (
            [DOMAIN],
            [DOMAIN, LOOKUP],
            [DOMAIN, LOOKUP, SERVERS, *CLASSIC[2:]],
            [DOMAIN, SERVERS.replace(", ", ","), *DNS[2:]],
            [DOMAIN, SERVERS.replace("205", "204"), *DNS[2:]],
            ["Default domain is not", *DNS[1:]],
            ["Default domain is NOt", *DNS[1:]],
            ["Default domain is Set", *DNS[1:]],
            ["Default domain is .", *DNS[1:]],
            ["Default domain is bad..example", *DNS[1:]],
            [*CLASSIC[:-1], " " + CLASSIC[-1]],
            [*CLASSIC, "x" * 4097],
            [*CLASSIC, "\x07"],
        ):
            self.reject(broken)
