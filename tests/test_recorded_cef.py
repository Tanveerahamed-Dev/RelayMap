"""Synthetic IOS CEF evidence, including independent route and path checks."""

import ipaddress
import unittest
from copy import deepcopy
from unittest.mock import patch

from relaymap import recorded_cef as cef
from relaymap.archive_reader import encoded, sha
from relaymap.catalog import COMMANDS, parse
from relaymap.checks import columns
from relaymap.operation_sources import catalog

IOS = "cisco_ios"
REASON = "unrecognized_output"
EVENT = 20
TERMINALS = {
    "0.0.0.0/8": "drop",
    "0.0.0.0/32": "receive",
    "127.0.0.0/8": "drop",
    "224.0.0.0/4": "drop",
    "224.0.0.0/24": "receive",
    "240.0.0.0/4": "drop",
    "255.255.255.255/32": "receive",
}
NETWORK = "203.0.113.0/24"


def report(entries):
    n = len(entries)
    lines = [
        "IPv4 CEF is enabled and running",
        "VRF Default",
        f" {n} prefixes ({n}/0 fwd/non-fwd)",
        " Table id 0x0",
        f" Database epoch:        3 ({n} entries at this epoch)",
        "",
    ]
    for prefix in sorted(entries, key=ipaddress.IPv4Network):
        lines.extend(entries[prefix])
    return ("\n".join(lines) + "\n").encode("ascii")


def receipt(rows):
    return ({"event": 5, "rows": rows, "rows_sha256": sha(encoded(rows))},)


def example(paths=2, unattached=False):
    """All interface assignments, counters, addresses and labels are simulated."""
    entries = {}
    table = []
    hops = []

    def put(prefix, metadata, *remaining):
        entries[prefix] = [prefix + ", epoch 3" + metadata, *remaining]

    def route(prefix, proto, port, address=""):
        x = dict.fromkeys(columns(IOS, "routes"), "")
        x["network"], x["prefix_length"] = prefix.split("/")
        x.update(protocol=proto, nexthop_ip=address, nexthop_if=port)
        table.append(x)

    for prefix, action in TERMINALS.items():
        suffix = ", flags [receive]" if action == "receive" else ""
        put(prefix, suffix, "  Special source: " + action, "  " + action)

    for i in range(paths):
        port = f"Ethernet0/{i}"
        base = 64 * i
        source = f"192.0.2.{base}/26"
        address = f"192.0.2.{base + 1}"
        gateway = f"192.0.2.{base + 2}"
        put(
            source,
            ", flags [attached, connected, cover dependents, need deagg]",
            "  Covered dependent prefixes: 3",
            "    need deagg: 2",
            "    notify cover updated: 1",
            "  attached to " + port,
        )
        route(source, "C", port)
        for suffix in (base, base + 63):
            put(
                f"192.0.2.{suffix}/32",
                ", flags [receive]",
                "  Interface source: " + port + " flags: none",
                "    Dependent covered prefix type cover need deagg, cover " + source,
                "  receive for " + port,
            )
        put(
            address + "/32",
            ", flags [receive, local, source eligible]",
            "  Interface source: " + port + " flags: local, source eligible",
            "  receive for " + port,
        )
        route(address + "/32", "L", port)
        put(
            gateway + "/32",
            ", flags [attached]",
            "  Adj source: IP adj out of " + port + ", addr " + gateway + " 0123ABCD",
            "    Dependent covered prefix type adjfib, cover " + source,
            "  attached to " + port,
        )
        hops.append(f"  nexthop {gateway} {port} label {30 + i}")
        route(NETWORK, "O", port, gateway)
    interface = "Ethernet0/0.15" if unattached else "Ethernet0/0"
    dest = "198.51.100.15" if unattached else "192.0.2.2"
    put("0.0.0.0/0", ", flags [default route]", f"  nexthop {dest} {interface}")
    route("0.0.0.0/0", "S", interface, dest)
    put(
        "198.51.100.1/32",
        ", flags [attached, connected, receive, local, source eligible]",
        "  Interface source: Loopback0 flags: local, source eligible",
        "  receive for Loopback0",
    )
    route("198.51.100.1/32", "C", "Loopback0")
    suffix = ", per-destination sharing" if paths > 1 else ""
    put(
        NETWORK,
        suffix,
        "  local label info: global/108",
        "  1 RR source [no flags]",
        *reversed(hops),
    )
    return entries, receipt(table)


def qualify(data, prior):
    return cef.qualified(IOS, data, REASON, EVENT, prior)


class Detailed(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def test_complete_request_and_origin_gates(self):
        data = catalog()
        request = COMMANDS[IOS]["cef_detail"]
        for family, n in (("cisco@ios", 185), ("cisco@ios-xe", 202)):
            docs = data["family_positions"][family]["cli"]
            (matched,) = [t for t in docs if t["sha256"] == sha(request.encode())]
            self.assertEqual(matched["rows"], [n])
            self.assertFalse(cef.identify(family, request))
        pad = " " * 10
        with patch.object(cef, "_SAVED", sha(pad.encode())):
            self.assertTrue(cef.identify("cisco@ios", pad))
            self.assertFalse(cef.identify("cisco@ios-xe", pad))
            self.assertFalse(cef.identify("cisco@ios", pad + " "))
        entries, prior = example()
        body = report(entries)
        with self.assertRaisesRegex(ValueError, "^unrecognized_output$"):
            parse(IOS, "cef_detail", body)
        self.assertIsNone(cef.recover(IOS, body, REASON))
        for other, why in (
            ("cisco_nxos", REASON),
            (IOS, "reported_error"),
            (IOS, "unsupported_forwarding_layout"),
            (IOS, None),
        ):
            self.assertEqual(
                cef.qualified(other, body, why, EVENT, prior), (None, None)
            )

    def test_four_columns_preserve_path_order_and_separate_labels(self):
        for size in (1, 2, 4):
            entries, prior = example(size)
            body = report(entries)
            rows, proof = qualify(body, prior)
            self.assertEqual(len(rows), len(entries))
            self.assertEqual(proof["route_prefixes"], 2)
            self.assertEqual(proof["route_paths"], 1 + size)
            self.assertEqual(proof["adjacent_paths"], 1 + size)
            self.assertEqual(proof["prior_paths"], 0)
            self.assertEqual(proof["route_rows_sha256"], prior[0]["rows_sha256"])
            self.assertNotIn("192.0.2.", str(proof))
            self.assertEqual(cef.COLUMNS, columns(IOS, "cef_detail"))
            for row in rows:
                self.assertEqual(tuple(row), cef.COLUMNS)
            notes = cef.annotations(body, rows)
            (index,) = [
                i for i, r in enumerate(rows) if r["ip_address"] == "203.0.113.0"
            ]
            self.assertEqual(
                rows[index]["nexthop"],
                [f"192.0.2.{64 * i + 2}" for i in reversed(range(size))],
            )
            self.assertEqual(
                rows[index]["interface"],
                [f"Ethernet0/{i}" for i in reversed(range(size))],
            )
            self.assertEqual(
                notes[index]["outgoing_label"],
                [str(30 + i) for i in reversed(range(size))],
            )
            self.assertEqual(notes[index]["local_label_info"], "global/108")
            self.assertEqual(notes[index]["rr_source"], ["no flags"])
            self.assertEqual(notes[index]["per_destination_sharing"], size > 1)
            self.assertIn("special_drop", {q["state"] for q in notes})
            for ending in (b"\r\n", b"\r\r\n"):
                self.assertEqual(
                    qualify(body.replace(b"\n", ending), prior), (rows, proof)
                )

    def test_local_tag_and_each_outgoing_value_survive_equal_native_rows(self):
        entries, prior = example(1)
        entries[NETWORK].remove("  1 RR source [no flags]")
        body = report(entries)
        rows = qualify(body, prior)[0]
        seen = set()
        for suffix in (b" label 30", b" label 45", b" label explicit-null", b""):
            source = body.replace(b" label 30", suffix)
            candidate = qualify(source, prior)[0]
            self.assertEqual(rows, candidate)
            note = cef.annotations(source, candidate)
            seen.add(sha(encoded(note)))
        self.assertEqual(len(seen), 4)
        other = body.replace(b"global/108", b"global/109")
        self.assertEqual(qualify(other, prior)[0], rows)
        self.assertNotEqual(cef.annotations(other, rows), cef.annotations(body, rows))
        with self.assertRaises(ValueError):
            cef.annotations(body, rows[::-1])

    def test_bad_priors_cannot_substitute_for_earlier_accepted_routes(self):
        entries, prior = example(4)
        body = report(entries)
        original = prior[0]["rows"]
        for bad in (
            None,
            (),
            [prior[0]],
            prior + prior,
            ({**prior[0], "event": EVENT},),
            ({**prior[0], "event": False},),
            ({**prior[0], "event": 0},),
            ({**prior[0], "rows_sha256": "0" * 64},),
            receipt(original[:-1]),
            receipt(original + original[:1]),
            receipt(original[1:] + original[1:2]),
            receipt([]),
        ):
            self.assertEqual(qualify(body, bad), (None, None))
        for key, value in (
            ("vrf", "BLUE"),
            ("nexthop_vrf", "BLUE"),
            ("nexthop_ip", "192.0.2.33"),
            ("nexthop_if", "Ethernet0/5"),
            ("network", "203.0.113.1"),
            ("prefix_length", "026"),
            ("protocol", "C"),
            ("metric", True),
        ):
            wrong = deepcopy(original)
            next(x for x in wrong if x["network"] == "203.0.113.0")[key] = value
            self.assertEqual(qualify(body, receipt(wrong)), (None, None))
        reversed_rows, proof = qualify(body, receipt(original[::-1]))
        self.assertEqual(reversed_rows, qualify(body, prior)[0])
        self.assertNotEqual(proof["route_rows_sha256"], prior[0]["rows_sha256"])

    def test_default_subinterface_with_no_same_display_neighbor(self):
        entries, prior = example(1, True)
        body = report(entries)
        rows, proof = qualify(body, prior)
        self.assertEqual(proof["route_paths"], 2)
        self.assertEqual((proof["prior_paths"], proof["adjacent_paths"]), (1, 1))
        route = prior[0]["rows"][proof["route_row"] - 1]
        self.assertEqual((route["network"], route["prefix_length"]), ("0.0.0.0", "0"))
        self.assertEqual(rows[0]["interface"], [route["nexthop_if"]])
        for forbidden in (
            b"198.51.100.1",
            b"192.0.2.1",
            b"192.0.2.2",
            b"192.0.2.3",
            b"224.0.0.1",
        ):
            # A self or conflicting address is refused even when both
            # independently keyed displays are altered in the same way.
            other = body.replace(b"198.51.100.15 ", forbidden + b" ")
            table = deepcopy(prior[0]["rows"])
            table[proof["route_row"] - 1]["nexthop_ip"] = forbidden.decode()
            self.assertEqual(qualify(other, receipt(table)), (None, None))
        changed = body.replace(b"0/0.15", b"0/0.1")
        self.assertEqual(qualify(changed, prior), (None, None))

    def test_every_shared_pair_must_be_complete_even_when_prefix_count_is_correct(self):
        entries, prior = example(4)
        original = entries[NETWORK]
        for k in range(4):
            for j in range(k + 1, 4):
                entries[NETWORK] = [
                    l for i, l in enumerate(original) if i not in (3 + k, 3 + j)
                ]
                self.assertEqual(qualify(report(entries), prior), (None, None))
        entries[NETWORK] = original[:-1] + [original[-2]]
        self.assertEqual(qualify(report(entries), prior), (None, None))
        entries[NETWORK] = original[:-1]
        self.assertEqual(qualify(report(entries), prior), (None, None))

    def test_clipped_misaligned_or_foreign_values_hold_the_complete_table(self):
        entries, prior = example(2)
        body = report(entries)
        for source, target in (
            (b"VRF Default", b"VRF BLUE"),
            (b"Table id 0x0", b"Table id 0x1"),
            (b"VRF Default", b"VRF Default\nVRF Default"),
            (b"IPv4 CEF", b"% message\nIPv4 CEF"),
            (b"Database epoch:        3", b"Database epoch:        4"),
            (f"{len(entries)} prefixes".encode(), b"3 prefixes"),
            (f"{len(entries)}/0 fwd".encode(), b"19/1 fwd"),
            (f"{len(entries)} entries".encode(), b"3 entries"),
            (b"203.0.113.0/24", b"203.0.113.1/24"),
            (b"203.0.113.0/24", b"203.0.113.0/024"),
            (b"1 RR source", b"2 RR source"),
            (b"no flags", b"unrecognized"),
            (b"global/108", b"global/15"),
            (b"global/108", b"global/1048576"),
            (b"label 30", b"label 0"),
            (b"label 30", b"label 1234567"),
            (b"label 30", b"label 30 31"),
            (b"label 30", b"label [30|31]"),
            (b"label 30", b"label 030"),
            (b"label 30", b"label"),
            (b"  nexthop", b" nexthop"),
            (b"  nexthop", b"  recursive via"),
            (b"  1 RR", b"  1 RR\n  1 RR"),
            (b"  receive for", b"  receive from"),
            (b"drop\n  drop", b"drop\n  receive"),
            (b"192.0.2.2 0123ABCD", b"192.0.2.3 0123ABCD"),
            (b" 0123ABCD", b" 0123ABC"),
            (b"Interface source: Ethernet0/0", b"Interface source: Ethernet0/1"),
            (b"cover 192.0.2.0/26", b"cover 192.0.2.64/26"),
            (b"need deagg: 2", b"need deagg: 3"),
            (b"notify cover updated: 1", b"notify cover updated: 0"),
            (b"Covered dependent prefixes: 3", b"Covered dependent prefixes: 2"),
            (b"Loopback0", b"Loopback0/1"),
            (b"Ethernet0/1", b"Ethernet0/01"),
            (b"\n", b"\r\r\r\n"),
            (b"\n", b"\x1b\n"),
        ):
            altered = body.replace(source, target, 1)
            with self.subTest(cell=source, value=target):
                self.assertNotEqual(altered, body)
                self.assertEqual(qualify(altered, prior), (None, None))
        for invalid in (
            None,
            b"",
            b" ",
            b"\xff",
            body + body,
            body + b"--More--",
            body + b" " * 4097,
            b"X" * ((4 << 20) + 1),
        ):
            self.assertEqual(qualify(invalid, prior), (None, None))

    def test_removed_whole_sections_and_duplicate_labels(self):
        entries, prior = example()
        for prefix in entries:
            truncated = {key: s for key, s in entries.items() if key != prefix}
            # Even rebasing all three advertised counts cannot hide this loss.
            with self.subTest(prefix=prefix):
                self.assertEqual(qualify(report(truncated), prior), (None, None))
        extra = "203.0.113.250/32"
        entries[extra] = [x.replace(NETWORK, extra) for x in entries[NETWORK]]
        table = deepcopy(prior[0]["rows"])
        table += [
            {**r, "network": "203.0.113.250", "prefix_length": "32"}
            for r in table
            if r["network"] == "203.0.113.0"
        ]
        evidence = receipt(table)
        self.assertEqual(qualify(report(entries), evidence), (None, None))
        entries[extra][1] = "  local label info: global/109"
        self.assertIsNotNone(qualify(report(entries), evidence)[0])

    def test_pinned_template_is_mandatory_and_checked_each_time(self):
        entries, prior = example()
        body = report(entries)
        self.assertIsNotNone(qualify(body, prior)[0])
        with patch.object(cef, "_PIN", "0" * 64):
            self.assertEqual(qualify(body, prior), (None, None))
        with patch("textfsm.TextFSM.ParseTextToDicts", return_value=[]):
            self.assertEqual(qualify(body, prior), (None, None))
