"""Offline simulations of the three-column IOS inventory and strict scope receipts."""

import unittest
from copy import deepcopy
from unittest.mock import patch

from relaymap import recorded_legacy_vrf as compact
from relaymap import recorded_vrf as vrf
from relaymap.archive_reader import encoded, sha
from relaymap.catalog import profile_commands
from tests.test_recorded_vrf import ARP, REPORT, ROUTES

IOS = "cisco_ios"
ARP_ENTRY = ARP.replace(b"GigabitEthernet1", b"Ethernet0/1.10")
BODIES = {"arp": ARP_ENTRY, "route_summary": REPORT, "routes": ROUTES}


def header(column=57):
    return "  " + "Name".ljust(33) + "Default RD".ljust(column - 35) + "Interfaces"


def item(name="BLUE", rd="65000:9", port="Et0/1.10", column=57):
    return "  " + name.ljust(33) + rd.ljust(column - 35) + port


def body(lines):
    return ("\n".join(lines) + "\n").encode("ascii")


def inventory():
    return [header(), item(), " " * 57 + "Lo2", item("RED", "<not set>", "Gi0/0")]


def receipt(rows=None, index=4):
    if rows is None:
        rows = compact.parse(body(inventory()))
    return ({"event": index, "rows": rows, "rows_sha256": sha(encoded(rows))},)


def scoped(key, earlier, value=None):
    return compact.validate(
        IOS,
        vrf.Selection(key, "BLUE"),
        BODIES[key] if value is None else value,
        7,
        earlier,
    )


class Membership(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def refused(self, lines):
        with self.assertRaisesRegex(ValueError, "^[a-z_]+$"):
            compact.parse(body(lines))

    def test_no_unfiltered_or_live_selection(self):
        self.assertNotIn(compact.DATASET, profile_commands(IOS))
        for name in ("show ip vrf", "show vrf", None, b"", " " * 1025):
            self.assertFalse(compact.identify("cisco@ios", name))
            self.assertIsNone(compact.scoped("cisco@ios", name))
        # Digest-only stand-ins never encode or expand a vendor abbreviation.
        short = " " * 10
        full = " " * 15
        with (
            patch.object(compact, "_SHORT", sha(short.encode())),
            patch.object(compact, "_FULL", sha(full.encode())),
        ):
            self.assertTrue(compact.identify("cisco@ios", short))
            self.assertTrue(compact.abbreviated("cisco@ios", short))
            for profile in ("cisco@ios", "cisco@ios-xe"):
                self.assertTrue(compact.identify(profile, full))
                self.assertFalse(compact.abbreviated(profile, full))
            self.assertFalse(compact.identify("cisco@ios-xe", short))
            self.assertFalse(compact.identify("cisco@nx-os", full))
            self.assertFalse(compact.identify("cisco@ios", short + " "))

    def test_legacy_slot_requires_exact_bytes_and_bound_scope(self):
        ending = " " * 8
        for dataset, begin, suffix, _ in compact._FORMS:
            left = "!" * begin
            right = "@" * suffix
            marker = sha((left + "\0" + right).encode("ascii"))
            entry = left + "BLUE" + right + ending
            self.assertIsNone(compact.scoped("cisco@ios", entry))
            with (
                patch.object(compact, "_FORMS", ((dataset, begin, suffix, marker),)),
                patch.object(vrf, "_SUFFIX", sha(ending.encode())),
            ):
                valid = compact.scoped("cisco@ios", entry)
                self.assertEqual(valid, vrf.Selection(dataset, "BLUE"))
                self.assertNotIn("BLUE", repr(valid))
                self.assertIsNone(compact.scoped("cisco@ios-xe", entry))
                for altered in (
                    entry[1:],
                    entry + " ",
                    entry[:-1],
                    entry.replace("!", "?", 1),
                ):
                    self.assertIsNone(compact.scoped("cisco@ios", altered))
                for forbidden in ("Default", "global", "*", "BLUE 2", "A/B", "A" * 33):
                    self.assertIsNone(
                        compact.scoped("cisco@ios", entry.replace("BLUE", forbidden))
                    )

    def test_printed_order_and_missing_column_stay_distinct(self):
        expected = [
            {"vrf": "BLUE", "rd": "65000:9", "interfaces": ["Et0/1.10", "Lo2"]},
            {"vrf": "RED", "rd": "<not set>", "interfaces": ["Gi0/0"]},
        ]
        raw = body(inventory())
        for eol in (b"\n", b"\r\n", b"\r\r\n"):
            observed = compact.parse(raw.replace(b"\n", eol))
            self.assertEqual(expected, observed)
            self.assertTrue(all(tuple(r) == compact.COLUMNS for r in observed))
        self.assertEqual(
            [i["state"] for i in compact.annotations(raw, observed)],
            ["listed_interfaces", "listed_interfaces"],
        )
        with self.assertRaisesRegex(ValueError, "vrf_membership_projection_mismatch"):
            compact.annotations(raw, observed[::-1])
        short = body([header(55), item("BLUE", "<not set>", "", 55)])
        self.assertEqual(
            compact.parse(short), [{"vrf": "BLUE", "rd": "<not set>", "interfaces": []}]
        )
        self.assertEqual(
            compact.annotations(short, compact.parse(short)),
            [{"state": "blank_interface_cell"}],
        )
        self.refused([header(55), item("BLUE", "<not set>", "", 55).rstrip()])

    def test_unsupported_or_spliced_records_are_held(self):
        for invalid in (
            [header()],
            [header(), header()],
            [header(), " " * 57 + "Lo2"],
            [header(), item(), item()],
            [header(), item(), item("blue", port="Et1/2")],
            [header(), item(), item("RED")],
            [header(), item(), " " * 57 + "Et0/1.10"],
            [header(), item(), " " * 56 + "Lo1"],
            [header(), item(), " " * 58 + "Lo1"],
            [header(), item(), " " * 57 + "Lo1 Lo2"],
            [header(), item(port="")],
            [header(), item(port="", rd="<not set>"), " " * 57 + "Lo1"],
            [header(), item()[1:]],
            [header(), item() + " "],
            [header(), item()[:-1] + "X"],
            [header(), item() + "\x00"],
            [header(), item() + "\t"],
            [header(), item(), "--More--"],
            [header(), item(), " %"],
            [header(), item(), " " * 4097],
        ):
            self.refused(invalid)
        for raw in (
            None,
            b"",
            b" \r\n",
            body(inventory()).replace(b"\n", b"\r\r\r\n"),
            b"\xff",
            b"X" * ((4 << 20) + 1),
        ):
            with self.assertRaises(ValueError):
                compact.parse(raw)

    def test_numbers_interfaces_and_nonmember_suffixes_are_checked(self):
        for rd in (
            "01:12",
            "-1:2",
            "1:-5",
            "65536:1",
            "1:65536",
            "1.2.3.4:9",
            "<missing>",
        ):
            self.refused([header(), item(rd=rd)])
        for port in (
            "Et1",
            "Et1/01",
            "Et1/0.0",
            "Et1/2.1.1",
            "Gi0/1/2",
            "Lo1/2",
            "Tu2.1",
            "BD9999999999",
            "ipv4",
            "Lo2 Et1/1",
        ):
            self.refused([header(), item(port=port)])
        with self.assertRaises(ValueError):
            compact.parse(
                body([header(), item(), item("VRF", "1:2", "Lo3"), " " * 57 + "Lo3"])
            )

    def test_earlier_compact_rows_only_no_retroactive_attribution(self):
        for name in BODIES:
            result, meta, reason = scoped(name, receipt())
            self.assertIsNone(reason)
            self.assertTrue(result)
            self.assertEqual(meta["inventory_event"], 4)
            self.assertEqual(meta["inventory_row"], 1)
            self.assertEqual(meta["inventory_sha256"], receipt()[0]["rows_sha256"])
            self.assertEqual(meta["scope_key"], sha(encoded("BLUE")))
            self.assertNotIn("BLUE", repr(meta))
            self.assertNotIn("Et0/1.10", repr(meta))
            for prior in (
                (),
                receipt() * 2,
                receipt(index=7),
                receipt(index=9),
                receipt(index=True),
                receipt([{"vrf": "BLUE"}]),
                receipt([{"vrf": "BLUE", "rd": "<not set>", "interfaces": []}]),
                ({**receipt()[0], "rows_sha256": "a" * 64},),
                receipt([{**receipt()[0]["rows"][0], "protocols": ["ipv4"]}]),
                receipt(
                    [{**receipt()[0]["rows"][0], "interfaces": ["Et1/0", "Et1/0"]}]
                ),
            ):
                rows, denied, error = scoped(name, prior)
                self.assertIsNone(rows)
                self.assertTrue(error)
                self.assertEqual(denied["linked_rows"], 0)
                self.assertNotIn("BLUE", repr(denied))
            self.assertIsNone(
                scoped(name, receipt(), BODIES[name].replace(b"\n", b"\r\r\r\n", 1))[0]
            )
        self.assertEqual(scoped("arp", receipt())[1]["abbreviation_rows"], 1)
        self.assertIsNone(
            scoped("routes", receipt(), ROUTES.replace(b"BLUE", b"RED"))[0]
        )
        self.assertIsNone(
            scoped("route_summary", receipt(), REPORT.replace(b"BLUE", b"RED"))[0]
        )

    def test_port_known_elsewhere_and_missing_are_not_scope_evidence(self):
        original = receipt()[0]["rows"]
        for destination in (None, 1):
            changed = deepcopy(original)
            label = changed[0]["interfaces"].pop(0)
            if destination:
                changed[destination]["interfaces"].append(label)
            rows, _, reason = scoped("arp", receipt(changed))
            self.assertIsNone(rows)
            self.assertIn(
                reason, ("arp_membership_conflict", "arp_membership_unobserved")
            )
        raw = body([header(), item("Default")])
        printed = compact.parse(raw)
        self.assertEqual(
            compact.annotations(raw, printed), [{"state": "reserved_name"}]
        )
        result = compact.validate(
            IOS, vrf.Selection("arp", "Default"), ARP_ENTRY, 8, receipt(printed)
        )
        self.assertIsNone(result[0])
