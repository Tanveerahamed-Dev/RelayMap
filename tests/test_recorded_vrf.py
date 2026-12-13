"""Scope checks against simulated rows only. No appliance log is distributed."""

import copy
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import recorded_vrf as recorded
from relaymap.archive_reader import encoded, sha
from relaymap.catalog import COMMANDS, parse
from relaymap.recorded_vrf import Selection, identify, validate

IOS = "cisco_ios"
ROOT = Path(__file__).resolve().parents[1] / "examples"
EDGE = ROOT / "routing/responses/edge"
SUMMARY = ROOT / "route-limits/responses/edge-01"
INVENTORY = parse(IOS, "vrfs", (EDGE / "vrfs.txt").read_bytes())
ROUTES = (EDGE / "routes.BLUE.txt").read_bytes()
REPORT = (SUMMARY / "route_summary.BLUE.txt").read_bytes()
# Same field order and punctuation as the NTC IOS ARP reference.
HEADER = b"Protocol  Address              Age(min)       Hardware Addr     Type      Interface\n"
ARP = HEADER + b"Internet  192.0.2.3  1  0200.0000.0003  ARPA  GigabitEthernet1\n"
OTHER = b"Internet  192.0.2.4  -  0200.0000.0004  ARPA  GigabitEthernet2\n"
CASES = {"arp": ARP, "routes": ROUTES, "route_summary": REPORT}


def receipt(rows=INVENTORY, event=3):
    return {"event": event, "rows": rows, "rows_sha256": sha(encoded(rows))}


def check(dataset, raw, *earlier, name="BLUE"):
    return validate(IOS, Selection(dataset, name), raw, tuple(earlier))


class Recognition(unittest.TestCase):
    def test_the_fingerprint_gate_is_family_role_and_separator_specific(self):
        # Simulate a digest match with blank test padding. No literal recorded
        # suffix or real operator value is included in the public repository.
        padding = " " * 8
        valid = {
            "arp": "show ip arp vrf BLUE ",
            "routes": "show ip route vrf BLUE",
            "route_summary": "show ip route vrf BLUE summary ",
        }
        for dataset, prefix in valid.items():
            self.assertIsNone(identify("cisco@ios", prefix + padding))
            with patch.object(recorded, "_SUFFIX", sha(padding.encode())):
                for family in ("cisco@ios", "cisco@ios-xe"):
                    selected = identify(family, prefix + padding)
                    self.assertEqual(selected, Selection(dataset, "BLUE"))
                    self.assertNotIn("BLUE", repr(selected))
                    for case in (
                        prefix,
                        prefix + " " + padding,
                        prefix + padding[:-1],
                        prefix + padding + "X",
                        prefix.upper() + padding,
                        prefix.replace("BLUE", "default") + padding,
                        prefix.replace("BLUE", "*") + padding,
                        prefix.replace("BLUE", "a") + padding,
                        prefix.replace("BLUE", "A" * 33) + padding,
                        prefix.replace("BLUE", "BLUE RED") + padding,
                        prefix.replace("BLUE", "BLUE\nRED") + padding,
                    ):
                        self.assertIsNone(identify(family, case))
                self.assertIsNone(identify("cisco@nx-os", prefix + padding))
        for operation in COMMANDS[IOS].values():
            self.assertIsNone(identify("cisco@ios", operation))
        self.assertIsNone(identify("cisco@ios", b""))
        self.assertIsNone(identify("cisco@ios", None))

    def test_unqualified_tables_and_other_profiles_cannot_be_promoted(self):
        for dataset, raw in CASES.items():
            self.assertIsNone(
                validate("cisco_nxos", Selection(dataset, "BLUE"), raw, (receipt(),))[0]
            )
            for name in ("", "A", "ALL", "default", "global", "BLUE/RED"):
                self.assertIsNone(check(dataset, raw, receipt(), name=name)[0])
        self.assertIsNone(check("routes", ROUTES.split(b"\n", 1)[1], receipt())[0])
        self.assertIsNone(
            check("route_summary", REPORT.split(b"\n", 1)[1], receipt())[0]
        )


class EarlierEvidence(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def test_missing_stale_or_ambiguous_inventory_blocks_all_datasets(self):
        wrong_case = [{**INVENTORY[0], "vrf": "Blue"}, INVENTORY[1]]
        for dataset, raw in CASES.items():
            for prior in (
                (),
                (receipt(), receipt(event=4)),
                (receipt(event=True),),
                (receipt(event=0),),
                (receipt([INVENTORY[1]]),),
                (receipt(wrong_case),),
                (receipt(INVENTORY + wrong_case),),
                (receipt(INVENTORY + [INVENTORY[0]]),),
                (receipt([]),),
                (receipt([{}]),),
                (None,),
                ({**receipt(), "rows_sha256": "0" * 64},),
                ({**receipt(), "rows": [INVENTORY[1]]},),
            ):
                with self.subTest(dataset=dataset):
                    rows, ctx, reason = check(dataset, raw, *prior)
                    self.assertIsNone(rows)
                    self.assertTrue(reason)
                    self.assertEqual(ctx["basis"], "unconfirmed")
                    self.assertEqual(ctx["linked_rows"], 0)

    def test_native_headers_and_scope_identity_are_required_separately(self):
        for dataset, raw in CASES.items():
            original = copy.deepcopy(INVENTORY)
            rows, context, error = check(dataset, raw, receipt())
            self.assertIsNone(error)
            self.assertEqual(rows, parse(IOS, dataset, raw))
            self.assertEqual(
                context["basis"],
                "interface_membership" if dataset == "arp" else "native_heading",
            )
            self.assertEqual(context["inventory_event"], 3)
            self.assertEqual(context["inventory_row"], 1)
            self.assertEqual(context["inventory_sha256"], receipt()["rows_sha256"])
            self.assertEqual(context["scope_key"], sha(encoded("BLUE")))
            self.assertEqual(context["linked_rows"], len(rows))
            self.assertEqual(context["abbreviation_rows"], int(dataset == "arp"))
            self.assertEqual(original, INVENTORY)
            for fragment in (b"BLUE", b"RED", b"192.0.2.", b"Gi1", b"GigabitEthernet"):
                self.assertNotIn(fragment, encoded(context))
            for linebreak in (b"\r\n", b"\r\r\n"):
                self.assertEqual(
                    check(dataset, raw.replace(b"\n", linebreak), receipt()),
                    (rows, context, error),
                )
            other = check(dataset, raw, receipt(), name="RED")
            self.assertIsNone(other[0])
            self.assertNotEqual(other[1]["scope_key"], context["scope_key"])

    def test_other_table_and_mismatched_or_duplicate_headings(self):
        for key, raw in (("routes", ROUTES), ("route_summary", REPORT)):
            for sample in (
                raw.replace(b"BLUE", b"RED"),
                raw.splitlines(keepends=True)[0] + raw,
                raw + raw,
                raw + b"--More--\n",
                raw + b"\n% Invalid input detected\n",
                b"",
            ):
                self.assertIsNone(check(key, sample, receipt())[0])
            self.assertIsNone(
                check(key, REPORT if key == "routes" else ROUTES, receipt())[0]
            )
        mutated = REPORT.replace(b"Total           1", b"Total           2")
        self.assertNotEqual(mutated, REPORT)
        self.assertEqual(
            check("route_summary", mutated, receipt())[2], "summary_count_mismatch"
        )

    def test_same_device_independent_scopes_are_distinct(self):
        for dataset, blue, red in (
            ("arp", ARP, HEADER + OTHER),
            ("routes", ROUTES, (EDGE / "routes.RED.txt").read_bytes()),
            ("route_summary", REPORT, (SUMMARY / "route_summary.RED.txt").read_bytes()),
        ):
            accepted = []
            for name, raw in (("BLUE", blue), ("RED", red)):
                read, ctx, reason = check(dataset, raw, receipt(), name=name)
                self.assertIsNone(reason)
                self.assertTrue(read)
                accepted.append((ctx["scope_key"], ctx["inventory_row"]))
            self.assertEqual(
                accepted, [(sha(encoded("BLUE")), 1), (sha(encoded("RED")), 2)]
            )


class MemberLinks(unittest.TestCase):
    def test_exact_and_corroborated_interface_abbreviations(self):
        for short, long in (
            ("Gi1", "GigabitEthernet1"),
            ("Et0/1.15", "Ethernet0/1.15"),
            ("BD103", "BDI103"),
            ("GigabitEthernet1", "GigabitEthernet1"),
        ):
            prior = receipt([{**INVENTORY[0], "interfaces": [short]}])
            data = ARP.replace(b"GigabitEthernet1", long.encode())
            rows, ctx, reason = check("arp", data, prior)
            self.assertIsNone(reason)
            self.assertEqual(rows[0]["interface"], long)
            self.assertEqual(ctx["abbreviation_rows"], int(short != long))

    def test_incomplete_conflicting_and_ambiguous_arps_withhold_the_whole_table(self):
        for row in (
            OTHER,
            OTHER.replace(b"GigabitEthernet2", b""),
            OTHER.replace(b"GigabitEthernet2", b"GigabitEthernet1.1"),
            OTHER.replace(b"GigabitEthernet2", b"GigabitEthernet01"),
            OTHER.replace(b"GigabitEthernet2", b"gigabitethernet1"),
            OTHER.replace(b"GigabitEthernet2", b"GigabitEthernet1").replace(
                b"0200.0000.0004", b"Incomplete"
            ),
            OTHER.replace(b"GigabitEthernet2", b"GigabitEthernet1").replace(
                b"  - ", b"  unknown "
            ),
            OTHER.replace(b"GigabitEthernet2", b"GigabitEthernet1 trailing"),
            HEADER,
        ):
            self.assertIsNone(check("arp", ARP + row, receipt())[0])
        for interfaces in (
            ["Gi1"],
            ["GigabitEthernet1"],
            ["Gig1"],
            ["GE1"],
            ["gi1"],
            ["Gi1", "Gi1"],
        ):
            rows = [INVENTORY[0], {**INVENTORY[1], "interfaces": interfaces}]
            self.assertEqual(
                check("arp", ARP, receipt(rows))[2], "arp_membership_ambiguous"
            )
        for labels in (
            ["Gi1", "Gi1"],
            ["Gig1"],
            ["Gi1.10"],
            ["gi1"],
            ["Gi01"],
            [],
            None,
        ):
            rows = [{**INVENTORY[0], "interfaces": labels}, INVENTORY[1]]
            self.assertIsNone(check("arp", ARP, receipt(rows))[0])

    def test_matching_unknown_interface_type_does_not_certify_membership(self):
        prior = receipt([{**INVENTORY[0], "interfaces": ["Unverified1"]}])
        unknown = ARP.replace(b"GigabitEthernet1", b"Unverified1")
        self.assertIsNone(check("arp", unknown, prior)[0])
