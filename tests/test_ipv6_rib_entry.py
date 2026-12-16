"""Offline IPv6 route operator entry point and withheld counterexamples."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import digest
from tests.test_route_evidence import cli


SOURCE = Path(__file__).resolve().parents[1] / "examples" / "ip-interfaces" / "ipv6-rib-example.txt"


class Ipv6RibEntryTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))

    def test_saved_default_scope_longest_prefix_and_exact_lines(self):
        original = SOURCE.read_bytes()
        args = ("ipv6-rib", SOURCE, "2001:DB8:200::19", "--scope", "default")
        code, result, err = cli(*args, "--expected", digest(original))
        self.assertEqual((code, err, result["status"]), (0, "", "recorded_ipv6_route"))
        self.assertTrue(result["expected_digest_checked"])
        self.assertEqual((result["destination"], result["scope_observed"], result["prefix"]),
                         ("2001:db8:200::19", "default", "2001:db8:200::/64"))
        path, = result["paths"]
        self.assertEqual((path["via"], path["interface"], path["link_local_next_hop"]),
                         ("fe80::2", "Ethernet0/1", True))
        self.assertEqual((path["distance"], path["metric"], path["prefix_line"], path["via_line"]),
                         (1, 0, 8, 9))
        self.assertNotIn("tool", result)
        self.assertEqual(SOURCE.read_bytes(), original)
        self.assertIn("packet delivery", result["statement_scope"])
        code, _, err = cli(*args, "--expected", "0" * 64)
        self.assertEqual(code, 1)
        self.assertIn("reply digest mismatch", err)

    def test_connected_receive_and_unresolved_default_remain_distinct(self):
        queries = (
            ("2001:db8:100::a", 0, "directly_connected", []),
            ("2001:db8:100::1", 0, "receive", []),
            ("2001:db8:300::1", 2, "address", ["egress_interface_not_printed"]),
        )
        for target, expected_code, form, expected_issues in queries:
            with self.subTest(target=target):
                code, outcome, _ = cli("ipv6-rib", SOURCE, target, "--scope", "default")
                self.assertEqual(code, expected_code)
                self.assertEqual(outcome["paths"][0]["form"], form)
                self.assertEqual(outcome["evidence_gaps"], expected_issues)
        code, result, _ = cli("ipv6-rib", SOURCE, "2001:db8:100::1", "--scope", "BLUE")
        self.assertEqual((code, result["paths"]), (2, []))
        self.assertIn("requested_scope_not_observed", result["evidence_gaps"])
        code, result, _ = cli("ipv6-rib", SOURCE, "fe80::2", "--scope", "default")
        self.assertEqual((code, result["paths"]), (2, []))
        self.assertIn("link_local_destination_zone_unknown", result["evidence_gaps"])

    def test_loopback_cannot_appear_to_use_a_valid_default_egress(self):
        with TemporaryDirectory() as td:
            file = Path(td) / "Default with interface"
            file.write_bytes(SOURCE.read_bytes().replace(b"via 2001:DB8:300::1", b"via 2001:DB8:300::1, Ethernet0/2"))
            code, result, _ = cli("ipv6-rib", file, "2001:db8:300::10", "--scope", "default")
            self.assertEqual((code, result["prefix"]), (0, "::/0"))
            code, result, message = cli("ipv6-rib", file, "::1", "--scope", "default")
            self.assertEqual((code, result), (1, None))
            self.assertIn("loopback", message)

    def test_bad_layout_never_turns_into_negative_match_or_chosen_alternative(self):
        raw = SOURCE.read_bytes()
        with TemporaryDirectory() as td:
            folder = Path(td)
            sources = {
                "count-too-high": raw.replace(b"4 entries", b"6 entries", 1),
                "clipped": raw.rstrip(b"\n"),
                "unlabelled": raw.replace(b" - default - ", b" - ", 1),
                "paging": raw + b"--More--\n",
            }
            for label, content in sources.items():
                file = folder / label
                file.write_bytes(content)
                code, view, _ = cli("ipv6-rib", file, "2001:db8:200::19", "--scope", "default")
                self.assertEqual((code, view["status"], view["paths"]), (2, "inconclusive", []))
                self.assertNotIn("no_matching_saved_prefix", view["evidence_gaps"])
            alternatives = raw.replace(b"via FE80::2, Ethernet0/1\n",
                                       b"via FE80::2, Ethernet0/1\n     via FE80::3, Ethernet0/2\n")
            file = folder / "two alternatives"
            file.write_bytes(alternatives)
            code, view, _ = cli("ipv6-rib", file, "2001:db8:200::19", "--scope", "default")
            self.assertEqual((code, view["status"], view["matching_paths"]), (2, "inconclusive", 2))
            self.assertIn("multiple_recorded_paths", view["evidence_gaps"])
