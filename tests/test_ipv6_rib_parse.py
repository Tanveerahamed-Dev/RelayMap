"""Synthetic documentation-address fixtures for the saved IPv6 RIB reader."""

import hashlib
import json
import unittest
from unittest.mock import patch

from relaymap.ipv6_rib_parse import _LEGENDS, read_ios_xe_ipv6_rib as read


# Independent pins of the public code legends, not device output. Each digest
# covers the lines after removing Codes: and normalizing horizontal whitespace.
BGP = "6f0759f5944b79b09ce7f5893a5ec62c439d4b6ee5b09a107945c363d6448f13"
SEVEN_ROUTES = "3328fdbc92554d3582973493ac2be3252a3e8b4828329e86848f9f00eb70b66a"
CATALYST = "061e0127d2d1080251be6d2691e6e9c38ddfa5ad7ee13cf116323b62e7e29474"
ISR = "d193b976018410ba5882aaa9826eecd341b9e79f72512a9919ed5a3fd347af74"
KNOWN = {hashlib.sha256("\n".join(group).encode()).hexdigest(): group for group in _LEGENDS}
SHORT = ("Codes: C - Connected, L - Local, S - Static, R - RIP, B - BGP\n"
         "       I1 - ISIS L1, I2 - ISIS L2, IA - ISIS interarea\n")
CONNECTED = "C   2001:DB8:10::/64 [0/0]\n     via Ethernet0/0, directly connected\n"
LOCAL = "L   2001:DB8:10::1/128 [0/0]\n     via Ethernet0/0, receive\n"
ROUTE = "B   2001:DB8:20::/64 [90/1]\n     via FE80::2, Ethernet0/0\n"
SECOND = "     via FE80::3, GigabitEthernet0/0/2\n"
SPECIAL = "L   FF00::/8 [0/0]\n     via Null0, receive\n"
STATIC = "S   ::/0 [1/0]\n     via 2001:DB8:10::5\n"


def display(data, count=1, legend=BGP):
    title = f"IPv6 Routing Table - default - {count} entries\n"
    codes = SHORT if legend is None else "Codes: " + "\n       ".join(KNOWN[legend]) + "\n"
    return (title + codes + data).encode("ascii")


class IOSXeSavedIPv6Rib(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))

    def held(self, body, reason=None):
        result = read(body)
        self.assertEqual(result["status"], "unqualified")
        self.assertEqual(result["rows"], [])
        self.assertTrue(result["reason"])
        if reason:
            self.assertEqual(result["reason"], reason)
        safe = json.dumps(result).lower()
        for token in ("2001:db8", "ethernet", "private-canary"):
            self.assertNotIn(token, safe)
        return result

    def test_four_entry_xe_guide_shape_and_exact_physical_lines(self):
        body = display(CONNECTED + LOCAL + ROUTE + SPECIAL, 4)
        result = read(body)
        self.assertEqual(result["status"], "qualified")
        self.assertEqual(result["vrf"], "default")
        self.assertIsNone(result["reason"])
        for key in ("declared_count", "prefix_count", "path_count"):
            self.assertEqual(result[key], 4)
        self.assertEqual(result, json.loads(json.dumps(result)))
        self.assertEqual(result, read(body.replace(b"\n", b"\r\n")))
        self.assertEqual(result, read(body.replace(b"     via ", b"\tvia\t")))
        rows = result["rows"]
        self.assertEqual([row["prefix_line"] for row in rows], [10, 12, 14, 16])
        self.assertEqual([row["paths"][0]["via_line"] for row in rows], [11, 13, 15, 17])
        self.assertEqual(rows[2], {
            "row_number": 3, "prefix": "2001:db8:20::/64", "code": "B",
            "distance": 90, "metric": 1, "prefix_line": 14,
            "paths": [{"path_position": 1, "via": "fe80::2", "interface": "Ethernet0/0",
                       "form": "address", "null_interface": False, "via_line": 15}],
        })
        self.assertEqual([row["paths"][0]["form"] for row in rows],
                         ["directly_connected", "receive", "address", "receive"])
        self.assertEqual([row["paths"][0]["via"] for row in rows], [None, None, "fe80::2", None])
        self.assertEqual(rows[3]["prefix"], "ff00::/8")
        self.assertTrue(rows[3]["paths"][0]["null_interface"])
        self.assertNotIn("drop", json.dumps(result))

    def test_documented_seven_route_layout_preserves_null_and_bgp_without_port(self):
        rest = (
            "OE2 2001:db8:11::1/128 [110/20]\n   via fe80::2, GigabitEthernet0/0/1\n"
            "LC  2001:db8:12::3/128 [0/0]\n   via Loopback1, receive\n"
            "S   2001:db8:13::4/128 [1/0]\n   via Null0, directly connected\n"
            "B   2001:db8:14::5/128 [200/0]\n   via 2001:db8:13::4\n"
        )
        result = read(display(CONNECTED + LOCAL + rest + SPECIAL, 7, SEVEN_ROUTES))
        self.assertEqual(result["status"], "qualified")
        self.assertEqual(result["prefix_count"], 7)
        self.assertEqual(result["rows"][2]["code"], "OE2")
        self.assertTrue(result["rows"][4]["paths"][0]["null_interface"])
        self.assertIsNone(result["rows"][5]["paths"][0]["interface"])

    def test_literal_unspecified_is_not_an_invented_address_or_a_null_interface(self):
        body = display(
            "C  2001:DB8:10::/64 [0/0]\n   via ::, Ethernet1/0\n"
            "L  FE80::/10 [0/0]\n   via ::, Null0\n"
            "S  2001:DB8:12::/64 [1/0]\n   via 2001:DB8:10::7, Null\n",
            3, None,
        )
        result = read(body)
        self.assertEqual(result["status"], "qualified")
        paths = [row["paths"][0] for row in result["rows"]]
        self.assertEqual([p["via"] for p in paths], ["::", "::", "2001:db8:10::7"])
        self.assertEqual([p["null_interface"] for p in paths], [False, True, True])
        self.assertEqual([p["interface"] for p in paths], ["Ethernet1/0", "Null0", "Null"])
        self.assertEqual(result, read(body.replace(b"ISIS interarea", b"IIS interarea")))

    def test_static_default_and_observed_ospf_token(self):
        result = read(display(STATIC, 1, ISR))
        self.assertEqual(result["status"], "qualified")
        self.assertEqual(result["rows"][0]["prefix"], "::/0")
        self.assertEqual(result["rows"][0]["prefix_line"], 10)
        self.assertIsNone(result["rows"][0]["paths"][0]["interface"])
        self.assertEqual(result, read(display(STATIC, 1, ISR).replace(b"1 entries", b"1 entry")))
        ospf = "O   2001:DB8::/32 [110/0]\n   via ::, Null0\n"
        self.assertEqual(read(display(ospf, 1, CATALYST))["status"], "qualified")
        self.held(display(ospf, 1, None), "unsupported_code")

    def test_multiple_ordered_vias_share_one_prefix_but_never_a_line_or_implicit_scope(self):
        more = SECOND.replace("FE80::3", "FE80::2")
        body = display(ROUTE + "\n" + more + STATIC, 2)
        result = read(body)
        self.assertEqual((result["prefix_count"], result["path_count"]), (2, 3))
        first = result["rows"][0]["paths"]
        self.assertEqual([p["via"] for p in first], ["fe80::2", "fe80::2"])
        self.assertEqual([p["interface"] for p in first], ["Ethernet0/0", "GigabitEthernet0/0/2"])
        self.assertEqual([p["via_line"] for p in first], [11, 13])
        self.assertEqual([p["path_position"] for p in first], [1, 2])
        self.assertEqual(result["rows"][1]["paths"][0]["path_position"], 1)
        self.held(body.replace(b"2 entries", b"3 entries"), "declared_count_mismatch")

    def test_scope_is_literal_and_no_table_or_empty_is_inferred(self):
        body = display(ROUTE)
        no_label = self.held(body.replace(b"default - ", b""), "unlabelled_scope")
        self.assertIsNone(no_label["vrf"])
        self.assertEqual(no_label["declared_count"], 1)
        for label in (b"private-canary", b"Default", b"default/base"):
            self.held(body.replace(b"default", label), "unsupported_scope")
        self.held(body + body, "unsupported_line")
        self.held(body + body.replace(b"default", b"alternate"), "unsupported_line")
        self.held(display("", 0), "no_data_rows")
        self.held(display("", 1), "declared_count_mismatch")
        self.held(display(ROUTE + SPECIAL, 1), "declared_count_mismatch")
        self.held(display(ROUTE, 2), "declared_count_mismatch")
        for count in (b"01", b"+1", b"1.0", b"-1", b"one"):
            self.held(body.replace(b"1 entries", count + b" entries"), "unsupported_header")

    def test_complete_known_legend_only(self):
        body = display(ROUTE)
        self.held(body.replace(b"Codes:", b"Other:"), "missing_legend")
        self.held(body.replace(b"NDr - Redirect", b"NDr - private-canary"), "unsupported_legend")
        self.held(body.replace(b"       lA - LISP away, a - Application\n", b""), "unsupported_legend")
        self.held(display(ROUTE.replace("B   ", "D   ")), "unsupported_code")
        self.held(display(ROUTE.replace("B   ", "Z   ")), "unsupported_code")

    def test_noncanonical_network_or_unsupported_prefix_does_not_change_membership(self):
        for prefix in (
            "2001:DB8:20::1/64", "2001:db8::/129", "2001:db8::/064", "2001:DB8:20:1::/48",
            "2001:db8::1::/64", "192.0.2.0/24", "::ffff:c000:0201/128", "::ffff:192.0.2.1/128",
            "ff02::/16", "fe80::/64", "::/128", "fe80::%Vlan10/64", "2001:db8::",
        ):
            with self.subTest(prefix=prefix):
                self.held(display(ROUTE.replace("2001:DB8:20::/64", prefix)))
        self.held(display(LOCAL.replace("10::1/128", "10::/64")), "unsupported_prefix")
        self.held(display(CONNECTED.replace("2001:DB8:10::", "FF02::")), "unsupported_prefix")
        self.held(display(SPECIAL.replace("Null0", "Ethernet0/0")), "inconsistent_path")

    def test_distances_and_metrics_are_not_coerced(self):
        for pair in ("255/1", "256/1", "0/1", "090/1", "90/00", "90/4294967296", "90/-1"):
            self.held(display(ROUTE.replace("90/1", pair)))
        self.held(display(LOCAL.replace("0/0]", "1/0]")), "invalid_distance_metric")
        self.held(display(CONNECTED.replace("0/0]", "0/1]")), "invalid_distance_metric")
        result = read(display(ROUTE.replace("90/1", "254/4294967295")))
        self.assertEqual(result["rows"][0]["metric"], 4294967295)

    def test_duplicate_and_incomplete_sequences_do_not_return_a_partial_aggregate(self):
        self.held(display(SECOND + ROUTE), "orphan_via")
        self.held(display(ROUTE.splitlines(True)[0]), "missing_via")
        self.held(display(ROUTE + LOCAL.splitlines(True)[0], 2), "missing_via")
        self.held(display(ROUTE.splitlines(True)[0] + LOCAL, 2), "missing_via")
        alias = ROUTE.replace("2001:DB8:20::", "2001:0db8:20:0:0:0:0:0")
        self.held(display(ROUTE + alias, 2), "duplicate_prefix")
        self.held(display(ROUTE + "    via fe80:0:0:0:0:0:0:2, Ethernet0/0\n"), "duplicate_via")
        self.held(display(CONNECTED + "    via Ethernet0/1, directly connected\n"), "mixed_paths")
        self.held(display(STATIC + "    via Null0, directly connected\n"), "mixed_paths")
        for extra in (" --More--\n", "   via\n", "   via private-canary\n", "  ...\n",
                      "private-canary\n", "  via FE80::3, Ethernet0/2 [Shortcut]\n"):
            self.held(display(ROUTE + extra))

    def test_link_local_requires_an_exact_interface_and_unrecognized_tokens_hold(self):
        for value in ("FE80::2", "FE80::2, Null0"):
            self.held(display(ROUTE.replace("FE80::2, Ethernet0/0", value)),
                      "link_local_interface_required")
        for value in (
            "192.0.2.2", "ff02::1", "::FFFF:C000:201", "::1", "::", "FE80::2%Ethernet0/0",
            "FE80::2, Ethernet0/", "FE80::2, Vlan4095", "FE80::2, Ethernet0/0 secret",
            "FE80::2, Ethernet0/0, Ethernet0/2", "FE80::2,", "FE80::2, eThErnet0/0",
            "FE80::2, Gi", "FE80::2, unsupported", "Null0, receive", "Ethernet0/1, directly connected",
        ):
            self.held(display(ROUTE.replace("FE80::2, Ethernet0/0", value)))
        self.held(display(LOCAL.replace("receive", "directly connected")), "inconsistent_path")
        self.held(display(LOCAL.replace("Ethernet0/0, receive", "FE80::3, Ethernet0/0")),
                  "inconsistent_path")

    def test_no_silent_truncation_unicode_separator_or_raw_echo(self):
        body = display(ROUTE)
        for data in (b"", None, "text", bytearray(body)):
            self.held(data, "missing_response")
        for data in (body[:-1], body[:-2], body[:-1] + b"\r"):
            self.held(data, "unterminated_line")
        for separator in (b"\v", b"\r", b"\x1b", b"\x00", b"\xc2\xa0", b"\xe2\x80\xa8"):
            self.held(body.replace(b", Ethernet", b"," + separator + b"Ethernet"), "unsupported_bytes")
        self.held(body.replace(b"\n", b"\r\r\n"), "unsupported_bytes")
        self.held(body + b" " * 4097 + b"\n", "line_limit")
        self.held(body + b"x" * (16 << 20), "response_limit")
        self.held(display(ROUTE, 65537), "prefix_limit")

    def test_continuation_budget_with_inverse_limit(self):
        paths = "".join(f"    via FE80::{n:x}, Ethernet0/0\n" for n in range(1, 257))
        data = ROUTE.splitlines(True)[0] + paths
        result = read(display(data))
        self.assertEqual((result["prefix_count"], result["path_count"]), (1, 256))
        self.assertEqual(result["rows"][0]["paths"][-1]["path_position"], 256)
        self.held(display(data + SECOND), "path_limit")
