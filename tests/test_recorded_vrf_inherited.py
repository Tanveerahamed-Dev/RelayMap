"""Synthetic inherited IPv4 paths. All checks run without a device."""

import unittest
from unittest.mock import patch

from relaymap import recorded_vrf as vrf
from relaymap.archive_reader import encoded
from relaymap.catalog import parse
from tests import test_recorded_legacy_vrf as legacy
from tests import test_recorded_scoped_cef as cef
from tests.test_recorded_vrf import INVENTORY, IOS, ROUTES, check, receipt

HEAD = ROUTES.split(b"\nB*", 1)[0] + b"\n"
GROUP = b"      192.0.2.0/25 is subnetted, 1 subnets\n"
CHILD = b"B        192.0.2.128 [200/3] via 203.0.113.2 (RED), 1d05h\n"
PEER = b"B        198.51.100.0/25 [200/0] via 203.0.113.2 (RED), 1d05h\n"
BODY = HEAD + GROUP + CHILD + PEER
EXPLICIT = BODY.replace(b"192.0.2.128 ", b"192.0.2.128/25 ")


class InheritedTail(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def refused(self, body, *prior):
        rows, context, error = check("routes", body, *(prior or (receipt(),)))
        self.assertIsNone(rows)
        self.assertRegex(error, "^[a-z_]+$")
        self.assertEqual(context["basis"], "unconfirmed")
        self.assertEqual(context["linked_rows"], 0)
        self.assertNotIn("inherited_tail_rows", context)

    def test_only_two_printed_cells_recovered_and_original_parse_unchanged(self):
        native = parse(IOS, "routes", BODY)
        self.assertEqual((native[0]["nexthop_vrf"], native[0]["uptime"]), ("", ""))
        expected = [dict(native[0], nexthop_vrf="RED", uptime="1d05h"), native[1]]
        self.assertEqual(parse(IOS, "routes", EXPLICIT), expected)
        for end in (b"\n", b"\r\n", b"\r\r\n"):
            body = BODY.replace(b"\n", end)
            rows, context, error = check("routes", body, receipt())
            self.assertIsNone(error)
            self.assertEqual(rows, expected)
            self.assertEqual(context["inherited_tail_rows"], 1)
            self.assertEqual(context["linked_rows"], 2)
            self.assertEqual(context["basis"], "native_heading")
            for private in (b"BLUE", b"RED", b"1d05h", b"203.0.113.2"):
                self.assertNotIn(private, encoded(context))
            self.assertEqual(legacy.scoped("routes", legacy.receipt(), body)[0], rows)
        self.assertEqual(parse(IOS, "routes", BODY), native)
        rows, context, error = check("routes", EXPLICIT, receipt())
        self.assertIsNone(error)
        self.assertEqual(rows, expected)
        self.assertNotIn("inherited_tail_rows", context)
        moved = HEAD + PEER + GROUP + CHILD
        self.assertEqual(check("routes", moved, receipt())[0], expected[::-1])

    def test_complete_route_inventory_and_group_are_still_required(self):
        for doc in (
            receipt(INVENTORY[:1]),
            receipt(INVENTORY + [INVENTORY[1]]),
            receipt(INVENTORY + [dict(INVENTORY[1], vrf="Red")]),
            receipt([INVENTORY[0], dict(INVENTORY[1], vrf="red")]),
            {**receipt(), "rows_sha256": "0" * 64},
        ):
            self.refused(BODY, doc)
        self.refused(BODY, receipt(), receipt(event=5))
        self.assertIsNone(check("routes", BODY)[0])
        self.assertIsNone(legacy.scoped("routes", legacy.receipt(index=7), BODY)[0])
        for value in (
            HEAD,
            BODY.replace(HEAD, b""),
            BODY.replace(b"BLUE", b"RED"),
            BODY.replace(GROUP, b""),
            BODY.replace(b"1 subnets", b"2 subnets"),
            BODY.replace(b"1 subnets", b"0 subnets"),
            BODY.replace(GROUP, GROUP + GROUP),
            BODY.replace(b"192.0.2.0/", b"203.0.113.0/"),
            BODY.replace(b"192.0.2.0/25", b"192.0.2.0/24"),
            BODY.replace(
                b"is subnetted, 1 subnets", b"is variably subnetted, 1 subnets, 1 masks"
            ),
            BODY.replace(CHILD, CHILD + CHILD),
            BODY.replace(PEER, PEER + b"  after\n"),
            BODY.replace(PEER, PEER + GROUP + CHILD.replace(b".128 ", b".0 ")),
            BODY + b"--More--\n",
            BODY + b"\x1b\n",
        ):
            with self.subTest(value=value):
                self.refused(value)

    def test_one_unchanged_explicit_witness_with_unambiguous_scope(self):
        for term, changed in (
            (b"(RED)", b"(GREEN)"),
            (b" (RED)", b""),
            (b"203.0.113.2", b"203.0.113.3"),
            (b"1d05h", b"1d06h"),
            (b"200/", b"20/"),
            (b"/25 ", b"/26 "),
            (b"B ", b"S "),
            (b"B ", b"B*"),
            (b"1d05h", b"1d05h, Ethernet0/1"),
        ):
            self.refused(BODY.replace(PEER, PEER.replace(term, changed)))
        self.refused(HEAD + GROUP + CHILD)
        green = receipt(INVENTORY + [dict(INVENTORY[1], vrf="GREEN")])
        self.refused(BODY.replace(b"(RED)", b"(GREEN)", 1), green)
        conflict = PEER.replace(b".0/25 ", b".128/25 ").replace(b"RED", b"GREEN")
        self.refused(BODY + conflict, green)
        for name in (b"default", b"BLUE", b"red", b"RED/1", b"A" * 33):
            self.refused(BODY.replace(b"RED", name))

    def test_malformed_clipped_or_extra_cells_are_not_ignored(self):
        for age in (b"24:00:00", b"12:60:00", b"00:00:60", b"1d24h", b"1d0h", b"7d00h"):
            self.refused(BODY.replace(b"1d05h", age))
        for term, changed in (
            (b"B ", b"S "),
            (b"B ", b"B*"),
            (b"203.0.113.2", b"203.0.113.999"),
            (b"(RED)", b"(RED) (RED)"),
            (b"(RED)", b"( RED)"),
            (b"(RED)", b"(RED"),
            (b", 1d05h", b""),
            (b", 1d05h", b", 1d05h, Ethernet0/1"),
            (b", 1d05h", b", 1d05h extra"),
            (b", 1d05h", b",\n  1d05h"),
            (b" (RED)", b"  (RED)"),
        ):
            self.refused(BODY.replace(CHILD, CHILD.replace(term, changed)))

    def test_bounded_numbers_physical_controls_and_other_inherited_paths(self):
        for part in (b"0", b"0200", b"255", b"65537", b"9" * 120):
            self.refused(BODY.replace(b"[200/", b"[" + part + b"/"))
        for part in (b"03", b"4294967296", b"9" * 120):
            self.refused(BODY.replace(b"/3]", b"/" + part + b"]"))
            self.refused(BODY.replace(b"/0]", b"/" + part + b"]"))
        for marker in ("\t", "\u0085", "\u2028", "\u2029", "\u00a0"):
            self.refused(
                BODY.replace(b"1d05h\n", b"1d05h" + marker.encode() + b"\n", 1)
            )
        self.refused(BODY.replace(b" [", b"\t[", 1))
        conflicting = CHILD.replace(b".128 ", b".0 ").replace(b" (RED)", b"")
        self.refused(
            HEAD
            + GROUP.replace(b"1 subnets", b"2 subnets")
            + CHILD
            + conflicting
            + PEER
        )
        valid = BODY.replace(b"/3]", b"/4294967295]")
        self.assertEqual(
            check("routes", valid, receipt())[0][0]["metric"], "4294967295"
        )

    def test_reparse_must_agree_on_every_cell_and_row(self):
        for field in ("network", "metric", "nexthop_vrf", "uptime", "vrf"):
            for index in (0, 1):
                projected = parse(IOS, "routes", EXPLICIT)
                projected[index][field] = "changed"
                with patch.object(
                    vrf, "parse", side_effect=[parse(IOS, "routes", BODY), projected]
                ) as reader:
                    self.refused(BODY)
                    self.assertEqual(reader.call_count, 2)

    def test_cef_still_requires_complete_recursive_and_attachment_evidence(self):
        proofs = cef.evidence()
        priors, named, _ = proofs
        inventory = priors[0]["rows"]
        inventory[0]["interfaces"] = []
        inventory[1]["interfaces"] = ["Et0/2.10"]
        proofs[0] = (receipt(inventory, event=2),)
        body = HEAD + (
            b"B        192.0.2.0/30 is directly connected, Ethernet0/2.10\n"
            b"L        192.0.2.1/32 is directly connected, Ethernet0/2.10\n"
            b"B        198.51.100.0/24 [200/0] via 203.0.113.10, 01:02:03\n"
            b"      198.51.100.0/32 is subnetted, 1 subnets\n"
            b"B        198.51.100.23 [200/3] via 192.0.2.2 (RED), 01:02:03\n"
            b"B        198.51.100.24/32 [200/0] via 192.0.2.2 (RED), 01:02:03\n"
        )
        rows, scope, error = check("routes", body, *proofs[0])
        self.assertIsNone(error)
        self.assertEqual(scope["inherited_tail_rows"], 1)
        named[0].update(receipt(rows, event=8), scope=scope)
        entries = cef.prefix_rows()
        group = entries["192.0.2.0/30"]
        group[0] = group[0][:-1] + ", rib only nolabel, rib defined all labels]"
        group[1:2] = ["  Interest List:", "     - exported attached prefix tracking"]
        source = entries["198.51.100.23/32"]
        source.pop(1)
        entries["198.51.100.24/32"] = [s.replace(".23/32", ".24/32") for s in source]
        output = cef.display(entries)
        parsed, context, issue = cef.check(output, proofs)
        self.assertIsNone(issue)
        self.assertEqual(len(parsed), len(entries))
        self.assertEqual(context["cross_scope_rows"], 2)
        self.assertEqual(context["route_rows_sha256"], named[0]["rows_sha256"])
        self.assertIsNone(
            cef.check(output.replace(b"label 250", b"label 0"), proofs)[0]
        )
        self.assertIsNone(
            cef.check(output.replace(b"203.0.113.1 ", b"203.0.113.4 "), proofs)[0]
        )
        source[1] = "  recursive via 192.0.2.3"
        self.assertIsNone(cef.check(cef.display(entries), proofs)[0])
        named[0]["rows"][3]["nexthop_vrf"] = ""
        self.assertEqual(cef.check(output, proofs)[2], "scoped_cef_route_digest")
