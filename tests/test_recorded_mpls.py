"""Simulated MPLS detail and CEF displays. No getters, transport or live target."""

import copy
import json
import unittest
from unittest.mock import patch

from relaymap import recorded_mpls as mpls
from relaymap.archive_reader import encoded, sha
from relaymap.catalog import profile_commands

HEAD = [
    "Local      Outgoing   Prefix           Bytes Label   Outgoing   Next Hop",
    "Label      Label      or Tunnel Id     Switched      interface",
]
END = "\tNo output feature configured"
# Synthetic capture tokens, never passed to a network operation.
_WIRE = "020000000001020000000002"
BASE = "192.0.2.0/24"
HOP = "198.51.100.1"
SINGLE = [
    f"{'16':11}{'32':11}{BASE:17}{'120':14}{'Et1/0':11}{HOP}",
    "\tMAC/Encaps=14/18, MRU=1500, Label Stack{32}",
    "\t" + _WIRE + "8847 00020000",
    END,
]
POP = [
    f"{'17':11}{'Pop Label':11}{'192.0.2.9/32':17}{'0':14}{'Et1/1':11}198.51.100.2",
    "\tMAC/Encaps=14/14, MRU=1500, Label Stack{}",
    "\t" + _WIRE + "8847",
    END,
]
EXPLICIT = [
    f"{'18':11}{'explicit-n':11}{'192.0.2.8/32':17}{'0':14}{'Et1/2':11}198.51.100.3",
    "\tMAC/Encaps=14/18, MRU=1500, Label Stack{}",
    "\t" + _WIRE + "8847 00000000",
    END,
]
VPN = [
    f"{'19':11}{'No Label':11}198.51.100.32/32[V]   \\",
    " " * 39 + f"{'0':14}{'Et1/0.100':11}192.0.2.10",
    "\tMAC/Encaps=18/18, MRU=1530, Label Stack{}",
    "\t" + _WIRE + "810000640800",
    "\tVPN route: BLUE",
    END,
]
AGGREGATE = [
    f"{'20':11}{'No Label':11}{'192.0.2.0/24[V]':17}{'0':14}aggregate/BLUE",
    "\tMAC/Encaps=0/0, MRU=0, Label Stack{}",
    "\tVPN route: BLUE",
    END,
]


def raw(body):
    return ("\n".join(body) + "\n").encode("ascii")


def pair(label="16", prefix=BASE, port="Ethernet1/0", next_hop=HOP, outgoing="32"):
    ip, size = prefix.split("/")
    return (
        {
            "ip_address": ip,
            "prefix_length": size,
            "interface": [port],
            "nexthop": [next_hop],
        },
        {
            "state": "nexthop",
            "vrf": "Default",
            "local_label_info": "global/" + label,
            "outgoing_label": [outgoing],
            "epoch": "0",
            "flags": [],
            "per_destination_sharing": False,
        },
    )


def prior(*observations):
    items, annotation = map(list, zip(*observations, strict=True))
    return {
        "event": 4,
        "rows": items,
        "rows_sha256": sha(encoded(items)),
        "notes": annotation,
        "context_sha256": sha(encoded(annotation)),
    }


def sharing():
    return [
        *SINGLE,
        "    Per-destination load-sharing, slots: 0",
        f"{'':11}{'33':11}{BASE:17}{'128':14}{'Et1/1':11}198.51.100.2",
        "\tMAC/Encaps=14/18, MRU=1500, Label Stack{33}",
        "\t" + _WIRE + "8847 00021000",
        END,
        "    Per-destination load-sharing, slots: 1",
    ]


class Forwarding(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))

    def reject(self, lines):
        with self.assertRaisesRegex(ValueError, "^[a-z_]+$"):
            mpls.parse(raw(lines))

    def test_only_recorded_forms(self):
        self.assertNotIn(mpls.DATASET, profile_commands("cisco_ios"))
        for family in ("cisco@ios", "cisco@ios-xe", "cisco@nx-os", None):
            for text in (
                "show mpls forwarding-table detail",
                None,
                b"",
                "",
                " " * 1025,
            ):
                self.assertFalse(mpls.identify(family, text))
        self.assertNotEqual(mpls._MAPPED, mpls._LEGACY)

    def test_ordered_path_cells_and_masked_evidence(self):
        data = raw(HEAD + SINGLE + POP + EXPLICIT + VPN + AGGREGATE)
        rows = mpls.parse(data)
        notes = mpls.annotations(data, rows)
        self.assertEqual(
            [r["state"] for r in notes],
            [
                "numeric_label",
                "pop_displayed",
                "explicit_marker",
                "no_label_displayed",
                "aggregate_displayed",
            ],
        )
        for row in rows:
            self.assertEqual(tuple(row), mpls.COLUMNS)
            self.assertTrue(all(type(v) is str for v in row.values()))
        self.assertEqual(rows[0]["label_stack"], "32")
        self.assertEqual(rows[2]["outgoing_label"], "explicit-n")
        self.assertEqual(rows[2]["label_stack"], "")
        self.assertEqual(rows[3]["vpn_route"], "BLUE")
        self.assertEqual(rows[3]["prefix_or_tunnel_id"], "198.51.100.32/32[V]")
        self.assertEqual(rows[4]["next_hop"], "")
        refs = prior(
            pair(),
            pair("17", "192.0.2.9/32", "Ethernet1/1", "198.51.100.2", ""),
            pair("18", "192.0.2.8/32", "Ethernet1/2", "198.51.100.3", "explicit-null"),
        )
        evidence = mpls.confirm_cef(data, rows, 7, refs)
        self.assertEqual(evidence["global_paths"], 3)
        for key in (
            "numeric_label_matches",
            "pop_with_absent_label",
            "explicit_marker_pairs",
        ):
            self.assertEqual(evidence[key], 1)
        self.assertEqual(evidence["vpn_paths"], 2)
        self.assertEqual(evidence["vpn_check"], "outside_comparison")
        for hidden in ("192.0.2.", "198.51.100.", "BLUE", "Ethernet"):
            self.assertNotIn(hidden, json.dumps(evidence))
        self.assertNotIn(_WIRE, json.dumps([rows, notes, evidence]))

    def test_complete_sharing_group_and_prior_cover(self):
        items = sharing()
        data = raw(HEAD + items)
        rows = mpls.parse(data)
        self.assertEqual([r["local_label"] for r in rows], ["16", "16"])
        self.assertEqual([r["slots"] for r in rows], ["0", "1"])
        a, b = pair()
        a["interface"].append("Ethernet1/1")
        a["nexthop"].append("198.51.100.2")
        b["state"] = "shared_nexthops"
        b["per_destination_sharing"] = True
        b["outgoing_label"].append("33")
        proof = mpls.confirm_cef(data, rows, 5, prior((a, b)))
        self.assertEqual(proof["global_paths"], 2)
        for wrong in (
            items[:-1],
            items[:5],
            items[5:],
            items[:4] + items[5:],
            items[:-1] + [items[4]],
            items[:5] + [items[5].replace(BASE, "192.0.3.0/24")] + items[6:],
            items[:5]
            + [items[5].replace("Et1/1", "Et1/0").replace("198.51.100.2", HOP)]
            + items[6:],
        ):
            self.reject(HEAD + wrong)
        # Removing a whole path and its companion slot can leave a valid
        # standalone heading. A separately accepted CEF table still disagrees.
        shorter = raw(HEAD + SINGLE)
        with self.assertRaisesRegex(ValueError, "^mpls_path_mismatch$"):
            mpls.confirm_cef(shorter, mpls.parse(shorter), 5, prior((a, b)))

    def test_every_line_and_decimal_width_is_qualified(self):
        good = HEAD + SINGLE
        for i in range(len(good)):
            self.reject(good[:i] + good[i + 1 :])
            self.reject(good[: i + 1] + good[i:])
        for item in (SINGLE, POP, VPN, AGGREGATE, EXPLICIT):
            for i in range(len(item)):
                self.reject(HEAD + item[:i] + item[i + 1 :])
        for bad in (
            good + ["--More--"],
            good + good,
            HEAD + SINGLE + SINGLE,
            HEAD + ["\x00"],
            HEAD + ["0" * 4097],
            HEAD + VPN[:1] + [" " + VPN[1]] + VPN[2:],
            HEAD + VPN[:1] + VPN[2:],
            HEAD + SINGLE + ["\tVPN route: BLUE"],
        ):
            self.reject(bad)
        valid = mpls.parse(raw(good))
        for n in range(2, 6):
            data = raw(good).replace(b"\n", b"\r" * n + b"\n", 1)
            if n == 2:
                self.assertEqual(mpls.parse(data), valid)
            else:
                with self.assertRaisesRegex(ValueError, "^unsupported_control$"):
                    mpls.parse(data)

    def test_contradictory_mac_lengths_labels_and_roles(self):
        for sample, old, new in (
            (SINGLE, "16 ", "15 "),
            (SINGLE, "32 ", "03 "),
            (SINGLE, "192.0.2.0", "192.0.2.1"),
            (SINGLE, HOP, "127.0.0.1"),
            (SINGLE, HOP, "224.0.0.1"),
            (SINGLE, "Et1/0", "Et01/0"),
            (SINGLE, "14/18", "14/14"),
            (SINGLE, "32}", "31}"),
            (SINGLE, "00020000", "00021000"),
            (SINGLE, "00020000", "00020001"),
            (SINGLE, "8847", "0800"),
            (SINGLE, "020000000001", "010000000001"),
            (SINGLE, "020000000001", "020000000002"),
            (EXPLICIT, "00000000\n", "00010000\n"),
            (VPN, "81000064", "81000065"),
            (VPN, "18/18", "14/14"),
            (VPN, "BLUE", "default"),
            (VPN, "   \\", "  \\"),
            (AGGREGATE, "aggregate/BLUE", "aggregate/RED"),
            (AGGREGATE, "MRU=0", "MRU=1"),
        ):
            source = raw(HEAD + sample)
            damaged = source.replace(old.encode(), new.encode(), 1)
            self.assertNotEqual(source, damaged)
            with self.assertRaisesRegex(ValueError, "^[a-z_]+$"):
                mpls.parse(damaged)

    def test_rehashed_prior_must_still_match_the_announced_path_role(self):
        data = raw(HEAD + SINGLE)
        rows = mpls.parse(data)
        for mode, flag in (
            ("shared_nexthops", False),
            ("shared_nexthops", True),
            ("nexthop", True),
            ("nexthop", 0),
        ):
            item, note = pair()
            note.update(state=mode, per_destination_sharing=flag)
            with self.assertRaisesRegex(ValueError, "^cef_evidence_invalid$"):
                mpls.confirm_cef(data, rows, 5, prior((item, note)))
        data = raw(HEAD + sharing())
        rows = mpls.parse(data)
        item, note = pair()
        item["interface"].append("Ethernet1/1")
        item["nexthop"].append("198.51.100.2")
        note["outgoing_label"].append("33")
        with self.assertRaisesRegex(ValueError, "^cef_evidence_invalid$"):
            mpls.confirm_cef(data, rows, 5, prior((item, note)))

    def test_one_earlier_scope_and_corroborated_rows(self):
        data = raw(HEAD + SINGLE)
        rows = mpls.parse(data)
        valid = prior(pair())
        for item in (
            None,
            [],
            (valid,),
            {},
            {**valid, "event": True},
            {**valid, "event": 5},
            {**valid, "event": 0},
            {**valid, "rows_sha256": "0" * 64},
            {**valid, "context_sha256": "0" * 64},
            {**valid, "notes": []},
            prior(pair(label="17")),
            prior(pair(port="Ethernet1/4")),
            prior(pair(outgoing="31")),
            prior(pair(), pair()),
        ):
            with self.assertRaisesRegex(
                ValueError,
                "^(?:cef_evidence_(?:unavailable|digest|invalid)|mpls_(?:path|label)_mismatch)$",
            ):
                mpls.confirm_cef(data, rows, 5, item)
        wrong = copy.deepcopy(valid)
        wrong["notes"][0]["vrf"] = "BLUE"
        wrong["context_sha256"] = sha(encoded(wrong["notes"]))
        with self.assertRaisesRegex(ValueError, "^cef_evidence_invalid$"):
            mpls.confirm_cef(data, rows, 5, wrong)
        changed = [{**rows[0], "bytes_label_switched": "999"}]
        with self.assertRaisesRegex(ValueError, "^mpls_projection_mismatch$"):
            mpls.confirm_cef(data, changed, 5, valid)
        with self.assertRaisesRegex(ValueError, "^mpls_projection_mismatch$"):
            mpls.annotations(data, changed)
