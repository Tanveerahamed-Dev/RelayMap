"""Offline scoped CEF display and cross-evidence tests with simulated data."""

import ipaddress
import unittest
from copy import deepcopy
from unittest.mock import patch

from relaymap import recorded_cef as unscoped
from relaymap import recorded_scoped_cef as reader
from relaymap import recorded_vrf as vrf
from relaymap.archive_reader import encoded, sha
from relaymap.checks import columns
from tests.test_recorded_cef import TERMINALS

IOS = "cisco_ios"
EVENT = 17
SCOPE = "BLUE"
SELECTION = vrf.Selection("cef_detail", SCOPE)
PORT = "Ethernet0/2.10"
HOP = "203.0.113.10"


def prefix_rows():
    result = {}

    def add(network, options, *rest):
        result[network] = [network + ", epoch 2" + options, *rest]

    add("0.0.0.0/0", ", flags [default route handler, default route]", "  no route")
    for address, action in TERMINALS.items():
        suffix = ", flags [receive]" if action == "receive" else ""
        add(address, suffix, "  Special source: " + action, "  " + action)
    add(
        "192.0.2.0/30",
        ", flags [attached, connected, cover dependents, need deagg]",
        "  local label info: other/230",
        "  Covered dependent prefixes: 3",
        "    need deagg: 2",
        "    notify cover updated: 1",
        "  attached to " + PORT,
    )
    for index in (0, 3):
        add(
            f"192.0.2.{index}/32",
            ", flags [receive]",
            "  Interface source: " + PORT + " flags: none",
            "    Dependent covered prefix type cover need deagg, cover 192.0.2.0/30",
            "  receive for " + PORT,
        )
    add(
        "192.0.2.1/32",
        ", flags [receive, local, source eligible]",
        "  Interface source: " + PORT + " flags: local, source eligible",
        "  receive for " + PORT,
    )
    add(
        "192.0.2.2/32",
        ", flags [attached]",
        "  Adj source: IP adj out of " + PORT + ", addr 192.0.2.2 0123ABCD",
        "    Dependent covered prefix type adjfib, cover 192.0.2.0/30",
        "  1 RR source [heavily shared]",
        "  attached to " + PORT,
    )
    add(
        "198.51.100.0/24",
        ", flags [rib defined all labels]",
        "  recursive via " + HOP + " label 250",
        "    nexthop 203.0.113.2 Ethernet0/1 label 123",
        "    nexthop 203.0.113.1 Ethernet0/0 label 16",
    )
    add(
        "198.51.100.23/32",
        ", flags [rib only nolabel, rib defined all labels]",
        "  local label info: other/231",
        "  recursive via 192.0.2.2",
        "    attached to " + PORT,
    )
    return result


def display(entries):
    count = len(entries)
    data = [
        "IPv4 CEF is enabled and running",
        "VRF " + SCOPE,
        f" {count} prefixes ({count}/0 fwd/non-fwd)",
        " Table id 0x2",
        f" Database epoch:        2 ({count} entries at this epoch)",
        "",
    ]
    for network in sorted(entries, key=ipaddress.IPv4Network):
        data.extend(entries[network])
    return ("\n".join(data) + "\n").encode("ascii")


def route(prefix, protocol, gateway="", port="", name=SCOPE, other=""):
    record = dict.fromkeys(columns(IOS, "routes"), "")
    record["network"], record["prefix_length"] = prefix.split("/")
    record.update(
        protocol=protocol,
        vrf=name,
        nexthop_ip=gateway,
        nexthop_if=port,
        nexthop_vrf=other,
    )
    return record


def receipt(index, rows):
    return {"event": index, "rows": rows, "rows_sha256": sha(encoded(rows))}


def evidence():
    prior = receipt(
        2,
        [{"vrf": SCOPE, "interfaces": ["Et0/2.10"]}, {"vrf": "RED", "interfaces": []}],
    )
    base = receipt(
        4,
        [
            route(HOP + "/32", "O", "203.0.113.1", "Ethernet0/0", ""),
            route(HOP + "/32", "O", "203.0.113.2", "Ethernet0/1", ""),
        ],
    )
    named = receipt(
        8,
        [
            route("192.0.2.0/30", "C", port=PORT),
            route("192.0.2.1/32", "L", port=PORT),
            route("198.51.100.0/24", "B", HOP),
            route("198.51.100.23/32", "B", "192.0.2.2"),
        ],
    )
    named["scope"] = {
        "basis": "native_heading",
        "scope_key": SELECTION.scope_key,
        "inventory_event": prior["event"],
        "inventory_row": 1,
        "inventory_sha256": prior["rows_sha256"],
        "linked_rows": len(named["rows"]),
        "abbreviation_rows": 0,
    }
    return [(prior,), (named,), (base,)]


def refresh(proofs):
    for (doc,) in proofs:
        doc["rows_sha256"] = sha(encoded(doc["rows"]))
    named = proofs[1][0]
    named["scope"].update(
        linked_rows=len(named["rows"]), inventory_sha256=proofs[0][0]["rows_sha256"]
    )
    return proofs


def check(body, proofs=None, selection=SELECTION):
    if proofs is None:
        proofs = evidence()
    return reader.validate(IOS, selection, body, EVENT, *proofs)


class NamedDetail(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )
        self.entries = prefix_rows()
        self.body = display(self.entries)

    def refused(self, body, proofs=None, selection=SELECTION):
        rows, context, error = check(body, proofs, selection)
        self.assertIsNone(rows)
        self.assertRegex(error, "^[a-z_]+$")
        self.assertEqual(context["linked_rows"], 0)
        self.assertEqual(context["basis"], "unconfirmed")
        self.assertNotIn(SCOPE, repr(context))

    def test_whole_saved_form_and_profile_gate(self):
        # Use test padding in place of the recorded filter fingerprint.
        pad = " " * 8
        prefix = "show ip cef vrf BLUE detail"
        self.assertIsNone(reader.identify("cisco@ios", prefix + pad))
        with patch.object(vrf, "_SUFFIX", sha(pad.encode())):
            bound = reader.identify("cisco@ios", prefix + pad)
            self.assertEqual(bound, SELECTION)
            self.assertNotIn(SCOPE, repr(bound))
            for family in ("cisco@ios-xe", "cisco@nx-os", None):
                self.assertIsNone(reader.identify(family, prefix + pad))
            for candidate in (
                prefix,
                prefix + pad + " ",
                prefix + pad[:-1],
                prefix.upper() + pad,
                None,
                b"",
            ):
                self.assertIsNone(reader.identify("cisco@ios", candidate))
            for forbidden in (
                "Default",
                "default",
                "global",
                "a",
                "*",
                "A/B",
                "a b",
                "A" * 33,
            ):
                self.assertIsNone(
                    reader.identify("cisco@ios", prefix.replace(SCOPE, forbidden) + pad)
                )
        self.assertIsNone(
            reader.validate("cisco_nxos", SELECTION, self.body, EVENT, *evidence())[0]
        )
        self.assertIsNone(
            unscoped.recover(
                IOS, self.body, "unrecognized_output", event=EVENT, prior=evidence()[2]
            )
        )

    def test_order_independent_route_proof_keeps_display_order(self):
        rows, context, error = check(self.body)
        self.assertIsNone(error)
        self.assertEqual(len(rows), len(self.entries))
        self.assertEqual(
            (
                context["inventory_event"],
                context["base_route_event"],
                context["route_event"],
            ),
            (2, 4, 8),
        )
        self.assertEqual(context["scope_key"], SELECTION.scope_key)
        self.assertEqual(
            (
                context["recursive_rows"],
                context["recursive_paths"],
                context["attached_rows"],
            ),
            (1, 2, 1),
        )
        self.assertNotIn(SCOPE, repr(context))
        self.assertNotIn(PORT, repr(context))
        self.assertNotIn(HOP, repr(context))
        self.assertEqual(reader.COLUMNS, columns(IOS, "cef_detail"))
        notes = reader.annotations(self.body, rows)
        positions = {
            r["ip_address"] + "/" + r["prefix_length"]: i for i, r in enumerate(rows)
        }
        index = positions["198.51.100.0/24"]
        self.assertEqual(rows[index]["nexthop"], ["203.0.113.2", "203.0.113.1"])
        self.assertEqual(rows[index]["interface"], ["Ethernet0/1", "Ethernet0/0"])
        self.assertEqual(notes[index]["recursive via"], HOP)
        self.assertEqual(notes[index]["label"], "250")
        self.assertEqual(notes[index]["outgoing_label"], ["123", "16"])
        secondary = positions["198.51.100.23/32"]
        self.assertEqual(rows[secondary]["nexthop"], ["192.0.2.2"])
        self.assertEqual(rows[secondary]["interface"], [PORT])
        self.assertEqual(notes[secondary]["local_label_info"], "other/231")
        self.assertEqual(notes[secondary]["state"], "recursive_attachment")
        self.assertEqual(notes[0]["state"], "no_route")
        for newline in (b"\r\n", b"\r\r\n"):
            self.assertEqual(
                check(self.body.replace(b"\n", newline)), (rows, context, None)
            )
        with self.assertRaises(ValueError):
            reader.annotations(self.body, rows[::-1])
        changed = self.body.replace(b"label 250", b"label 251")
        self.assertEqual(check(changed)[0], rows)
        self.assertNotEqual(reader.annotations(changed, rows), notes)

    def test_inventory_route_identity_and_timebound_proofs(self):
        for index in range(3):
            for problem in (
                "missing",
                "duplicate",
                "future",
                "false_event",
                "changed",
                "additional",
            ):
                original = evidence()
                reference = original[index][0]
                if problem == "missing":
                    original[index] = ()
                elif problem == "duplicate":
                    original[index] *= 2
                elif problem == "future":
                    reference["event"] = EVENT + 1
                elif problem == "false_event":
                    reference["event"] = True
                elif problem == "changed":
                    reference["rows_sha256"] = "a" * 64
                else:
                    reference["rows"].append(deepcopy(reference["rows"][-1]))
                with self.subTest(index=index, problem=problem):
                    self.refused(self.body, original)
        for key, value in (
            ("scope_key", "0" * 64),
            ("inventory_event", 3),
            ("inventory_row", 2),
            ("inventory_sha256", "a" * 64),
            ("basis", "interface_membership"),
            ("linked_rows", 1),
        ):
            proofs = evidence()
            proofs[1][0]["scope"][key] = value
            self.refused(self.body, proofs)
        self.refused(self.body, evidence(), vrf.Selection("routes", SCOPE))
        self.refused(self.body, evidence(), vrf.Selection(reader.DATASET, "RED"))
        for value in ("Default", "global", "BLUE ", "Blue", "RED"):
            self.refused(self.body.replace(b"VRF BLUE", ("VRF " + value).encode()))
        for label in ("blue", "BLUE"):
            proofs = evidence()
            proofs[0][0]["rows"].append({"vrf": label, "interfaces": []})
            self.refused(self.body, refresh(proofs))

    def test_scoped_and_unscoped_paths_are_not_interchangeable(self):
        for domain, idx, key, new in (
            (1, 2, "vrf", ""),
            (1, 2, "vrf", "RED"),
            (1, 2, "nexthop_ip", "203.0.113.1"),
            (1, 2, "nexthop_if", "Ethernet0/0"),
            (1, 2, "nexthop_vrf", "RED"),
            (1, 3, "nexthop_vrf", "RED"),
            (1, 0, "nexthop_if", "Et0/2.10"),
            (2, 1, "vrf", "BLUE"),
            (2, 1, "prefix_length", "31"),
            (2, 1, "nexthop_vrf", "RED"),
            (2, 0, "nexthop_ip", "203.0.113.2"),
            (2, 0, "nexthop_if", "Ethernet0/1"),
            (2, 0, "protocol", "B"),
        ):
            ev = evidence()
            ev[domain][0]["rows"][idx][key] = new
            self.refused(self.body, refresh(ev))
        for i in (1, 2):
            ev = evidence()
            ev[i][0]["rows"].pop()
            self.refused(self.body, refresh(ev))
            ev = evidence()
            ev[i][0]["rows"].append(dict(ev[i][0]["rows"][-1]))
            self.refused(self.body, refresh(ev))

    def test_import_and_cross_scope_next_hop_need_named_owner_evidence(self):
        proofs = evidence()
        group = self.entries["192.0.2.0/30"]
        group[0] = group[0][:-1] + ", rib only nolabel, rib defined all labels]"
        group[1:2] = ["  Interest List:", "     - exported attached prefix tracking"]
        self.entries["198.51.100.23/32"].pop(1)
        proofs[1][0]["rows"][0]["protocol"] = "B"
        proofs[1][0]["rows"][3]["nexthop_vrf"] = "RED"
        vrfs = proofs[0][0]["rows"]
        vrfs[0]["interfaces"] = []
        vrfs[1]["interfaces"] = ["Et0/2.10"]
        body = display(self.entries)
        rows, info, code = check(body, refresh(proofs))
        self.assertIsNone(code)
        self.assertEqual(info["cross_scope_rows"], 1)
        self.assertNotIn("RED", repr(info))
        self.assertEqual(info["abbreviation_rows"], 1)
        self.assertEqual(len(rows), len(self.entries))
        for changed in ("", "BLUE", "red", "ALPHA"):
            bad = deepcopy(proofs)
            bad[1][0]["rows"][3]["nexthop_vrf"] = changed
            self.refused(body, refresh(bad))
        vrfs[0]["interfaces"] = ["Et0/2.10"]
        self.refused(body, refresh(proofs))
        vrfs[1]["interfaces"] = []
        self.refused(body, refresh(proofs))

    def test_known_port_ambiguity_vs_absence(self):
        proofs = evidence()
        self.assertEqual(check(self.body, proofs)[1]["membership_rows"], 2)
        vrfs = proofs[0][0]["rows"]
        vrfs[0]["interfaces"] = []
        _, meta, code = check(self.body, refresh(proofs))
        self.assertIsNone(code)
        self.assertEqual(meta["membership_rows"], 0)
        for aliases in (["Et0/2.10"], ["Ethernet0/2.10"], ["Et00/2.10"]):
            vrfs[1]["interfaces"] = aliases
            self.refused(self.body, refresh(proofs))
        vrfs[1]["interfaces"] = []
        vrfs[0]["interfaces"] = ["Et0/2.10", "Ethernet0/2.10"]
        self.refused(self.body, refresh(proofs))

    def test_whole_child_path_deletion_and_cross_label_edits(self):
        key = "198.51.100.0/24"
        original = self.entries[key][:]
        for changed in (
            original[:-1],
            original + [original[-1]],
            original[:2] + original[3:],
        ):
            self.entries[key] = changed
            self.refused(display(self.entries))
        self.entries[key] = original
        key2 = "198.51.100.240/32"
        self.entries[key2] = [l.replace(key, key2) for l in original]
        proofs = evidence()
        proofs[1][0]["rows"].append(route(key2, "B", HOP))
        body = display(self.entries)
        self.assertEqual(len(check(body, refresh(proofs))[0]), len(self.entries))
        self.refused(body.replace(b"label 123", b"label 122", 1), proofs)

    def test_foreign_headers_incomplete_roles_and_malformed_labels(self):
        for before, after in (
            (b"VRF BLUE", b"VRF BLUE\nVRF RED"),
            (b"Table id 0x2", b"Table id 0x0"),
            (b"Database epoch:        2", b"Database epoch:        3"),
            (b"  no route", b"  receive"),
            (b"recursive via 203.0.113.10", b"recursive via 192.0.2.2"),
            (b"    nexthop", b"  nexthop"),
            (b" label 123", b" label 1048576"),
            (b" label 123", b" label 15"),
            (b"label 250", b"label explicit-null"),
            (b"other/231", b"other/230"),
            (b"other/230", b"global/230"),
            (b"notify cover updated: 1", b"notify cover updated: 2"),
            (b"adjfib, cover 192.0.2.0/30", b"adjfib, cover 192.0.2.0/29"),
            (b"192.0.2.2 0123ABCD", b"192.0.2.1 0123ABCD"),
            (b"192.0.2.0/30, epoch", b"192.0.2.1/30, epoch"),
            (b"epoch 2", b"epoch 12"),
            (b"  1 RR source", b"  2 RR source"),
            (b"  attached to", b"  attached over"),
            (b"  drop", b"  drop extra"),
            (b"\n", b"\r\r\r\n"),
            (b"\n", b"\n\x1b\n"),
        ):
            damaged = self.body.replace(before, after, 1)
            with self.subTest(marker=before):
                self.assertNotEqual(damaged, self.body)
                self.refused(damaged)
        for prefix in self.entries:
            self.refused(
                display({k: v for k, v in self.entries.items() if k != prefix})
            )
        for bad in (
            None,
            b"",
            b" ",
            b"\x00",
            self.body + self.body,
            self.body.rstrip()[:-1],
            self.body + b" " * 4097,
        ):
            self.refused(bad)
        with patch.object(unscoped, "_PIN", "a" * 64):
            self.refused(self.body)
