"""Independent, simulated CEF/LDP/MPLS receipts. All three readers run offline."""

import unittest
from copy import deepcopy
from unittest.mock import patch

from relaymap import archive_ldp_check, recorded_cef, recorded_ldp, recorded_mpls
from relaymap.archive_reader import MAX_EVENTS, encoded, sha
from tests import test_recorded_cef as cef
from tests import test_recorded_ldp as ldp
from tests import test_recorded_mpls as mpls


def receipt(event, rows):
    return {"event": event, "rows": rows, "rows_sha256": sha(encoded(rows))}


def example(*, unattached=False):
    entries, earlier = cef.example(paths=2, unattached=unattached)
    data = (
        cef.report(entries)
        .replace(b"global/108", b"global/16")
        .replace(b" label 30", b" label 32")
        .replace(b" label 31", b" label 33")
    )
    rows, proof = cef.qualify(data, earlier)
    if not proof:
        raise AssertionError("unqualified simulated CEF table")
    notes = recorded_cef.annotations(data, rows)
    first = receipt(cef.EVENT, rows)
    first.update(notes=notes, context_sha256=sha(encoded(notes)))
    sections = []
    paths = mpls.sharing()
    for index, address in enumerate(("192.0.2.2", "192.0.2.66")):
        part = ldp.peer(index)
        part[6] = f"\t  Ethernet0/{index}; Src IP addr: {address} "
        part[9] = ldp.addresses([address, f"192.0.2.{10 + index}"])[0]
        sections.extend(part)
        offset = index * 5
        line = paths[offset]
        paths[offset] = (
            line[:22]
            + f"{cef.NETWORK:17}"
            + line[39:53]
            + f"{'Et0/' + str(index):11}"
            + address
        )
    second = receipt(cef.EVENT + 3, recorded_ldp.parse(ldp.body(sections)))
    display = mpls.raw(mpls.HEAD + paths + mpls.VPN + mpls.AGGREGATE)
    labels = recorded_mpls.parse(display)
    last = receipt(cef.EVENT + 6, labels)
    last["cef_check"] = recorded_mpls.confirm_cef(display, labels, last["event"], first)
    return first, second, last


def rehash(records):
    for item in records:
        item["rows_sha256"] = sha(encoded(item["rows"]))
    first, _, last = records
    first["context_sha256"] = sha(encoded(first["notes"]))
    last["cef_check"].update(
        cef_rows_sha256=first["rows_sha256"],
        cef_context_sha256=first["context_sha256"],
    )


class Comparison(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )
        self.inputs = example()

    def compare(self, records):
        before = deepcopy(records)
        result = archive_ldp_check.compare(*records)
        self.assertEqual(records, before)
        return result

    def test_masked_anchors_and_directional_multiplicity(self):
        proof = self.compare(self.inputs)
        counts = {
            "total": 2,
            "paired": 2,
            "different_interface": 0,
            "address_absent": 0,
            "sources_paired": 2,
            "sources_different_interface": 0,
            "sources_address_absent": 0,
        }
        anchors = {}
        for role, item in zip(("cef", "ldp", "mpls"), self.inputs, strict=True):
            anchors[role + "_event"] = item["event"]
            anchors[role + "_rows_sha256"] = item["rows_sha256"]
        self.assertEqual(
            proof,
            {
                **anchors,
                "cef_context_sha256": self.inputs[0]["context_sha256"],
                "ldp_sources": 2,
                "sources_in_all_three": 2,
                "mpls_vpn_paths_excluded": 2,
                "cef_adjacencies": counts,
                "cef_via_paths": dict(counts, total=3, paired=3),
                "mpls_global_paths": counts,
            },
        )
        for token in ("192.0.", "198.51.", "Ethernet", "Et0/", "BLUE", "global/"):
            self.assertNotIn(token.encode(), encoded(proof))

    def test_default_route_without_host_stays_unpaired(self):
        result = self.compare(example(unattached=True))
        self.assertEqual(result["sources_in_all_three"], 2)
        self.assertEqual(result["cef_via_paths"]["total"], 3)
        self.assertEqual(result["cef_via_paths"]["paired"], 2)
        self.assertEqual(result["cef_via_paths"]["address_absent"], 1)
        self.assertEqual(result["cef_via_paths"]["different_interface"], 0)
        self.assertEqual(result["cef_adjacencies"]["address_absent"], 0)

    def test_same_address_other_port_and_absent_address_are_distinct(self):
        first, second = self.inputs[1]["rows"]
        first["interface"] = "Ethernet3/1"
        second["ip_address"] = second["address_bound"][0] = "203.0.113.22"
        rehash(self.inputs)
        result = self.compare(self.inputs)
        self.assertEqual(result["sources_in_all_three"], 0)
        for group in ("cef_adjacencies", "cef_via_paths", "mpls_global_paths"):
            counts = result[group]
            self.assertEqual(counts["paired"], 0)
            self.assertEqual(counts["sources_paired"], 0)
            self.assertEqual(
                counts["different_interface"], 2 if group == "cef_via_paths" else 1
            )
            self.assertEqual(counts["address_absent"], 1)
            self.assertEqual(counts["sources_different_interface"], 1)
            self.assertEqual(counts["sources_address_absent"], 1)

    def test_no_fallback_to_peer_id_or_bound_addresses(self):
        row = self.inputs[1]["rows"][0]
        row["peer_ldp"], row["ip_address"] = row["ip_address"], row["peer_ldp"]
        rehash(self.inputs)
        result = self.compare(self.inputs)
        self.assertEqual(result["ldp_sources"], 2)
        self.assertEqual(result["sources_in_all_three"], 1)
        self.assertEqual(result["cef_via_paths"]["address_absent"], 2)
        self.assertEqual(result["mpls_global_paths"]["sources_address_absent"], 1)

    def test_unavailable_attempts_or_invalid_order_never_produce_zeroes(self):
        for index in range(3):
            for bad in (None, {}, [], (self.inputs[index],) * 2):
                records = list(self.inputs)
                records[index] = bad
                self.assertIsNone(self.compare(records))
            for value in (0, -1, True, "4", 4.0, MAX_EVENTS + 1):
                records = deepcopy(self.inputs)
                records[index]["event"] = value
                self.assertIsNone(self.compare(records))
            for key in self.inputs[index]:
                records = deepcopy(self.inputs)
                del records[index][key]
                self.assertIsNone(self.compare(records))
            records = deepcopy(self.inputs)
            records[index]["extra"] = None
            self.assertIsNone(self.compare(records))
        for number in (cef.EVENT - 1, cef.EVENT, cef.EVENT + 6, cef.EVENT + 7):
            records = deepcopy(self.inputs)
            records[1]["event"] = number
            self.assertIsNone(self.compare(records))

    def test_digests_and_exact_prior_proof_must_agree(self):
        for index in range(3):
            records = deepcopy(self.inputs)
            records[index]["rows_sha256"] = "0" * 64
            self.assertIsNone(self.compare(records))
            records = deepcopy(self.inputs)
            records[index]["rows"].reverse()
            self.assertIsNone(self.compare(records))
        records = deepcopy(self.inputs)
        records[0]["notes"].reverse()
        self.assertIsNone(self.compare(records))
        for key, current in self.inputs[2]["cef_check"].items():
            records = deepcopy(self.inputs)
            records[2]["cef_check"][key] = current + 1 if type(current) is int else "x"
            self.assertIsNone(self.compare(records))
        records = deepcopy(self.inputs)
        records[2]["cef_check"]["explicit_marker_pairs"] = False
        self.assertIsNone(self.compare(records))

    def test_duplicate_or_contradictory_content_with_recalculated_digests(self):
        for index in range(3):
            for method in ("clear", "repeat"):
                records = deepcopy(self.inputs)
                rows = records[index]["rows"]
                if method == "clear":
                    rows.clear()
                else:
                    rows.append(rows[0])
                rehash(records)
                self.assertIsNone(self.compare(records))
        for index, field, invalid in (
            (0, "nexthop", []),
            (0, "interface", "Ethernet0/0"),
            (1, "ip_address", "192.0.2.10"),
            (1, "interface", "Ethernet0/1"),
            (1, "interface", "Ethernet0/0.10"),
            (1, "address_bound", []),
            (1, "state", "unknown"),
            (1, "label_space_id", "1"),
            (1, "local_ldp_ident", "192.0.2.99:0"),
            (1, "hello_interval_ms", "15000"),
            (1, "holdtime_ms", "65535000"),
            (1, "peer_holdtime_ms", "179999"),
            (1, "uptime", "01:00:70"),
            (2, "outgoing_label", "31"),
            (2, "local_label", "126"),
            (2, "interface", "Et0/0.100"),
            (2, "next_hop", "192.0.2.66"),
            (2, "vpn_route", "BLUE"),
            (2, "label_stack", "33"),
            (2, "slots", "1"),
            (2, "slots", "\t0 "),
            (2, "bytes_label_switched", "100000000000000"),
            (2, "method", ""),
        ):
            with self.subTest(index=index, field=field):
                records = deepcopy(self.inputs)
                records[index]["rows"][0][field] = invalid
                rehash(records)
                self.assertIsNone(self.compare(records))

    def test_cef_annotations_and_vpn_rows_cannot_change_role(self):
        first = self.inputs[0]
        host = next(
            i
            for i, note in enumerate(first["notes"])
            if note["state"] == "attached_host"
        )
        for key, value in (
            ("state", "interface_receive"),
            ("vrf", "BLUE"),
            ("flags", []),
            ("epoch", "7"),
            ("per_destination_sharing", True),
        ):
            records = deepcopy(self.inputs)
            records[0]["notes"][host][key] = value
            rehash(records)
            self.assertIsNone(self.compare(records))
        records = deepcopy(self.inputs)
        records[2]["rows"][-1]["vpn_route"] = ""
        rehash(records)
        self.assertIsNone(self.compare(records))

    def test_invalid_default_route_and_vpn_roles_block_comparison(self):
        for key, value in (
            ("outgoing_label", ["32"]),
            ("flags", ["attached"]),
            ("local_label_info", "global/16"),
            ("rr_source", ["no flags"]),
            ("additional", "unknown"),
        ):
            records = deepcopy(self.inputs)
            records[0]["notes"][0][key] = value
            rehash(records)
            self.assertIsNone(self.compare(records))
        for key, value in (
            ("interface", "Et0/0.4095"),
            ("outgoing_label", "Pop Label"),
            ("prefix_or_tunnel_id", "198.51.100.32/32"),
            ("vpn_route", "default"),
        ):
            records = deepcopy(self.inputs)
            records[2]["rows"][2][key] = value
            rehash(records)
            self.assertIsNone(self.compare(records))
        records = deepcopy(self.inputs)
        records[0]["rows"].reverse()
        records[0]["notes"].reverse()
        rehash(records)
        self.assertIsNone(self.compare(records))

    def test_receipts_bind_to_the_same_cef_event_even_with_equal_rows(self):
        records = deepcopy(self.inputs)
        records[0]["event"] -= 1
        self.assertIsNone(self.compare(records))
        records = deepcopy(self.inputs)
        records[0]["rows"][0]["interface"] = ["Ethernet0/2"]
        rehash(records)
        self.assertIsNone(self.compare(records))
        records = deepcopy(self.inputs)
        records[0]["notes"][0]["epoch"] = "4"
        records[0]["context_sha256"] = sha(encoded(records[0]["notes"]))
        self.assertIsNone(self.compare(records))

    def test_missing_cef_ownership_roles_and_overlapping_default_are_held(self):
        for index, note in enumerate(self.inputs[0]["notes"]):
            if note["state"] not in (
                "connected_prefix",
                "covered_receive",
                "interface_receive",
                "attached_host",
            ):
                continue
            records = deepcopy(self.inputs)
            del records[0]["rows"][index], records[0]["notes"][index]
            rehash(records)
            self.assertIsNone(self.compare(records))
        records = example(unattached=True)
        records[0]["rows"][0]["nexthop"] = ["192.0.2.3"]
        rehash(records)
        self.assertIsNone(self.compare(records))
        records = deepcopy(self.inputs)
        index = next(
            i
            for i, n in enumerate(records[0]["notes"])
            if n["state"] == "connected_prefix"
        )
        records[0]["rows"][index]["prefix_length"] = "31"
        rehash(records)
        self.assertIsNone(self.compare(records))

    def test_synchronized_port_swap_still_contradicts_connected_networks(self):
        def swapped(port):
            return port[:-1] + ("1" if port.endswith("0") else "0")

        cef_record, ldp_record, mpls_record = self.inputs
        for row, note in zip(cef_record["rows"], cef_record["notes"], strict=True):
            if note["state"] in ("attached_host", "shared_nexthops", "default_route"):
                row["interface"] = [swapped(port) for port in row["interface"]]
        for row in ldp_record["rows"] + mpls_record["rows"]:
            if not row.get("vpn_route"):
                row["interface"] = swapped(row["interface"])
        rehash(self.inputs)
        self.assertIsNone(self.compare(self.inputs))


if __name__ == "__main__":
    unittest.main()
