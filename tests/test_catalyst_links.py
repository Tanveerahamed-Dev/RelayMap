"""Native IDs and port labels can support a claim. Device names alone never can."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap.catalyst_capture import collect
from relaymap.catalyst_input import Responses
from relaymap.checks import assurance
from relaymap.engine import encode, verify
from relaymap.topology import circuits
from tests.catalyst_samples import SCOPE, bodies, pages


class Corroboration(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("no direct contact"))
        )
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pages = pages()
        self.native = json.loads(self.pages["topology.json"])["response"]
        self.first, self.second, self.third = self.native["links"]

    def acquire(self, sequence=1):
        payload = json.loads(self.pages["topology.json"])
        payload["response"] = self.native
        self.pages["topology.json"] = encode(payload)
        directory = bodies(self.root / f"pages{sequence}", self.pages)
        out = self.root / f"run{sequence}"
        result = collect(SCOPE, Responses(directory), out)
        self.assertEqual(verify(out), result)
        return result

    def test_unknown_node_or_port_fields_cannot_be_inferred_from_matching_labels(self):
        props = (
            ("source", None, "no_topology_node"),
            ("startPortID", None, "no_interface_id"),
            ("startPortName", None, "port_label_unknown"),
            ("startPortName", self.second["startPortName"], "port_label_differs"),
            ("startPortIpv4Address", "198.51.100.2", "port_address_differs"),
            ("startPortID", self.first["endPortID"], "different_interface_owner"),
            ("source", self.native["nodes"][-1]["id"], "no_inventory_id"),
        )
        for i, (key, value, reason) in enumerate(props):
            with self.subTest(key=key, reason=reason):
                self.native["links"][0] = {**self.first, key: value}
                state = self.acquire(i)
                self.assertEqual(len(state["links"]), 1)
                check = state["catalyst"]["link_checks"][0]
                self.assertEqual(
                    (check["state"], check["left"]["state"]), ("uncorroborated", reason)
                )

    def test_interface_coordinates_retain_both_page_and_projected_positions(self):
        state = self.acquire()
        findings = assurance(state)
        self.assertEqual(findings["evaluated"]["neighbor_pairs"], 0)
        self.assertEqual(len(findings["review"]), state["catalyst"]["review"])
        self.assertEqual(
            {
                (row["group"], row["source_request"], row["source_row"])
                for row in findings["review"]
            },
            {
                ("interfaces", 8, 1),
                ("devices", 3, 1),
                ("nodes", 10, 4),
                ("links", 10, 3),
            },
        )
        checks = state["catalyst"]["link_checks"]
        left = checks[1]["left"]
        self.assertEqual(
            (
                left["interface_row"],
                left["interface_request"],
                left["interface_source_row"],
            ),
            (2, 7, 1),
        )
        right = checks[2]["right"]
        self.assertEqual(
            (right["interface_request"], right["interface_source_row"]), (8, 1)
        )
        self.assertNotIn("interface_row", right)

    def test_bad_management_address_withholds_all_affected_links(self):
        for i, (ip, reason) in enumerate(
            (
                ("192.0.2.79", "node_address_differs"),
                ("invalid", "invalid_node_address"),
            )
        ):
            with self.subTest(reason=reason):
                self.native["nodes"][0]["ip"] = ip
                state = self.acquire(i)
                self.assertFalse(state["links"])
                self.assertEqual(
                    state["catalyst"]["link_checks"][0]["left"]["state"], reason
                )

    def test_self_edge_and_two_distinct_peers_for_one_port_are_held_out(self):
        self.third.update(
            source=self.first["source"],
            startPortID=self.first["startPortID"],
            startPortName=self.first["startPortName"],
            target=self.second["target"],
            endPortID=self.second["endPortID"],
            endPortName=self.second["endPortName"],
        )
        conflict = self.acquire(1)
        self.assertFalse(conflict["links"])
        self.assertEqual(
            {c["state"] for c in conflict["catalyst"]["link_checks"]},
            {"conflicting_port_peers"},
        )
        self.third.update(
            target=self.first["source"],
            endPortID=self.second["startPortID"],
            endPortName=self.second["startPortName"],
        )
        loop = self.acquire(2)
        self.assertEqual(len(loop["links"]), 2)
        self.assertEqual(loop["catalyst"]["link_checks"][2]["state"], "same_device")

    def test_reverse_controller_assertion_is_not_device_evidence(self):
        self.third.update(
            source=self.first["target"],
            target=self.first["source"],
            startPortID=self.first["endPortID"],
            endPortID=self.first["startPortID"],
            startPortName=self.first["endPortName"],
            endPortName=self.first["startPortName"],
        )
        state = self.acquire()
        links = circuits(state["links"])
        self.assertEqual(len(links), 2)
        self.assertEqual(links[0]["observations"], [1, 3])
        self.assertFalse(any(link["both_ends"] for link in links))

    def test_duplicate_topology_ids_cannot_supply_links(self):
        for i, key in enumerate(("links", "nodes")):
            self.native[key].append(self.native[key][0])
            state = self.acquire(i)
            self.assertEqual(state["catalyst"]["halt"], "duplicate_topology_id")
            self.assertIsNone(state["catalyst"]["topology"])
            self.assertFalse(state["links"])
            self.native[key].pop()
