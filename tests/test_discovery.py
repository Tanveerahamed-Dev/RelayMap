"""Only positively observed, explicitly listed addresses may become eligible."""

import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap.cli import main
from relaymap.discovery import Eligibility, trail
from relaymap.editor import InventoryBook, read_inventory
from relaymap.engine import Files, run, verify
from relaymap.inventory import DEFAULT_VIA, Device, inventory
from tests.test_evidence import LAB, dataset


class EligibilityTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.devices = read_inventory(LAB/"inventory.json")
        self.enterContext(patch("socket.socket", side_effect=AssertionError("network")))
        calls = self.calls = []

        class Observe(Files):
            def collect(self, device, limit, stop):
                calls.append(device.host)
                yield from super().collect(device, limit, stop)
        self.source = Observe(LAB/"before")

    def test_csv_discovery_trail_matches_physical_source_rows(self):
        devices = read_inventory(LAB/"discovery.csv")
        out = self.root/"run"
        snap = run(devices, self.source, out)
        self.assertEqual(snap, verify(out))
        self.assertEqual(len(self.calls), 6)
        self.assertEqual(self.calls[0], devices[0].host)
        self.assertEqual(set(self.calls), {d.host for d in devices})
        self.assertEqual([d["round"] for d in snap["discovery"]], [1,2,2,2,2,2])
        self.assertEqual({r["via"] for r in snap["discovery"][1]["evidence"]}, {"bgp","ospf","route_next_hop"})
        self.assertEqual([r["via"] for r in snap["discovery"][3]["evidence"]], ["arp"])
        for item in snap["discovery"]:
            for proof in item["evidence"]:
                source = dataset(snap, proof["device"], proof["dataset"])
                self.assertEqual(source["sha256"], proof["sha256"])
                self.assertIn(item["host"], json.dumps(source["rows"][proof["row"]-1]))
                self.assertEqual(proof["depth"], 0)
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["discovery",str(out)]), 0)
            self.assertEqual(json.loads(output.getvalue())["discovery"],snap["discovery"])

    def test_no_fallback_from_selected_source(self):
        seed = replace(self.devices[0], datasets=("arp",))
        peer = self.devices[1]
        plain = run([seed, peer], self.source, self.root/"plain")
        self.assertEqual(self.calls, [seed.host])
        self.assertEqual(plain["discovery"][1]["eligible_via"],list(DEFAULT_VIA))
        self.assertIsNone(plain["devices"][1]["depth"])
        self.calls.clear()
        enabled = run([seed, replace(peer, via=("arp",))], self.source, self.root/"enabled")
        self.assertEqual(self.calls,[seed.host,peer.host])
        self.assertEqual(enabled["discovery"][1]["evidence"][0]["field"],"ip_address")

    def test_unknown_names_and_multicast_or_incomplete_arp_are_not_addresses(self):
        source = replace(self.devices[0],datasets=("arp",))
        target = replace(self.devices[1],via=("arp",))
        policy = Eligibility([source,target])
        snap = run([source,target],self.source,self.root/"run")
        first = snap["devices"][0]
        self.assertEqual(policy.accepted(first),{target.host})
        row = next(r for r in dataset(snap,first["name"],"arp")["rows"] if r["ip_address"]==target.host)
        for mac in ("INCOMPLETE","0000.0000.0000","ffff.ffff.ffff","0100.5e00.0001",""):
            with self.subTest(mac=mac):
                row["mac_address"]=mac
                self.assertFalse(policy.accepted(first))
        row["mac_address"]="0200.0000.0021"
        for addr in ("192.0.2.0/24", "bad.example", "0.0.0.0", "::ffff:192.0.2.21", "224.0.0.1"):
            row["ip_address"]=addr
            self.assertFalse(policy.accepted(first))

    def test_positive_route_next_hop_only_and_no_expansion(self):
        seed=replace(self.devices[0],datasets=("routes",))
        border=replace(self.devices[1],via=("route_next_hop",))
        # The next-hop column contains a local address on the attached row.
        other=Device("other","198.51.100.1","cisco_ios",("version",),seed=False,via=("route_next_hop",))
        snap=run([seed,border,other],self.source,self.root/"run")
        self.assertEqual(self.calls,[seed.host,border.host])
        self.assertEqual(snap["discovery"][2]["reason"],"not_observed")

    def test_rejected_or_ambiguous_evidence_and_name_conflicts_do_not_trigger(self):
        seed, border, lab = self.devices[:3]
        seed = replace(seed,datasets=("lldp",))
        seed_row=run([seed],self.source,self.root/"seed")["devices"][0]
        policy=Eligibility([seed,border,lab])
        self.assertEqual(policy.accepted(seed_row),{border.host,lab.host})
        result=seed_row["results"][0]
        entry=next(x for x in result["rows"] if x["mgmt_address"]==border.host)
        entry["neighbor_name"]=lab.name
        self.assertEqual(policy.accepted(seed_row),{lab.host})
        self.assertEqual(sum(proof["conflict"] for _,proof in policy.decisions(seed_row)),1)
        result["status"]="failed"
        self.assertFalse(policy.accepted(seed_row))

    def test_multiround_exact_first_cause_and_tampered_round_rejected(self):
        devices=[replace(d,seed=d.name=="floor-01") for d in self.devices]
        snap=run(devices,self.source,self.root/"run")
        self.assertEqual(len(self.calls),len(set(self.calls)))
        self.assertEqual([r["round"] for r in snap["discovery"]],[2,3,3,1,3,3])
        records=copy.deepcopy(snap["devices"])
        records[1]["depth"]=1
        with self.assertRaisesRegex(ValueError,"eligibility"):
            trail(devices,records)
        recovered=trail(devices,records,recovery=True)
        self.assertEqual(recovered[1]["reason"],"unverified_origin")

    def test_selection_contract_and_editor_roundtrip(self):
        seed = self.devices[0].record()
        child = self.devices[1].record()
        for via in ("arp", [], ["?"], ["arp","arp"], [True], [""]):
            with self.subTest(via=via), self.assertRaises(ValueError):
                inventory({"devices":[seed,{**child,"via":via}]})
        with self.assertRaises(ValueError):
            inventory({"devices":[{**seed,"via":["bgp"]}]})
        book = InventoryBook([seed])
        book.apply({**child,"via":["arp","ipv6_neighbors"]})
        self.assertEqual(inventory({"devices":book.rows})[-1].via,("arp","ipv6_neighbors"))
