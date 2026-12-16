"""Offline scope and lineage tests with synthetic IOS-format replies."""

import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from relaymap.endpoint import locate
from relaymap.endpoint_scope import WITNESS_LIMIT, scoped_candidate
from relaymap.engine import Files, digest, encode, recover, run, verify
from relaymap.inventory import Device
from relaymap.pages import PAGE_ROWS, PagedRows


EDGE = "edge-01"
IP = "198.51.100.37"
MAC = "02:ab:00:00:00:25"
PORT = "Gi1/0/14"
VLAN = 101
ARP = (
    b"Protocol  Address  Age(min)  Hardware Addr  Type  Interface\n"
    b"Internet  198.51.100.37   2   02ab.0000.0025   ARPA   Vlan101\n"
)
FDB = (
    b"Vlan    Mac Address       Type        Ports\n"
    b"----    -----------       --------    -----\n"
    b"  101   02ab.0000.0025    DYNAMIC     Gi1/0/14\n"
)


def query(snapshot, device=EDGE, address=IP, vlan=VLAN):
    return scoped_candidate(snapshot, device, address, vlan)


class EndpointScopeTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root / "input"
        self.out = self.root / "run"

    def device(self, name=EDGE, arp=ARP, mac=FDB):
        folder = self.source / name
        folder.mkdir(parents=True)
        for key, body in (("arp", arp), ("mac", mac)):
            if body is not None:
                (folder / (key + ".txt")).write_bytes(body)
        return Device(name, "192.0.2.1" if name == EDGE else "192.0.2.2", "cisco_ios", ("arp", "mac"))

    def capture(self, *devices):
        snap = run(list(devices), Files(self.source), self.out)
        return verify(self.out, expected=digest(encode(snap)))

    def assertHeld(self, data, status, reason=None):
        self.assertEqual(data["status"], status)
        self.assertIsNone(data["candidate"])
        if reason:
            self.assertIn(reason, [gap["reason"] for gap in data["coverage_gaps"]])

    def test_duplicate_witnesses_ignore_other_device_and_other_explicit_vlan(self):
        arp = ARP + ARP.splitlines(keepends=True)[-1] * 2
        arp = arp.replace(b"Vlan101", b"Vlan202", 1)
        mac = FDB + FDB.splitlines(keepends=True)[-1] * 2
        mac = mac.replace(b"101", b"202", 1).replace(b"Gi1/0/14", b"Gi1/0/99", 1)
        other = self.device("edge-02", mac=FDB.replace(b"Gi1/0/14", b"Gi2/0/17"))
        snap = self.capture(other, self.device(arp=arp, mac=mac))
        before = encode(snap)
        broad = locate(snap, IP)
        data = query(snap)
        self.assertEqual(encode(snap), before)
        self.assertEqual(locate(snap, IP), broad)
        self.assertEqual(data["status"], "scoped_candidate")
        self.assertEqual(data["candidate"], {"mac": MAC, "port": PORT})
        self.assertIn("does not prove physical attachment", data["scope"])
        self.assertEqual(data["source_snapshot"], snap["id"])
        self.assertEqual(data["coverage_gaps"], [])
        for index, (key, body) in enumerate((("arp", arp), ("mac", mac))):
            captured = snap["devices"][1]["results"][index]["captured"]
            self.assertEqual([row["row_number"] for row in data[key]], [2, 3])
            for row in data[key]:
                self.assertEqual(row["device"], EDGE)
                self.assertEqual(row["sha256"], digest(body))
                self.assertEqual(row["captured"], captured)
                self.assertEqual(row["dataset"], key)
        self.assertIsNone(data["arp"][0]["vrf"])
        self.assertNotIn("vrf", data["mac"][0])
        self.assertEqual(query(snap, "edge-02")["candidate"]["port"], "Gi2/0/17")
        self.assertEqual(query(snap, vlan=202)["candidate"]["port"], "Gi1/0/99")
        self.assertHeld(query(snap, vlan=20), "no_captured_match")
        self.assertEqual(json.loads(json.dumps(data)), data)

    def test_unusable_or_unrequested_is_not_a_negative_observation(self):
        other = Device("edge-02", "192.0.2.2", "cisco_ios", ("arp",))
        self.device("edge-02")
        snap = self.capture(self.device(arp=None), other)
        self.assertHeld(query(snap), "unknown", "missing_capture")
        self.assertHeld(query(snap, "edge-02"), "partial", "not_requested")
        self.assertEqual(query(snap)["mac"], [])
        self.assertEqual(query(snap, "edge-02")["coverage"][1]["status"], "not_requested")

    def test_bad_fdb_provenance_is_visible(self):
        body = FDB + b"Total Mac Addresses for this criterion: 2\n"
        snap = self.capture(self.device(mac=body))
        data = query(snap)
        self.assertHeld(data, "partial", "incomplete_output")
        self.assertEqual(data["coverage_gaps"][0]["sha256"], digest(body))
        self.assertEqual(data["coverage"][1]["status"], "failed")
        self.assertIsNone(data["coverage"][1]["rows"])

    def test_scoped_arp_without_corresponding_fdb_cannot_borrow_another_device(self):
        snap = self.capture(self.device(mac=FDB.replace(b"101", b"102")), self.device("edge-02"))
        data = query(snap)
        self.assertHeld(data, "partial", "mac_not_observed")
        self.assertEqual(data["mac"], [])
        self.assertHeld(query(snap, address="198.51.100.99"), "no_captured_match")

    def test_ambiguous_arp_is_not_resolved_by_a_single_mac_witness(self):
        other = ARP.splitlines(keepends=True)[-1].replace(b"0025", b"0026")
        snap = self.capture(self.device(arp=ARP + other))
        for _ in range(2):
            data = query(snap)
            self.assertHeld(data, "ambiguous", "multiple_macs")
            self.assertEqual(len(data["arp"]), 2)
            self.assertEqual(len(data["mac"]), 1)
            snap["devices"][0]["results"][0]["rows"].reverse()

    def test_different_labels_remain_ambiguous_even_if_possible_aliases(self):
        other = FDB.splitlines(keepends=True)[-1].replace(b"Gi1", b"GigabitEthernet1")
        snap = self.capture(self.device(mac=FDB + other))
        self.assertHeld(query(snap), "ambiguous", "multiple_ports")
        rows = snap["devices"][0]["results"][1]["rows"]
        rows[:] = [{**rows[0], "destination_port": ["Po7", "Po8"]}]
        self.assertHeld(query(snap), "ambiguous", "multiple_ports")

    def test_static_and_invalid_rows_hold_even_alongside_a_usable_witness(self):
        snap = self.capture(self.device())
        results = snap["devices"][0]["results"]
        for key, field, values, reason in (
            (0, "interface", ("", "Gi1/0/1.101", "Vlan101a", "Vl0", "Vlan４０９"), "unconfirmed_arp_vlan"),
            (0, "age", ("-", "", "1.5", "１"), "arp_age_unconfirmed"),
            (0, "protocol", ("Other",), "unsupported_arp_type"),
            (0, "mac_address", ("Incomplete", "ffff.ffff.ffff", "0000.0000.0000", "0100.0000.0001"), "unconfirmed_unicast_mac"),
            (0, "vrf", ("Blue",), "unbound_vrf"),
            (1, "vlan_id", ("", "All", "4095", "101/102", "１０１"), "unconfirmed_mac_vlan"),
            (1, "type", ("STATIC", "DYNAMİC", "DYNAMIC-LOCAL"), "non_dynamic_mac"),
            (1, "bridge_domain_id", ("10", "101"), "unbound_mac_scope"),
            (1, "address_not_valid", (True,), "non_dynamic_mac"),
            (1, "destination_port", ([], ["CPU"], ["Drop"], ["Po0"], ["Gi1/0/2,Gi1/0/3"], ["Gi1/0/2", "Null0"]), "unconfirmed_port"),
        ):
            rows = results[key]["rows"]
            for value in values:
                with self.subTest(field=field, value=value):
                    rows.append({**rows[0], field: value})
                    self.assertHeld(query(snap), "partial", reason)
                    rows.pop()

    def test_bundle_is_only_a_literal_logical_destination(self):
        snap = self.capture(self.device(
            arp=ARP.replace(b"Vlan101", b"Vl101"),
            mac=FDB.replace(b"DYNAMIC", b"dynamic").replace(b"Gi1/0/14", b"Po26"),
        ))
        self.assertEqual(query(snap)["candidate"], {"port": "Po26", "mac": MAC})

    def test_scoped_prior_observations_cannot_be_mistaken_for_current_on_refresh(self):
        devices = [self.device(), self.device("edge-02")]
        baseline = self.capture(*devices)
        dst = self.root / "refresh"
        run(devices, Files(self.source), dst, refresh=self.out, selected=("edge-02",))
        snap = verify(dst)
        self.assertEqual(query(snap, "edge-02")["status"], "scoped_candidate")
        old = query(snap)
        self.assertHeld(old, "unknown", "earlier_or_recovered")
        self.assertEqual(old["basis"], "retained")
        self.assertEqual(old["source_snapshot"], baseline["id"])
        self.assertEqual(old["source_sha256"], digest(encode(baseline)))

    def test_interrupted_and_continued_origin_remain_distinct_from_new_observation(self):
        class Cut(Files):
            def collect(self, device, limit, stop):
                if device.name != EDGE:
                    raise RuntimeError("simulated interruption")
                yield from super().collect(device, limit, stop)

        devices = [self.device(), self.device("edge-02")]
        with self.assertRaisesRegex(RuntimeError, "simulated interruption"):
            run(devices, Cut(self.source), self.out, workers=1)
        first = self.root / "recover"
        second = self.root / "resume"
        recover(self.out, first)
        partial = verify(first)
        self.assertEqual(query(partial)["basis"], "recovery")
        self.assertEqual(query(partial)["recovered_from"], partial["recovered_from"])
        self.assertHeld(query(partial), "unknown", "earlier_or_recovered")
        run(devices, Files(self.source), second, resume=first, workers=1)
        snap = verify(second)
        old = query(snap)
        self.assertHeld(old, "unknown", "earlier_or_recovered")
        self.assertEqual(old["basis"], "continued")
        self.assertEqual(old["source_snapshot"], partial["id"])
        self.assertEqual(old["source_sha256"], digest(encode(partial)))
        self.assertEqual(query(snap, "edge-02")["status"], "scoped_candidate")

    def test_page_boundary_cannot_hide_a_conflict_or_restart_witness_numbers(self):
        unrelated = FDB.splitlines(keepends=True)[-1].replace(b"0025", b"ffff")
        other = FDB.splitlines(keepends=True)[-1].replace(b"Gi1/0/14", b"Gi1/0/15")
        snap = self.capture(self.device(mac=FDB + unrelated * (PAGE_ROWS - 1) + other))
        self.assertIsInstance(snap["devices"][0]["results"][1]["rows"], PagedRows)
        data = query(snap)
        self.assertHeld(data, "ambiguous", "multiple_ports")
        self.assertEqual([w["row_number"] for w in data["mac"]], [1, PAGE_ROWS + 1])

    def test_witness_cap_counts_all_rows_and_detects_a_conflict_past_the_cutoff(self):
        self.assertEqual(WITNESS_LIMIT, 256)
        arp = ARP + ARP.splitlines(keepends=True)[-1] * (WITNESS_LIMIT - 1)
        fdb = FDB + FDB.splitlines(keepends=True)[-1] * (WITNESS_LIMIT - 1)
        snap = self.capture(self.device(arp=arp, mac=fdb))
        exact = query(snap)
        self.assertFalse(exact["truncated"])
        self.assertEqual(exact["status"], "scoped_candidate")
        self.assertEqual(exact["witness_counts"], {"arp": 256, "mac": 256})
        for i, field, conflict, reason in (
            (0, "mac_address", "02ab.0000.0026", "multiple_macs"),
            (1, "destination_port", ["Gi2/0/44"], "multiple_ports"),
        ):
            enlarged = deepcopy(snap)
            table = enlarged["devices"][0]["results"][i]
            key, rows = table["dataset"], table["rows"]
            rows.append(rows[0])
            held = query(enlarged)
            self.assertHeld(held, "partial", "witness_limit")
            self.assertTrue(held["truncated"])
            self.assertEqual(len(held[key]), 256)
            self.assertEqual(held["witness_counts"][key], 257)
            self.assertEqual(held[key][-1]["row_number"], 256)
            rows.append({**rows[0], field: conflict})
            held = query(enlarged)
            self.assertHeld(held, "ambiguous", reason)
            self.assertEqual(held["witness_counts"][key], 258)
            self.assertIn(
                {"dataset": key, "reason": "witness_limit", "matched": 258, "kept": 256},
                held["coverage_gaps"],
            )

    def test_unusable_rows_also_count_toward_the_witness_and_diagnostic_bound(self):
        row = ARP.splitlines(keepends=True)[-1].replace(b" 2 ", b" - ")
        snap = self.capture(self.device(arp=ARP + row * (WITNESS_LIMIT + 2)))
        held = query(snap)
        self.assertHeld(held, "partial", "witness_limit")
        self.assertTrue(held["truncated"])
        self.assertEqual(held["witness_counts"], {"arp": 259, "mac": 1})
        self.assertEqual(len(held["arp"]), WITNESS_LIMIT)
        self.assertEqual(len(held["coverage_gaps"]), WITNESS_LIMIT)

    def test_input_scope_is_explicit_and_only_the_reviewed_profile_is_supported(self):
        snap = self.capture(self.device())
        for device in ("", "Edge-01", "edge-*", None):
            with self.subTest(device=device), self.assertRaises(ValueError):
                query(snap, device)
        for address in (MAC, 1, None, "192.0.2.1/24", "::1", "224.0.0.1", "127.0.0.1"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                query(snap, address=address)
        for vlan in (True, False, None, "101", 1.0, 0, 4095):
            with self.subTest(vlan=vlan), self.assertRaises(ValueError):
                query(snap, vlan=vlan)
        wrong = deepcopy(snap)
        wrong["devices"][0]["platform"] = "cisco_nxos"
        self.assertHeld(query(wrong), "unsupported", "unsupported_profile")
        wrong = deepcopy(snap)
        wrong["devices"].append(wrong["devices"][0])
        with self.assertRaises(ValueError):
            query(wrong)
        for field, value in (("sha256", None), ("sha256", "not-a-digest"), ("captured", None)):
            wrong = deepcopy(snap)
            wrong["devices"][0]["results"][0][field] = value
            self.assertHeld(query(wrong), "unknown", "missing_provenance")