"""Original IPv4 and membership evidence. All inputs are simulated files."""

import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import (
    batch_plan,
    collection_scope,
    engine,
    facts,
    history,
    ios_ip,
    ip_observations,
    source_plan,
)
from relaymap.analysis import compare
from relaymap.catalog import COMMANDS, DEFAULT_DATASETS, parse
from relaymap.changes import changes
from relaymap.checks import columns
from relaymap.editor import read_inventory
from relaymap.engine import Files, _validate_plan, encode, run, verify
from relaymap.inventory import read_json
from relaymap.jobs import inspect_result
from relaymap.workspace import build_ip_demo
from tests.test_site_jobs import BASE, invoke

HOME = BASE / "ip-interfaces"
CONFIG = HOME / "inventory.json"
CAPTURES = HOME / "responses"
DEVICES = read_inventory(CONFIG)
EDGE, NEXUS = DEVICES
IOS = EDGE.platform
IP = ios_ip.IP
VRF = ios_ip.VRF
GATEWAY = EDGE.name
IP_BYTES = (CAPTURES / GATEWAY / (IP + ".txt")).read_bytes()
VRF_BYTES = (CAPTURES / GATEWAY / (VRF + ".txt")).read_bytes()


def sha(value):
    return hashlib.sha256(value).hexdigest()


class InterfaceRows(unittest.TestCase):
    def test_only_two_optional_commands_and_declared_fields(self):
        self.assertEqual(
            EDGE.commands, {IP: "show ip interface", VRF: "show ip vrf interfaces"}
        )
        self.assertFalse(set(EDGE.commands).intersection(DEFAULT_DATASETS[IOS]))
        self.assertNotIn(EDGE.commands[IP], COMMANDS[NEXUS.platform].values())
        self.assertEqual(
            set(columns(IOS, IP)),
            {
                "interface",
                "link_status",
                "protocol_status",
                "ip_address",
                "prefix_length",
                "vrf",
                "mtu",
                "ip_helper",
                "outgoing_acl",
                "inbound_acl",
            },
        )
        self.assertEqual(
            set(columns(IOS, VRF)), {"interface", "ip_address", "vrf", "proto_state"}
        )
        general = parse(IOS, IP, IP_BYTES)
        self.assertEqual(len(general), 5)
        self.assertEqual(general[0]["ip_address"], ["198.51.100.1", "192.0.2.1"])
        self.assertEqual(general[0]["prefix_length"], ["24", "24"])
        self.assertEqual(general[0]["ip_helper"], ["203.0.113.70", "203.0.113.71"])
        self.assertEqual(
            (general[0]["inbound_acl"], general[0]["outgoing_acl"]),
            ("ACL-IN", "ACL-OUT"),
        )
        self.assertEqual(general[2]["vrf"], "BLUE")
        self.assertFalse(general[3]["ip_address"])
        self.assertFalse(general[4]["mtu"])
        self.assertEqual(
            [item["address_mode"] for item in ios_ip.context(IP_BYTES)],
            ["numbered", "numbered", "numbered", "unnumbered", "disabled"],
        )
        self.assertEqual(parse(IOS, IP, IP_BYTES.replace(b"\n", b"\r\n")), general)
        self.assertEqual(len(parse(IOS, VRF, VRF_BYTES)), 3)

    def test_partial_headers_noncanonical_cells_and_multiple_values_are_not_silently_lost(
        self,
    ):
        lines = IP_BYTES.splitlines(keepends=True)
        for key, source in (
            (ios_ip.GENERAL, IP_BYTES),
            (VRF, IP_BYTES),
            (IP, VRF_BYTES),
            (IP, lines[0]),
            (IP, IP_BYTES + lines[0]),
            (IP, IP_BYTES + IP_BYTES),
            (IP, IP_BYTES.replace(b"/24", b"/34", 1)),
            (IP, IP_BYTES.replace(b"/24", b"/024", 1)),
            (IP, IP_BYTES.replace(b"203.0.113.70", b"203.0.113.300")),
            (
                IP,
                IP_BYTES.replace(
                    b"Secondary address 192.0.2.1", b"Secondary address 198.51.100.1"
                ),
            ),
            (IP, IP_BYTES.replace(lines[2], lines[2] + lines[2], 1)),
            (IP, IP_BYTES.replace(lines[9], lines[9] + lines[9], 1)),
            (IP, IP_BYTES.replace(lines[11], lines[11] + lines[11], 1)),
            (IP, IP_BYTES.replace(lines[10], lines[10] + lines[10], 1)),
            (IP, IP_BYTES.replace(lines[12], lines[12] + lines[12], 1)),
            (
                IP,
                IP_BYTES.replace(
                    lines[11], lines[11] + lines[11].replace(b"enabled", b"disabled"), 1
                ),
            ),
            (
                IP,
                IP_BYTES.replace(
                    b"Outgoing Common access list is not set",
                    b"Outgoing Common access list is ACL-OUT",
                    1,
                ),
            ),
            (VRF, VRF_BYTES.splitlines()[0]),
            (VRF, VRF_BYTES + VRF_BYTES.splitlines(keepends=True)[1]),
            (VRF, VRF_BYTES.replace(b"203.0.113.2", b"203.0.113.400")),
        ):
            with self.subTest(key=key, case=sha(source)), self.assertRaises(ValueError):
                parse(IOS, key, source)

    def test_no_assignment_of_helper_addresses_tunnel_labels_or_borrowed_ip(self):
        results = parse(IOS, IP, IP_BYTES)
        table = {
            "dataset": IP,
            "rows": results,
            "status": "ok",
            "sha256": sha(IP_BYTES),
            "ipv4_context": ios_ip.context(IP_BYTES),
        }
        device = {"name": GATEWAY, "platform": IOS, "results": [table]}
        ports = list(facts.interfaces(device))
        self.assertEqual([p["vrf"] for p in ports], ["BLUE", "GREEN", None, None, None])
        ips = list(facts.addresses(ports))
        self.assertEqual(
            [(v["address"], v["prefix_length"]) for v in ips],
            [
                ("198.51.100.1", 24),
                ("192.0.2.1", 24),
                ("203.0.113.1", 24),
                ("192.0.2.100", 31),
            ],
        )
        self.assertEqual([v["row"] for v in ips], [1, 1, 2, 3])
        table.pop("ipv4_context")
        self.assertFalse(any(p["vrf"] for p in facts.interfaces(device)))

    def test_primary_and_secondary_pairs_retain_their_own_prefix(self):
        raw = IP_BYTES.replace(
            b"Secondary address 192.0.2.1/24", b"Secondary address 192.0.2.1/27"
        )
        expected = parse(IOS, IP, raw)
        self.assertEqual(expected[0]["prefix_length"], ["24", "27"])
        labels = ios_ip.context(IP_BYTES)
        self.assertEqual(labels[0]["helper_label"], "listed")
        self.assertEqual(labels[1]["helper_label"], "not_set")
        self.assertEqual(labels[-1]["helper_label"], "unreported")
        self.assertEqual(labels[0]["inbound_acl"], "interface")
        self.assertEqual(labels[-1]["inbound_acl"], "unreported")


class LocalSamples(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out = self.root / "capture"
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("no secrets"))
        )

    def modified(self, name, key, body):
        source = self.root / (name + "-inputs")
        shutil.copytree(CAPTURES, source)
        (source / GATEWAY / (key + ".txt")).write_bytes(body)
        folder = self.root / name
        run(DEVICES, Files(source), folder)
        return verify(folder)

    def test_replay_state_and_each_exact_reference(self):
        report = invoke("ipv4", "demo", "--out", self.out)
        self.assertEqual(
            (report["requested"], report["parsed"], report["rows"]), (3, 3, 10)
        )
        snap = verify(self.out, expected=report["sha256"])
        self.assertEqual(
            invoke("replay", self.out, "--expected", report["sha256"]), report
        )
        detail = invoke(
            "ipv4", "evidence", self.out, "--expected", report["sha256"], status=2
        )
        self.assertIn(
            "digest",
            invoke("ipv4", "evidence", self.out, "--expected", "0" * 64, status=1),
        )
        self.assertEqual(detail, ip_observations.observations(snap))
        self.assertEqual(
            detail["counts"],
            {
                "interfaces": 8,
                "agrees": 1,
                "conflicts": 1,
                "observed_addresses": 6,
                "unconfirmed": 6,
                "tunnel_labels": 1,
                "unavailable": 0,
                "with_helpers": 1,
            },
        )
        first, conflict, tunnel, borrowed, disabled, member, *nexus = detail["rows"]
        self.assertEqual(first["state"], "agrees")
        self.assertEqual(first["helper_addresses"], ["203.0.113.70", "203.0.113.71"])
        self.assertEqual(first["addresses"], ["198.51.100.1/24", "192.0.2.1/24"])
        self.assertEqual(conflict["state"], "conflict")
        self.assertEqual(
            conflict["reasons"],
            [
                "different_vrfs",
                "different_primary_addresses",
                "different_protocol_states",
            ],
        )
        self.assertEqual(tunnel["tunnel_vrf"], "BLUE")
        self.assertIsNone(tunnel["interface_vrf"])
        self.assertFalse(borrowed["addresses"] or disabled["addresses"])
        self.assertEqual(member["membership_address"], "unassigned")
        self.assertEqual(member["reasons"], ["ip_row_missing"])
        self.assertEqual(
            [r["addresses"] for r in nexus], [["192.0.2.2/24"], ["198.51.100.1/24"]]
        )
        for group in detail["rows"]:
            for entry in group["evidence"]:
                device = next(
                    d for d in snap["devices"] if d["name"] == entry["device"]
                )
                record = next(
                    t for t in device["results"] if t["dataset"] == entry["dataset"]
                )
                self.assertEqual(entry["sha256"], record["sha256"])
                self.assertEqual(
                    group["interface"], record["rows"][entry["row"] - 1]["interface"]
                )
        raw = self.root / "saved.bin"
        one = inspect_result(self.out, GATEWAY, IP, offset=2, limit=1, raw_out=raw)
        self.assertEqual(one["total"], 5)
        self.assertEqual(one["next_offset"], 3)
        self.assertEqual(len(one["ipv4_context"]), 1)
        self.assertEqual(one["ipv4_context"][0]["scope_label"], "tunnel")
        self.assertEqual(raw.read_bytes(), IP_BYTES)

    def test_scope_label_change_is_visible_even_with_identical_template_fields(self):
        original = build_ip_demo(self.out)
        prior = self.modified(
            "other",
            IP,
            IP_BYTES.replace(
                b"Tunnel VPN Routing/Forwarding", b"VPN Routing/Forwarding"
            ),
        )
        self.assertEqual(
            original["devices"][0]["results"][0]["rows"],
            prior["devices"][0]["results"][0]["rows"],
        )
        self.assertEqual(
            changes(original, prior)["summary"], {"unchanged": 2, "rows_changed": 1}
        )
        (single,) = compare(original, prior)["changed"]
        self.assertEqual(single["address_context_changes"], 1)
        self.assertEqual(single["context_examples"], ["Tunnel5001"])
        self.assertFalse(single["added"] or single["removed"])

        def historical(snapshot):
            return history.summarize(snapshot, "local")["devices"][0]["tables"][0][
                "rows_sha256"
            ]

        self.assertNotEqual(historical(original), historical(prior))
        self.assertIsNone(
            ip_observations.observations(original)["rows"][2]["interface_vrf"]
        )
        self.assertEqual(
            ip_observations.observations(prior)["rows"][2]["interface_vrf"], "BLUE"
        )

    def test_no_fuzzy_matching_and_no_positive_comparison_from_carried_rows(self):
        first = self.modified("short", VRF, VRF_BYTES.replace(b"Vlan20", b"Vl20  ", 1))
        evidence = ip_observations.observations(first)
        self.assertEqual(evidence["counts"]["agrees"], 0)
        self.assertEqual(evidence["counts"]["interfaces"], 9)
        good = build_ip_demo(self.out)
        after = self.root / "refresh"
        run(DEVICES, Files(CAPTURES), after, refresh=self.out, selected=(NEXUS.name,))
        current = ip_observations.observations(verify(after))
        self.assertNotEqual(current, ip_observations.observations(good))
        self.assertEqual(current["counts"]["agrees"], 0)
        self.assertEqual(current["counts"]["conflicts"], 0)
        self.assertTrue(
            all(
                r["state"] == "earlier"
                for r in current["rows"]
                if r["device"] == GATEWAY
            )
        )
        missing = self.modified("none", VRF, b"")
        gap = ip_observations.observations(missing)
        self.assertEqual(gap["counts"]["unavailable"], 1)
        self.assertEqual(gap["counts"]["agrees"], 0)
        self.assertEqual(gap["counts"]["conflicts"], 0)

    def test_prior_approval_and_projection_cannot_be_relabelled(self):
        build_ip_demo(self.out)
        plan = read_json(self.out / "plan.json")
        plan["versions"]["relaymap"] = "0.34.0"
        with self.assertRaisesRegex(ValueError, "compatible collector"):
            _validate_plan(plan)
        docs = batch_plan.compile_plan(
            {
                "parallel": 1,
                "jobs": [
                    {
                        "type": "devices",
                        "name": "Address",
                        "plan": str(CONFIG),
                        "files": str(CAPTURES),
                    }
                ],
            },
            self.root,
        )
        record = batch_plan.decode(docs.raw)
        record["collector"] = "0.34.0"
        with self.assertRaises(ValueError):
            batch_plan.validate_record(record)
        journal = next(
            p
            for p in (self.out / "journal").glob("*.json")
            if b"ipv4_context" in p.read_bytes()
        )
        old = journal.read_bytes()
        for edit in ("replace", "drop", "extra"):
            doc = json.loads(old)

            def changes_to(value, edit=edit):
                if isinstance(value, list):
                    for item in value:
                        changes_to(item)
                if not isinstance(value, dict):
                    return
                if "ipv4_context" in value:
                    if edit == "drop":
                        del value["ipv4_context"]
                    elif edit == "extra":
                        value["ipv4_context"].append({})
                    else:
                        value["ipv4_context"][2]["scope_label"] = "interface"
                else:
                    for child in value.values():
                        changes_to(child)

            changes_to(doc)
            updated = encode(doc)
            self.assertNotEqual(updated, old)
            journal.write_bytes(updated)
            try:
                with self.assertRaises(ValueError):
                    verify(self.out)
            finally:
                journal.write_bytes(old)
        self.assertEqual(
            verify(self.out)["devices"][0]["results"][0]["ipv4_context"][2][
                "scope_label"
            ],
            "tunnel",
        )

    def test_large_or_incomplete_inputs_do_not_imply_an_empty_network(self):
        original = build_ip_demo(self.out)
        with patch.object(ip_observations, "LIMIT", 9):
            detail = ip_observations.observations(original)
        self.assertTrue(detail["limited"] and detail["review"])
        self.assertEqual(detail["input_rows"], 10)
        self.assertFalse(detail["rows"])
        self.assertEqual(len(detail["coverage"]), 3)

    def test_smaller_scope_is_reviewed_before_the_file_is_opened(self):
        selected = collection_scope.prepare(
            DEVICES,
            {
                "rules": [
                    {"name": "Exclude membership", "devices": [GATEWAY], "omit": [VRF]}
                ]
            },
        )
        scope = self.root / "scope.json"
        collection_scope.save(selected, scope)
        reference = source_plan.read_plan(scope)
        self.assertEqual(
            [g["steps"][0]["dataset"] for g in reference["groups"]], [IP, IP]
        )
        with patch("relaymap.engine.read_file", wraps=engine.read_file) as inspect:
            run(selected, Files(CAPTURES), self.out)
        self.assertFalse(
            any(Path(c.args[0]).name == VRF + ".txt" for c in inspect.call_args_list)
        )
        self.assertEqual(
            ip_observations.observations(verify(self.out))["counts"]["agrees"], 0
        )
