"""Actual saved fictional LLDP sections and exact switchport negative controls."""

from copy import deepcopy
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from relaymap.engine import Files, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.neighbor_evidence import explain_neighbor_evidence
from relaymap.switchport_review import explain_saved_switchport
from relaymap.vlan_chain_evidence import MAX_HOPS, explain_saved_vlan_chain

_DEMO = Path(__file__).resolve().parents[1] / "examples" / "switching"
_CORE, _RELAY, _ACCESS, _NEXUS = "core-01", "relay-01", "access-01", "nexus-01"


def _edit_section(body, port, change, delimiter=b"Name: "):
    chunks = body.split(delimiter)
    for i, section in enumerate(chunks[1:], 1):
        if section.startswith(port + b"\n"):
            chunks[i] = change(section)
            break
    else:
        raise AssertionError("fixture port missing")
    return delimiter.join(chunks)


def _access(section):
    return (section.replace(b"Administrative Mode: trunk", b"Administrative Mode: static access")
            .replace(b"Operational Mode: trunk", b"Operational Mode: static access")
            .replace(b"Operational Trunking Encapsulation: dot1q", b"Operational Trunking Encapsulation: native")
            .replace(b"Negotiation of Trunking: On", b"Negotiation of Trunking: Off")
            .replace(b"Access Mode VLAN: 1 (default)", b"Access Mode VLAN: 20 (Research)"))


def _reasons(view):
    return {entry["reason"] for entry in view["evidence_gaps"]}


class VlanChainEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        handle = tempfile.TemporaryDirectory()
        cls.addClassCleanup(handle.cleanup)
        cls.work = Path(handle.name)
        fleet = inventory(read_json(_DEMO / "inventory.json"))
        cls.runs = {}

        def build(name, changes=None, *, original=None, selected=None):
            legacy = _DEMO / "responses"
            input_root = cls.work / (name + "-files")
            if changes:
                shutil.copytree(legacy, input_root)
                for (device, dataset), change in changes.items():
                    item = input_root / device / (dataset + ".txt")
                    if change is None:
                        item.unlink()
                    else:
                        item.write_bytes(change(item.read_bytes()))
            root = cls.work / name
            args = {} if not original else {"refresh": cls.runs[original][0], "selected": selected}
            run(fleet, Files(input_root if changes else legacy), root, **args)
            cls.runs[name] = root, verify(root)

        def common_native(body):
            return body.replace(b"VLAN: 20 (Research)", b"VLAN: 1 (default)")

        def restrict_direct(body):
            return _edit_section(body, b"Gi1/0/2",
                                 lambda section: section.replace(b"Enabled: 1,10,20", b"Enabled: 1,20"))

        with (patch("socket.socket", side_effect=AssertionError("offline only")),
              patch("subprocess.Popen", side_effect=AssertionError("offline only"))):
            build("baseline")
            common = {(_NEXUS, "switchports"): common_native}
            build("consistent", common)
            build("different-on-each-hop", {(_RELAY, "switchports"): lambda body: _edit_section(
                body, b"Gi1/0/3", lambda section: section.replace(b"Trunking Native Mode VLAN: 1 (default)",
                                                                b"Trunking Native Mode VLAN: 20 (Research)"))})
            build("mixed-on-pair", {(_NEXUS, "switchports"): lambda body: common_native(body).replace(
                b"Operational Mode: trunk", b"Operational Mode: access").replace(
                b"Access Mode VLAN: 1 (default)", b"Access Mode VLAN: 20 (Research)")})
            build("mixed-across-chain", {**common,
                (_CORE, "switchports"): lambda body: _edit_section(body, b"Gi1/0/1", _access),
                (_RELAY, "switchports"): lambda body: _edit_section(body, b"Gi1/0/1", _access),
            })
            build("access-chain", {
                (_CORE, "switchports"): lambda body: _edit_section(body, b"Gi1/0/1", _access),
                (_RELAY, "switchports"): lambda body: _edit_section(
                    _edit_section(body, b"Gi1/0/1", _access), b"Gi1/0/3", _access),
                (_NEXUS, "switchports"): lambda body: common_native(body).replace(
                    b"Operational Mode: trunk", b"Operational Mode: access").replace(
                    b"Access Mode VLAN: 1 (default)", b"Access Mode VLAN: 20 (Research)"),
            })
            build("late-missing", {(_NEXUS, "switchports"): None})
            build("late-shadow", {(_NEXUS, "switchports"): lambda body: common_native(body).replace(
                b"  Operational Mode: trunk\n", b"  Operational Mode: access\n  Operational Mode: trunk\n")})
            build("nearby-port", {(_NEXUS, "switchports"): lambda body: common_native(body).replace(
                b"Name: Ethernet1/1\n", b"Name: Ethernet1/10\n")})
            build("literal-ios", {
                (_CORE, "lldp"): lambda body: body.replace(b"Local Intf: Gi1/0/2\n",
                                                          b"Local Intf: GigabitEthernet1/0/2\n", 1),
                (_ACCESS, "lldp"): lambda body: body.replace(b"Port id: Gi1/0/2\n",
                                                            b"Port id: GigabitEthernet1/0/2\n", 1),
            })
            build("bundle", {
                (_NEXUS, "lldp"): lambda body: body.replace(b"Local Port id: Eth1/1\n", b"Local Port id: Po12\n"),
                (_RELAY, "lldp"): lambda body: body.replace(b"Port id: Eth1/1\n", b"Port id: Po12\n"),
            })
            build("blocked-direct-alternate-unselected", {(_CORE, "switchports"): restrict_direct})
            build("one-sided", {(_NEXUS, "lldp"): None})
            build("older-right", common, original="consistent", selected=[_CORE, _RELAY])

    def _ask(self, name="consistent", source=_CORE, target=_NEXUS, vlan=20, **options):
        root, saved = self.runs[name]
        return explain_saved_vlan_chain(root, saved, source, target, vlan, **options)

    def test_actual_two_hop_mixed_vendor_proof_and_reverse_preserve_literal_receipts(self):
        for source, target, direction in ((_CORE, _NEXUS, [_CORE, _RELAY, _NEXUS]),
                                          (_NEXUS, _CORE, [_NEXUS, _RELAY, _CORE])):
            view = self._ask(source=source, target=target)
            self.assertEqual((view["status"], view["mode_family"], view["uniform_native_vlan"]),
                             ("recorded_vlan_field_chain", "trunk", 1))
            self.assertEqual((view["selected_hop_count"], view["adjacency"]["devices"]), (2, direction))
            self.assertEqual(view["evidence_gaps"], [])
            saved = self.runs["consistent"][1]
            for hop in view["hops"]:
                self.assertEqual(hop["status"], "recorded_both_vlan_fields")
                self.assertEqual(hop["adjacency"]["status"], "recorded_adjacency")
                self.assertTrue(all(w["origin_snapshot"] == saved["id"] for w in hop["adjacency"]["witnesses"]))
                for label in ("left", "right"):
                    side = hop[label]
                    proof = side["membership"]
                    record = next(row for row in saved["devices"] if row["name"] == side["device"])
                    table = next(row for row in record["results"] if row["dataset"] == "switchports")
                    self.assertEqual(proof["receipt"]["sha256"], table["sha256"])
                    self.assertEqual(proof["raw_audit"]["witness"]["port"], side["switchport_name"])
                    self.assertEqual((proof["raw_audit"]["membership"], proof["basis"], proof["origin_snapshot"]),
                                     ("listed", "current", saved["id"]))
                    if side["device"] == _NEXUS:
                        self.assertEqual((side["neighbor_port"], side["switchport_name"], side["port_label_basis"]),
                                         ("Eth1/1", "Ethernet1/1", "nxos_eth_and_ethernet"))
                    else:
                        self.assertEqual(side["neighbor_port"], side["switchport_name"])
                        self.assertEqual(side["port_label_basis"], "literal_exact")
            self.assertIn("stp", view["unestablished"])
            self.assertIn("cross_device_vlan_domain", view["unestablished"])
            self.assertIn("unique_topology_path", view["unestablished"])
            self.assertIn("service_delivery", view["unestablished"])

    def test_modes_and_native_disagreement_do_not_become_active_inference(self):
        cases = (
            ("baseline", "recorded_native_vlans_disagree"),
            ("different-on-each-hop", "recorded_chain_native_vlans_not_uniform"),
            ("mixed-on-pair", "recorded_modes_disagree"),
            ("mixed-across-chain", "recorded_chain_modes_not_uniform"),
        )
        for label, wanted in cases:
            with self.subTest(label=label):
                result = self._ask(label)
                self.assertEqual(result["status"], "inconclusive")
                self.assertIn(wanted, _reasons(result))
                self.assertIsNone(result["mode_family"])
                self.assertIsNone(result["uniform_native_vlan"])
                self.assertTrue(all(side["status"] == "recorded_listed_vlan_field"
                                    for hop in result["hops"] for side in (hop["left"], hop["right"])))
        access = self._ask("access-chain")
        self.assertEqual((access["status"], access["mode_family"], access["uniform_native_vlan"]),
                         ("recorded_vlan_field_chain", "access", None))
        self.assertTrue(all(hop[side]["membership"]["raw_audit"]["witness"]["source_field"] == "access_vlan"
                            for hop in access["hops"] for side in ("left", "right")))

    def test_no_neighbor_guess_for_ios_unsupported_nexus_alias_bundle_or_late_missing(self):
        for label, ends, reason, failed_side in (
            ("literal-ios", (_CORE, _ACCESS), "unqualified_exact_neighbor_port_label", "left"),
            ("nearby-port", (_CORE, _NEXUS), "corresponding_native_port_name_missing", "right"),
            ("bundle", (_CORE, _NEXUS), "bundle_label_unmodeled", "right"),
            ("late-missing", (_CORE, _NEXUS), "native_name_table_unavailable", "right"),
            ("late-shadow", (_CORE, _NEXUS), "duplicate_field", "right"),
        ):
            result = self._ask(label, *ends)
            self.assertEqual(result["status"], "inconclusive")
            self.assertEqual(result["reason"], "selected_chain_vlan_fields_not_qualified")
            self.assertIn(reason, _reasons(result))
            self.assertEqual(result["hops"][-1][failed_side]["reason"], reason)
            if label == "late-shadow":
                self.assertEqual(result["hops"][-1]["right"]["membership"]["receipt"]["status"], "ok")
            if label.startswith("late"):
                self.assertEqual(result["hops"][0]["status"], "recorded_both_vlan_fields")

    def test_selected_direct_hop_with_unlisted_field_does_not_take_available_alternate(self):
        view = self._ask("blocked-direct-alternate-unselected", _CORE, _ACCESS, 10)
        self.assertEqual(view["status"], "inconclusive")
        self.assertEqual(view["adjacency"]["devices"], [_CORE, _ACCESS])
        self.assertEqual(view["selected_hop_count"], 1)
        self.assertIn("vlan_unlisted_in_saved_field", _reasons(view))
        self.assertEqual(view["hops"][0]["left"]["membership"]["raw_audit"]["membership"], "unlisted")
        for source, target in ((_CORE, _RELAY), (_RELAY, _ACCESS)):
            self.assertEqual(self._ask("blocked-direct-alternate-unselected", source, target, 10)["status"],
                             "recorded_vlan_field_chain")

    def test_absent_zero_hop_one_sided_and_over_budget_do_not_run_switchport_audit(self):
        controls = (
            ("consistent", _CORE, _CORE, {}, "nonempty_reciprocal_chain_required"),
            ("consistent", _CORE, _NEXUS, {"max_hops": 1}, "selected_chain_hop_limit"),
            ("one-sided", _CORE, _NEXUS, {}, "nonempty_reciprocal_chain_required"),
            ("older-right", _CORE, _NEXUS, {}, "neighbor_chain_not_qualified"),
        )
        for label, a, b, opts, reason in controls:
            with self.subTest(label=label, reason=reason), patch(
                "relaymap.vlan_chain_evidence.explain_saved_switchport", side_effect=AssertionError("no lookup")
            ):
                result = self._ask(label, a, b, **opts)
                self.assertEqual((result["status"], result["reason"]), ("inconclusive", reason))
                self.assertTrue(all(hop["left"] is None and hop["right"] is None for hop in result["hops"]))
                if reason == "selected_chain_hop_limit":
                    self.assertEqual((result["selected_hop_count"], result["hops"]), (2, []))
        root, saved = self.runs["consistent"]
        for unsupported in ({**saved, "schema": 2}, {**saved, "provider": "apic"}):
            with patch("relaymap.vlan_chain_evidence.explain_neighbor_evidence",
                       side_effect=AssertionError("no lookup")):
                result = explain_saved_vlan_chain(root, unsupported, _CORE, _NEXUS, 20)
            self.assertEqual(result["reason"], "requires_direct_schema3")
        for opts in ({"vlan": True}, {"vlan": 4095}, {"vlan": 0}, {"max_hops": 0}, {"max_hops": MAX_HOPS + 1},
                     {"source": _CORE.upper()}, {"target": "nexus"}):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                self._ask(**opts)

    def test_actual_seventeen_hop_run_withholds_past_sixteen_without_partial_receipts(self):
        root = self.work / "long chain run"
        inputs = self.work / "long chain inputs"
        names = [f"test-switch-{i:02d}" for i in range(MAX_HOPS + 2)]
        hosts = [f"192.0.2.{201 + i}" for i in range(len(names))]
        left_port, right_port = "Gi1/0/1", "Gi1/0/2"
        one_port = (_DEMO / "responses" / _CORE / "switchports.txt").read_bytes().split(b"Name: ")[1]
        first = b"Name: " + one_port
        all_ports = first + first.replace(left_port.encode("ascii"), right_port.encode("ascii"))

        def obs(local, remote, neighbor):
            return (
                f"------------------------------------------------\n"
                f"Local Intf: {local}\nChassis id: 0200.0000.{neighbor + 101:04x}\n"
                f"Port id: {remote}\nPort Description: {remote}\nSystem Name: {names[neighbor]}\n\n"
                f"Time remaining: 107 seconds\nSystem Capabilities: B,R\nEnabled Capabilities: B,R\n"
                f"Management Addresses:\n    IP: {hosts[neighbor]}\nVlan ID: 1\n\n"
            )

        for i, name in enumerate(names):
            folder = inputs / name
            folder.mkdir(parents=True)
            rows = []
            if i:
                rows.append(obs(left_port, right_port, i - 1))
            if i + 1 < len(names):
                rows.append(obs(right_port, left_port, i + 1))
            (folder / "lldp.txt").write_bytes("".join(rows).encode("ascii"))
            (folder / "switchports.txt").write_bytes(all_ports)
        fleet = inventory({"devices": [
            {"name": name, "host": host, "platform": "cisco_ios", "datasets": ["lldp", "switchports"], "seed": i == 0}
            for i, (name, host) in enumerate(zip(names, hosts, strict=True))
        ]})
        with (patch("socket.socket", side_effect=AssertionError("offline only")),
              patch("subprocess.Popen", side_effect=AssertionError("offline only"))):
            run(fleet, Files(inputs), root)
            saved = verify(root)
            accepted = explain_saved_vlan_chain(root, saved, names[0], names[-2], 20)
        self.assertEqual((accepted["status"], accepted["selected_hop_count"], len(accepted["hops"])),
                         ("recorded_vlan_field_chain", MAX_HOPS, MAX_HOPS))
        with patch("relaymap.vlan_chain_evidence.explain_saved_switchport",
                   side_effect=AssertionError("no truncated prefix lookup")):
            result = explain_saved_vlan_chain(root, saved, names[0], names[-1], 20)
        self.assertEqual((result["status"], result["reason"], result["selected_hop_count"], result["hops"]),
                         ("inconclusive", "selected_chain_hop_limit", MAX_HOPS + 1, []))

    def test_bad_extra_adjacency_and_unbound_selection_never_certify_prefix(self):
        root, saved = self.runs["consistent"]
        original = explain_neighbor_evidence(saved, _CORE, _NEXUS)
        for control in ("retained-extra", "changed-hash", "later-missing", "wrong-echo"):
            observed = deepcopy(original)
            if control == "retained-extra":
                prior = {**observed["hops"][1]["witnesses"][0], "basis": "retained"}
                observed["hops"][1]["witnesses"].append(prior)
                want = "adjacency_witness_not_current_same_run"
            elif control == "changed-hash":
                observed["hops"][1]["witnesses"][0]["receipt"]["sha256"] = "f" * 64
                want = "adjacency_witness_endpoint_mismatch"
            elif control == "later-missing":
                observed["hops"][1]["witnesses"].pop()
                want = "reciprocal_witnesses_required"
            else:
                observed["snapshot"] = "0" * 32
                want = "neighbor_chain_query_binding_mismatch"
            with (self.subTest(control=control),
                  patch("relaymap.vlan_chain_evidence.explain_neighbor_evidence", return_value=observed),
                  patch("relaymap.vlan_chain_evidence.explain_saved_switchport",
                        side_effect=AssertionError("no partial lookup"))):
                result = explain_saved_vlan_chain(root, saved, _CORE, _NEXUS, 20)
            self.assertEqual(result["status"], "inconclusive")
            self.assertIn(want, _reasons(result))

    def test_bad_saved_switchport_echo_and_original_byte_tamper_do_not_qualify(self):
        root, saved = self.runs["consistent"]

        def bad_receipt(root, saved, device, port, vlan, *, field):
            view = explain_saved_switchport(root, saved, device, port, vlan)
            if device == _NEXUS:
                if field == "port":
                    view["port"] = "Ethernet1/10"
                else:
                    view["receipt"]["sha256"] = "0" * 64
            return view
        for field, issue in (("port", "switchport_query_binding_mismatch"),
                             ("sha", "switchport_receipt_binding_mismatch")):
            with patch("relaymap.vlan_chain_evidence.explain_saved_switchport",
                       side_effect=lambda *args: bad_receipt(*args, field=field)):
                result = explain_saved_vlan_chain(root, saved, _CORE, _NEXUS, 20)
            self.assertEqual(result["status"], "inconclusive")
            self.assertEqual(result["hops"][1]["right"]["reason"], issue)
        copy = self.work / "byte-mutant"
        shutil.copytree(root, copy)
        replay = verify(copy)
        path = copy / "raw" / "3-switchports.bin"
        path.write_bytes(path.read_bytes().replace(b"Allowed: 10,20", b"Allowed: 10,21"))
        with self.assertRaisesRegex(ValueError, "changed after verification"):
            explain_saved_vlan_chain(copy, replay, _CORE, _NEXUS, 20)


if __name__ == "__main__":
    unittest.main()
