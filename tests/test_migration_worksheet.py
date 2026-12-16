"""Offline migration worksheets are declared plan rows, not physical verification."""

from copy import deepcopy
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID

from relaymap.engine import Files, digest, encode, run, verify
from relaymap.inventory import inventory
from relaymap.migration_worksheet import (
    MAX_PLAN_BYTES, build_migration_worksheet, decode_migration_plan, validate_migration_plan,
)


_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
_SOURCE = "nexus-local"
_TARGET = "core-01"
_ENDPOINT = {"address": "198.51.100.82", "arp_context": "default"}
_SOURCE_PLAN = {"device": _SOURCE, "port": "Eth1/17", "switchport": "Ethernet1/17",
                "vlan": 381, "l2_scope": "lab-source-rack"}
_TARGET_PLAN = {"device": _TARGET, "port": "Gi1/0/1", "switchport": "Gi1/0/1",
                "vlan": 20, "l2_scope": "lab-target-rack"}


def _second_source(*, scope="lab-source-rack", vlan=20):
    return {**_SOURCE_PLAN, "port": "Eth1/18", "switchport": "Ethernet1/18", "vlan": vlan, "l2_scope": scope}


def _second_target(*, scope="lab-target-rack", vlan=382):
    return {**_TARGET_PLAN, "port": "Gi1/0/2", "switchport": "Gi1/0/2", "vlan": vlan, "l2_scope": scope}


def _row(label="CABLE-LAB-01", *, source=None, target=None, endpoint=None):
    return {"id": label, "source": source or dict(_SOURCE_PLAN), "target": target or dict(_TARGET_PLAN),
            "source_endpoint": endpoint}


def _rows(answer):
    return {row["id"]: row for row in answer["rows"]}


def _marks(row):
    return {(mark["side"], mark["code"], mark["effect"]) for mark in row["review_marks"]}


def _status_fixture(*rows):
    header = (_EXAMPLES / "switching/per-vlan/responses/leaf-02/ports.txt").read_bytes().splitlines(keepends=True)[:3]
    values = []
    for port, status, vlan in rows:
        values.append(f"{port:<14}{'fictional-rack':<19}{status:<10}{vlan:<10}"
                      f"{'full':<8}{'1000':<8}1000base-T\n")
    return b"".join(header) + "".join(values).encode("ascii")


class SavedMigrationWorksheetTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("saved offline facts only")))
        cls.enterClassContext(patch("subprocess.Popen", side_effect=AssertionError("no commands")))
        cls.home = Path(cls.enterClassContext(TemporaryDirectory()))
        cls.raw_source = cls.home / "fictional Nexus source files"
        local = cls.raw_source / _SOURCE
        copytree(_EXAMPLES / "lab/switchport-endpoint/nexus-local", local)
        (local / "ports.txt").write_bytes(_status_fixture(
            ("Eth1/17", "connected", "trunk"), ("Eth1/18", "disabled", "20"),
        ))
        spare = cls.raw_source / "unrelated-reviewed-seed"
        spare.mkdir()
        (spare / "ports.txt").write_bytes(_status_fixture(("Eth1/19", "connected", "trunk")))
        cls.fleet_source = inventory({"devices": [
            {"name": _SOURCE, "host": "192.0.2.37", "platform": "cisco_nxos",
             "datasets": ["ports", "switchports", "arp", "mac"]},
            {"name": spare.name, "host": "192.0.2.38", "platform": "cisco_nxos", "datasets": ["ports"]},
        ]})
        cls.source = cls.save("source designation", cls.raw_source, cls.fleet_source)
        cls.retained = cls.save("designated source with earlier Nexus records", cls.raw_source, cls.fleet_source,
                                refresh=cls.source[0], selected=[spare.name])

        cls.raw_target = cls.home / "fictional IOS target files"
        dst = cls.raw_target / _TARGET
        copytree(_EXAMPLES / "switching/responses/core-01", dst)
        cls.fleet_target = inventory({"devices": [{"name": _TARGET, "host": "192.0.2.1", "platform": "cisco_ios",
                                                   "datasets": ["ports", "switchports"]}]})
        cls.target = cls.save("target designation", cls.raw_target, cls.fleet_target)
        no_member = cls.home / "source mode capture missing"
        copytree(cls.raw_source, no_member)
        (no_member / _SOURCE / "switchports.txt").unlink()
        cls.partial = cls.save("no saved selected VLAN field", no_member, cls.fleet_source)

    @classmethod
    def save(cls, label, raw, fleet, **options):
        path = cls.home / label
        run(fleet, Files(raw), path, **options)
        pin = digest((path / "snapshot.json").read_bytes())
        return path, verify(path, expected=pin), pin

    @staticmethod
    def spec(src, dst, rows):
        return {"schema": 1, "source_snapshot_sha256": src[2], "target_snapshot_sha256": dst[2], "rows": list(rows)}

    def build(self, *rows, source=None, target=None):
        before, after = source or self.source, target or self.target
        return build_migration_worksheet(before[0], before[1], after[0], after[1], self.spec(before, after, rows))

    def test_real_nexus_source_and_ios_target_preserve_independent_scopes_and_typed_receipts(self):
        row = _row(endpoint=dict(_ENDPOINT))
        held = _row("CABLE-LAB-02", source=_second_source(), target=_second_target())
        spec = self.spec(self.source, self.target, [row, held])
        answer = self.build(row, held)
        self.assertEqual((answer["schema"], answer["kind"], answer["status"]),
                         (1, "saved_migration_worksheet", "needs_review"))
        self.assertEqual(answer["counts"], {
            "rows": 2, "reviewed_fields_recorded": 1, "needs_review": 1, "mapping_conflicts": 0,
            "source_learned_labels": 1, "source_endpoint_unselected": 1, "source_endpoint_needs_review": 0,
        })
        self.assertEqual(answer["plan_sha256"], digest(encode(spec)))
        self.assertEqual((answer["source"]["sha256"], answer["target"]["sha256"]), (self.source[2], self.target[2]))
        rows = _rows(answer)
        first, second = rows[row["id"]], rows[held["id"]]
        self.assertEqual(first["status"], "reviewed_fields_recorded")
        self.assertEqual(first["declared_relation"], {"scope_labels": "different_declared_labels",
                                                      "vlan_numbers": "different_declared_vlan_numbers",
                                                      "equivalence": "not_established"})
        for side, platform, label, selected_vlan, captured in (
            ("source", "cisco_nxos", "nxos_eth_and_ethernet", 381, self.source),
            ("target", "cisco_ios", "literal_same_ios_label", 20, self.target),
        ):
            observed = first[side]
            self.assertEqual((observed["selection"]["vlan"], observed["label_basis"], observed["platform"],
                              observed["basis"], observed["status"]),
                             (selected_vlan, label, platform, "current", "recorded_fields"))
            self.assertEqual(observed["port_status"]["value"]["status"], "connected")
            self.assertEqual(observed["switchport_membership"]["value"]["membership"], "listed")
            for fact, dataset, raw in (("port_status", "ports", "status_line"),
                                       ("switchport_membership", "switchports", "membership_line")):
                receipt = observed[fact]["receipt"]
                expected_root = self.raw_source if side == "source" else self.raw_target
                self.assertEqual(receipt["sha256"], digest((expected_root / receipt["device"] / (dataset + ".txt")).read_bytes()))
                self.assertEqual((receipt["kind"], receipt["dataset"], receipt["row"], receipt["snapshot"],
                                  receipt["origin_snapshot"]), ("raw_field_receipt", dataset, 1,
                                                                  captured[1]["id"], captured[1]["id"]))
                self.assertIsInstance(receipt["raw_lines"][raw], int)
        observation = first["source_endpoint"]
        self.assertEqual(observation["status"], "recorded_source_learned_label")
        self.assertEqual(observation["local_label_kind"], "selected_trunk_local_learned_label")
        self.assertEqual(observation["observed_candidate"], {"device": _SOURCE, "port": "Eth1/17",
                         "mac": "02:00:00:fe:00:82", "vlan": 381, "arp_context": "default"})
        self.assertEqual([ref["dataset"] for ref in observation["locators"]], ["arp", "mac"])
        self.assertTrue(all(ref["snapshot"] == self.source[1]["id"] for ref in observation["locators"]))
        self.assertNotIn("02:00:00:fe:00:82", repr(first["target"]))
        self.assertNotIn("198.51.100.82", repr(first["target"]))
        self.assertEqual(second["target"]["switchport_membership"]["value"]["membership"], "unlisted")
        self.assertEqual(second["target"]["switchport_membership"]["state"], "recorded")
        self.assertIn(("target", "selected_vlan_unlisted_in_saved_field", "hold"), _marks(second))
        self.assertIn(("source", "recorded_port_status_other_than_connected", "observation"), _marks(second))
        self.assertIn("not a direct attachment", answer["statement_scope"])

    def test_connected_same_port_conflicts_hold_only_the_composition(self):
        samples = (
            ("trunk", "routed", True), ("trunk", "20", True), ("trunk", "trunk", False),
            ("access", "20", True), ("access", "routed", True), ("access", "trunk", True),
            ("access", "381", False),
        )
        for mode, reported, conflict in samples:
            with self.subTest(mode=mode, reported=reported), TemporaryDirectory(dir=self.home) as tmp:
                base = Path(tmp)
                chosen = base / "fixture"
                copytree(self.raw_source, chosen)
                device = chosen / _SOURCE
                (device / "ports.txt").write_bytes(_status_fixture(
                    ("Eth1/17", "connected", reported), ("Eth1/18", "disabled", "20"),
                ))
                if mode == "access":
                    raw = device / "switchports.txt"
                    text = raw.read_bytes()
                    self.assertIn(b"Operational Mode: trunk", text)
                    raw.write_bytes(text.replace(b"Operational Mode: trunk", b"Operational Mode: access", 1)
                                    .replace(b"Access Mode VLAN: 1 (default)", b"Access Mode VLAN: 381 (Practice)", 1))
                saved = self.save(base / "sealed local source", chosen, self.fleet_source)
                view = self.build(_row(endpoint=dict(_ENDPOINT)), source=saved)
                item, = view["rows"]
                local, endpoint = item["source"], item["source_endpoint"]
                self.assertEqual(local["port_status"]["value"]["vlan_id"], reported)
                self.assertEqual(local["switchport_membership"]["value"], {
                    "membership": "listed", "mode": mode,
                    "source_field": "trunking_vlans" if mode == "trunk" else "access_vlan",
                })
                self.assertEqual(local["port_status"]["state"], "recorded")
                self.assertEqual(local["switchport_membership"]["state"], "recorded")
                self.assertEqual(item["target"]["status"], "recorded_fields")
                self.assertEqual(endpoint["observed_candidate"]["port"], "Eth1/17")
                for ref in (local["port_status"]["receipt"], local["switchport_membership"]["receipt"],
                            *endpoint["locators"]):
                    self.assertEqual(ref["sha256"], digest((device / f"{ref['dataset']}.txt").read_bytes()))
                    self.assertEqual(ref["basis"], "current")
                    self.assertTrue(ref["raw_lines"])
                if conflict:
                    self.assertEqual((view["status"], item["status"], local["status"]),
                                     ("needs_review", "needs_review", "needs_review"))
                    self.assertEqual(local["reason"], "saved_port_vlan_fields_disagree")
                    self.assertEqual(endpoint["reason"], "source_saved_port_vlan_fields_disagree")
                    self.assertEqual(endpoint["status"], "needs_review")
                    self.assertIsNone(endpoint["local_label_kind"])
                    self.assertEqual(view["counts"]["source_learned_labels"], 0)
                    self.assertIn(("source", "saved_port_vlan_fields_disagree", "hold"), _marks(item))
                else:
                    self.assertEqual((item["status"], endpoint["status"]),
                                     ("reviewed_fields_recorded", "recorded_source_learned_label"))
                    self.assertEqual(_marks(item), set())

    def test_source_local_candidate_does_not_satisfy_a_conflicting_target(self):
        with TemporaryDirectory(dir=self.home) as tmp:
            base = Path(tmp)
            chosen = base / "fixture"
            copytree(self.raw_target, chosen)
            raw = chosen / _TARGET / "ports.txt"
            data = raw.read_bytes()
            changed = data.replace(b"connected    trunk      ", b"connected    routed     ", 1)
            self.assertEqual(len(changed), len(data))
            self.assertNotEqual(data, changed)
            raw.write_bytes(changed)
            saved = self.save(base / "sealed target", chosen, self.fleet_target)
            item, = self.build(_row(endpoint=dict(_ENDPOINT)), target=saved)["rows"]
            self.assertEqual(item["target"]["port_status"]["value"]["vlan_id"], "routed")
            self.assertEqual(item["target"]["switchport_membership"]["value"]["mode"], "trunk")
            self.assertEqual(item["target"]["reason"], "saved_port_vlan_fields_disagree")
            self.assertEqual(item["source_endpoint"]["status"], "recorded_source_learned_label")
            self.assertEqual(item["status"], "needs_review")
            self.assertEqual(_marks(item), {("target", "saved_port_vlan_fields_disagree", "hold")})

    def test_nonconnected_vlan_token_remains_a_separate_saved_observation(self):
        with TemporaryDirectory(dir=self.home) as tmp:
            base = Path(tmp)
            chosen = base / "fixture"
            copytree(self.raw_source, chosen)
            (chosen / _SOURCE / "ports.txt").write_bytes(_status_fixture(
                ("Eth1/17", "disabled", "20"), ("Eth1/18", "disabled", "20"),
            ))
            saved = self.save(base / "nonconnected printed status", chosen, self.fleet_source)
            item, = self.build(_row(), source=saved)["rows"]
            self.assertEqual(item["source"]["port_status"]["value"]["status"], "disabled")
            self.assertEqual(item["source"]["port_status"]["value"]["vlan_id"], "20")
            self.assertEqual(item["source"]["switchport_membership"]["value"]["mode"], "trunk")
            self.assertEqual(item["status"], "reviewed_fields_recorded")
            self.assertEqual(_marks(item), {("source", "recorded_port_status_other_than_connected", "observation")})

    def test_missing_port_status_is_unknown_not_a_conflicting_mode(self):
        with TemporaryDirectory(dir=self.home) as tmp:
            base = Path(tmp)
            chosen = base / "fixture"
            copytree(self.raw_source, chosen)
            (chosen / _SOURCE / "ports.txt").unlink()
            saved = self.save(base / "sealed source without port status", chosen, self.fleet_source)
            item, = self.build(_row(endpoint=dict(_ENDPOINT)), source=saved)["rows"]
            self.assertEqual(item["source"]["port_status"]["state"], "unknown")
            self.assertEqual(item["source"]["switchport_membership"]["state"], "recorded")
            self.assertEqual(item["source_endpoint"]["observed_candidate"]["port"], "Eth1/17")
            self.assertEqual(item["source_endpoint"]["reason"], "source_saved_port_fields_unqualified")
            self.assertFalse(any("fields_disagree" in mark["code"] for mark in item["review_marks"]))

    def test_disabled_print_is_warning_and_equal_declared_vlan_never_equates_scope(self):
        row = _row(source=_second_source(scope="same-labelled-scope"),
                   target=_second_target(scope="same-labelled-scope", vlan=20))
        answer = self.build(row)
        item, = answer["rows"]
        self.assertEqual((item["status"], item["source"]["port_status"]["value"]["status"]),
                         ("reviewed_fields_recorded", "disabled"))
        self.assertEqual(item["declared_relation"], {"scope_labels": "same_declared_label",
                                                     "vlan_numbers": "same_declared_vlan_number",
                                                     "equivalence": "not_established"})
        self.assertEqual(_marks(item), {("source", "recorded_port_status_other_than_connected", "observation")})

    def test_unknown_and_retained_port_facts_do_not_fill_the_named_landing(self):
        for earlier, reason in ((self.retained, "earlier_or_recovered"), (self.partial, "native_result_not_accepted")):
            with self.subTest(reason=reason):
                result, = self.build(_row(endpoint=dict(_ENDPOINT)), source=earlier)["rows"]
                self.assertEqual(result["status"], "needs_review")
                self.assertEqual(result["source"]["switchport_membership"]["reason"], reason)
                self.assertIsNone(result["source"]["switchport_membership"]["value"])
                self.assertEqual(result["target"]["status"], "recorded_fields")
                membership = result["source"]["switchport_membership"]
                if reason == "earlier_or_recovered":
                    self.assertEqual(membership["receipt"]["kind"], "native_table_receipt")
                    self.assertIsNone(membership["receipt"]["row"])
                    self.assertEqual(membership["receipt"]["raw_lines"], {})
                    self.assertEqual(membership["receipt"]["origin_snapshot"], self.source[1]["id"])
                    self.assertEqual(result["source_endpoint"]["reason"], "requires_current_saved_nexus_source")
                else:
                    self.assertEqual(result["source"]["port_status"]["state"], "recorded")
                    self.assertEqual(result["source_endpoint"]["status"], "needs_review")
                    self.assertEqual(result["source_endpoint"]["observed_candidate"]["port"], "Eth1/17")
        unknown = _row(source={**_SOURCE_PLAN, "device": "Nexus-local"})
        result, = self.build(unknown)["rows"]
        self.assertEqual(result["source"]["reason"], "exact_device_not_in_saved_snapshot")

    def test_port_alias_or_endpoint_for_another_port_is_not_substituted(self):
        mismatch = _row(source={**_SOURCE_PLAN, "switchport": "Ethernet1/18", "vlan": 20})
        result, = self.build(mismatch)["rows"]
        side = result["source"]
        self.assertEqual((side["status"], side["label_basis"], side["reason"]),
                         ("needs_review", None, "exact_local_port_labels_do_not_correspond"))
        self.assertEqual(side["port_status"]["state"], "recorded")
        self.assertEqual(side["switchport_membership"]["state"], "recorded")
        long_status = _row(source={**_SOURCE_PLAN, "port": "Ethernet1/17"})
        result, = self.build(long_status)["rows"]
        self.assertEqual(result["source"]["port_status"]["reason"], "unsupported_literal_for_profile")
        self.assertIsNone(result["source"]["label_basis"])
        elsewhere = _row(source=_second_source(vlan=381), endpoint=dict(_ENDPOINT))
        result, = self.build(elsewhere)["rows"]
        self.assertEqual(result["source_endpoint"]["observed_candidate"]["port"], "Eth1/17")
        self.assertEqual(result["source_endpoint"]["reason"], "learned_label_differs_from_declared_source_port")
        self.assertEqual(result["target"]["selection"], _TARGET_PLAN)
        wrong_scope = _row(endpoint={**_ENDPOINT, "arp_context": "different-context"})
        result, = self.build(wrong_scope)["rows"]
        self.assertEqual(result["source_endpoint"]["status"], "needs_review")
        self.assertIsNone(result["source_endpoint"]["observed_candidate"])

    def test_competing_duplicate_and_same_run_declared_mappings_are_not_confirmed(self):
        first = _row()
        duplicate = _row("CABLE-LAB-ALSO", source={**_SOURCE_PLAN, "vlan": 20},
                         target={**_TARGET_PLAN, "l2_scope": "other-scope"})
        duplicate_review = self.build(first, duplicate)
        self.assertEqual(duplicate_review["counts"]["mapping_conflicts"], 2)
        for a, b in zip(duplicate_review["rows"], reversed(duplicate_review["rows"]), strict=True):
            self.assertEqual(a["mapping"], {"status": "duplicate_declared_mapping", "conflicting_row_ids": [b["id"]]})
        one_peer = _row("CABLE-LAB-DIFFERENT", target=_second_target(vlan=20))
        another_source = _row("CABLE-LAB-OTHER-SOURCE", source=_second_source())
        clashing = self.build(first, one_peer, another_source)
        self.assertEqual(clashing["counts"]["mapping_conflicts"], 3)
        for item in clashing["rows"]:
            self.assertEqual((item["status"], item["mapping"]["status"]), ("needs_review", "competing_declared_mapping"))
            self.assertEqual(item["target"]["port_status"]["state"], "recorded")
        same_run, = self.build(_row(target=_second_source()), target=self.source)["rows"]
        self.assertEqual((same_run["status"], same_run["mapping"]["status"]),
                         ("reviewed_fields_recorded", "unique_declared_mapping"))
        same_end, = self.build(_row(target=dict(_SOURCE_PLAN)), target=self.source)["rows"]
        self.assertEqual((same_end["status"], same_end["mapping"]["status"]),
                         ("needs_review", "same_declared_endpoint"))
        reversed_one = _row("REVERSED-CABLE-LABEL", source=_second_source(), target=dict(_SOURCE_PLAN))
        reversed_rows = self.build(_row(target=_second_source()), reversed_one, target=self.source)
        self.assertTrue(all(row["mapping"]["status"] == "duplicate_declared_mapping" for row in reversed_rows["rows"]))

    def test_same_saved_id_with_two_different_manifest_pins_is_not_one_run(self):
        fixed = UUID("01020304-0506-0708-090a-0b0c0d0e0f10")
        # Two separately replayable authored inputs may be labeled with the
        # same hypothetical ID. Reconcile by exact manifest pin, not the ID.
        with patch("relaymap.engine.uuid.uuid4", return_value=fixed):
            left = self.save("scope collision original", self.raw_source, self.fleet_source)
            right = self.save("scope collision other", self.raw_target, self.fleet_target)
        self.assertEqual(left[1]["id"], right[1]["id"])
        self.assertNotEqual(left[2], right[2])
        with self.assertRaisesRegex(ValueError, "same|one saved run ID"):
            self.build(_row(), source=left, target=right)

    def test_raw_response_changed_after_verify_is_an_integrity_error_not_a_worksheet_hold(self):
        with TemporaryDirectory() as tmp:
            copy = Path(tmp) / "disposable exact source replay"
            copytree(self.source[0], copy)
            snapshot = verify(copy, expected=self.source[2])
            raw = copy / "raw" / "0-switchports.bin"
            _rewrite_saved(raw, b"10,20,381", b"10,20,382")
            with self.assertRaisesRegex(ValueError, "switchport response changed after verification"):
                self.build(_row(), source=(copy, snapshot, self.source[2]))
        self.assertEqual(self.build(_row())["status"], "reviewed_fields_recorded")

    def test_closed_plan_exact_pins_and_csv_safe_scope_tokens(self):
        normal = self.spec(self.source, self.target, [_row()])
        self.assertEqual(validate_migration_plan(normal), normal)
        self.assertEqual(decode_migration_plan(encode(normal)), normal)
        for raw in (b"", b" " * (MAX_PLAN_BYTES + 1), b'{"schema":1,"schema":1}'):
            with self.assertRaises(ValueError):
                decode_migration_plan(raw)
        for edit in (
            lambda v: v.update(schema=True), lambda v: v["rows"].clear(), lambda v: v.update(extra="unknown"),
            lambda v: v["rows"][0].update(id="=external"),
            lambda v: v["rows"][0]["source"].update(l2_scope="+formula"),
            lambda v: v["rows"][0]["target"].update(l2_scope="@formula"),
            lambda v: v["rows"][0]["target"].update(vlan=True),
            lambda v: v["rows"][0]["source"].update(port="Gi1 /2"),
            lambda v: v["rows"][0].update(source_endpoint={"address": "198.51.100.82"}),
            lambda v: v["rows"][0].update(source_endpoint={**_ENDPOINT, "arp_context": "all"}),
            lambda v: v["rows"].append(_row("cable-lab-01")),
        ):
            with self.subTest(edit=edit):
                wrong = deepcopy(normal)
                edit(wrong)
                with self.assertRaises(ValueError):
                    validate_migration_plan(wrong)
        rows = [_row(f"CABLE-{n}") for n in range(24)]
        self.assertEqual(len(validate_migration_plan({**normal, "rows": rows})["rows"]), 24)
        with self.assertRaises(ValueError):
            validate_migration_plan({**normal, "rows": [*rows, _row("CABLE-24")]})
        with patch("relaymap.migration_worksheet.explain_saved_port_status",
                   side_effect=AssertionError("must not read evidence before separate raw-pin echo")):
            for side in ("source", "target"):
                wrong = {**normal, f"{side}_snapshot_sha256": "f" * 64}
                with self.assertRaisesRegex(ValueError, f"exact verified {side} snapshot"):
                    build_migration_worksheet(self.source[0], self.source[1], self.target[0], self.target[1], wrong)


def _rewrite_saved(path, old, new):
    body = path.read_bytes()
    if old not in body:
        raise AssertionError("previous fictional VLAN token missing")
    path.write_bytes(body.replace(old, new, 1))
