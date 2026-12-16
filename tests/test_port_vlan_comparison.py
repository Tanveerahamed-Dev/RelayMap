"""Port/VLAN before/after replay on archived TEST-NET teaching fixtures only."""

from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap import collection_scope, site_jobs
from relaymap.engine import Files, digest, encode, recover, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.port_vlan_comparison import compare_saved_port_vlan
from relaymap.port_vlan_review import explain_saved_port_vlan
from relaymap.workspace import build_apic_demo


_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
_SWITCHING = _EXAMPLES / "switching"
_PER_VLAN = _SWITCHING / "per-vlan"
_LEAF = "leaf-02"
_QUERY = {"device": _LEAF, "port": "Eth1/2", "switchport": "Ethernet1/2", "vlan": 10, "dataset": "stp.10"}
_CHILDREN = ("port_status_evidence", "switchport_evidence", "stp_evidence")
_SERIAL = b"SIMVLAN0002"


def _record(snapshot, device):
    return next(record for record in snapshot["devices"] if record["name"] == device)


def _result(snapshot, device, dataset):
    return next(table for table in _record(snapshot, device)["results"] if table["dataset"] == dataset)


def _write_variant(path, old, new):
    body = path.read_bytes()
    if old not in body:
        raise AssertionError("exact teaching-fixture token not found")
    path.write_bytes(body.replace(old, new, 1))


class PortVlanComparisonTests(TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        selected = read_json(_PER_VLAN / "inventory.json")
        leaf = next(device for device in selected["devices"] if device["name"] == _LEAF)
        leaf["datasets"].insert(0, "version")
        cls.fleet = inventory(selected)
        core, leaf_device = selected["devices"]

        def response_variant(label):
            source = cls.root / label
            copytree(_PER_VLAN / "responses", source)
            body = (_EXAMPLES / "lab/before/core-01/version.txt").read_bytes()
            (source / _LEAF / "version.txt").write_bytes(
                body.replace(b"SIMCORE0001", _SERIAL).replace(b"Device name: core-01", b"Device name: leaf-02")
            )
            return source

        def capture(label, source, fleet=cls.fleet, **kwargs):
            folder = cls.root / label
            run(fleet, Files(source), folder, **kwargs)
            return folder, verify(folder, expected=digest((folder / "snapshot.json").read_bytes()))

        src_before = response_variant("initial-raw")
        src_after = response_variant("second-raw")
        path = src_after / _LEAF / "stp.10.txt"
        _write_variant(path, b"177 (Ethernet1/1)", b"178 (Ethernet1/2)")
        _write_variant(path, b"Eth1/1           Root FWD", b"Eth1/1           Altn BLK")
        _write_variant(path, b"Eth1/2           Altn BLK", b"Eth1/2           Root FWD")
        portfile = src_after / _LEAF / "switchports.txt"
        lines = portfile.read_bytes()
        first, selected_port = lines.split(b"Name: Ethernet1/2\n", 1)
        portfile.write_bytes(first + b"Name: Ethernet1/2\n" + selected_port.replace(b"1,10,20", b"1,20", 1))

        no_serial = response_variant("no-serial-raw")
        _write_variant(no_serial / _LEAF / "version.txt", _SERIAL, b"UNKNOWN")
        another_serial = response_variant("other-serial-raw")
        _write_variant(another_serial / _LEAF / "version.txt", _SERIAL, b"SIMVLAN0022")
        wrong_root = response_variant("contradictory-root-raw")
        _write_variant(wrong_root / _LEAF / "stp.10.txt", b"177 (Ethernet1/1)", b"178 (Ethernet1/2)")
        absent_stp = response_variant("missing-stp-raw")
        (absent_stp / _LEAF / "stp.10.txt").unlink()

        # A separately saved genuine toolkit source uses an IOS static dataset
        # accepted by that existing format. No emulation of any live session.
        ios = inventory({"devices": [{"name": "core-01", "host": "192.0.2.1", "platform": "cisco_ios",
                                      "datasets": ["version", "ports", "switchports", "stp"]}]})
        files = cls.root / "ios-file-source" / "core-01"
        files.mkdir(parents=True)
        kit = cls.root / "ios-toolkit-source" / "core-01"
        kit.mkdir(parents=True)
        commands = []
        for key, cmd in ios[0].commands.items():
            body = ((_EXAMPLES / "lab/before/floor-01/version.txt") if key == "version"
                    else (_SWITCHING / "responses/core-01" / (key + ".txt"))).read_bytes()
            if key == "version":
                body = body.replace(b"floor-01 uptime", b"core-01 uptime")
            (files / (key + ".txt")).write_bytes(body)
            leafname = cmd.translate(str.maketrans(" |/", "___", "^")) + ".txt"
            (kit / leafname).write_bytes(body)
            commands.append({"command": cmd, "file": leafname, "path": "historical/" + leafname,
                             "bytes": len(body), "sha256": digest(body),
                             "collected_at": "2025-09-01T00:00:01Z", "has_output": True})
        (kit / "device_info.json").write_bytes(encode({
            "hostname": "core-01", "platform": "ios", "output_dir": "fixture",
            "collection_started": "2025-09-01T00:00:00Z", "collection_finished": "2025-09-01T00:00:02Z",
            "command_count": len(commands),
        }))
        (kit / "command_index.json").write_bytes(encode({"commands": commands}))

        excluded = collection_scope.prepare(cls.fleet, {"rules": [
            {"name": "teaching-exclusion", "devices": [_LEAF], "omit_device": True}
        ]})
        with patch("socket.socket", side_effect=AssertionError("saved evidence only")), patch(
            "subprocess.Popen", side_effect=AssertionError("saved evidence only")
        ):
            cls.before = capture("original sealed", src_before)
            cls.after = capture("changed sealed", src_after)
            cls.same_values = capture("same reply bytes sealed separately", src_before)
            cls.missing_identity = capture("unconfirmed serial sealed", no_serial)
            cls.replacement = capture("different serial sealed", another_serial)
            cls.bad_stp = capture("native accepted conflicting STP sealed", wrong_root)
            cls.missing_stp = capture("no stp.10 source sealed", absent_stp)
            cls.retained = capture("retained selected refresh", src_after, refresh=cls.before[0], selected=[core["name"]])
            cls.excluded = capture("device omitted from saved scope", src_after, fleet=excluded)
            cls.changed_host = capture("changed local binding", src_after, fleet=inventory({"devices": [
                core, {**leaf_device, "host": "192.0.2.22", "seed": True},
            ]}))
            cls.changed_account = capture("changed account", src_after, fleet=inventory({"devices": [
                core, {**leaf_device, "account": "local-replacement-reader"},
            ]}))
            cls.site_old, cls.site_next, cls.site_other = (
                capture(label, source, site_job=site_jobs.issue(site, pin * 32, "files", cls.fleet))
                for label, source, site, pin in (("site bound before", src_before, "Lab-A", "1"),
                                                ("site bound after", src_after, "Lab-A", "2"),
                                                ("changed site after", src_after, "Lab-B", "3"))
            )

            class Interrupted(Files):
                def collect(self, device, limit, stop):
                    for result in super().collect(device, limit, stop):
                        if device.name == "core-01" and result[0] == "ports":
                            raise RuntimeError("fictional interruption")
                        yield result

            # Leaf completes first; recovery and continuation should preserve
            # its receipts without promoting those bytes to new observations.
            interrupted_fleet = inventory({"devices": [{**leaf_device, "seed": True}, core]})
            interrupted = cls.root / "interrupted-before-sealing"
            try:
                run(interrupted_fleet, Interrupted(src_before), interrupted, workers=1)
            except RuntimeError as exc:
                if str(exc) != "fictional interruption":
                    raise
            else:
                raise AssertionError("offline fixture should interrupt")
            recovered = cls.root / "recovered after interruption"
            recover(interrupted, recovered)
            cls.recovered = recovered, verify(recovered)
            cls.continued = capture("continued with previous leaf", src_after, fleet=interrupted_fleet, resume=recovered)

            cls.ios_files = capture("IOS local files", files.parent, fleet=ios)
            toolkit = cls.root / "IOS local toolkit"
            run(ios, Files(kit.parent, toolkit=True), toolkit)
            cls.ios_toolkit = toolkit, verify(toolkit)

            controller = cls.root / "offline fictional controller"
            build_apic_demo(controller)
            cls.controller = controller, verify(controller)

    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("saved evidence only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("saved evidence only")))

    def compare(self, before=None, after=None, **selection):
        return compare_saved_port_vlan(*(before or self.before), *(after or self.after), **{**_QUERY, **selection})

    def test_exact_current_receipts_and_three_separate_observation_changes(self):
        answer = self.compare()
        self.assertEqual(answer["status"], "recorded_field_comparison")
        self.assertIsNone(answer["reason"])
        self.assertEqual(answer["evidence_gaps"], [])
        self.assertEqual(answer["continuity"]["status"], "reported_identity_matches")
        self.assertNotIn(_SERIAL.decode(), repr(answer))
        self.assertEqual(answer["changed_fields"], ["vlan_membership", "stp_role", "stp_state"])
        fields = {row["field"]: row for row in answer["fields"]}
        for field, expected in (("port_status", ("connected", "connected")),
                                ("port_status_vlan_field", ("trunk", "trunk")),
                                ("mode", ("trunk", "trunk")),
                                ("vlan_membership", ("listed", "unlisted")),
                                ("stp_role", ("Altn", "Root")), ("stp_state", ("BLK", "FWD"))):
            with self.subTest(field=field):
                self.assertEqual((fields[field]["before"], fields[field]["after"]), expected)
                self.assertEqual(fields[field]["relation"], "different_recorded_value" if expected[0] != expected[1]
                                 else "same_recorded_value")
                self.assertEqual(fields[field]["basis"], "selected_vlan_membership_projection"
                                 if field == "vlan_membership" else "printed_token")
        self.assertIn("not established collection order", answer["statement_scope"])
        self.assertIn("does not establish a cause", answer["statement_scope"])
        for side, (root, snapshot) in (("before", self.before), ("after", self.after)):
            expected = explain_saved_port_vlan(root, snapshot, "leaf-02", "Eth1/2", "Ethernet1/2", 10, dataset="stp.10")
            self.assertEqual(answer[side], expected)
            for child, dataset in zip(_CHILDREN, ("ports", "switchports", "stp.10"), strict=True):
                view = answer[side][child]
                saved = _result(snapshot, _LEAF, dataset)
                self.assertEqual((view["origin_snapshot"], view["basis"]), (snapshot["id"], "current"))
                self.assertEqual((view["receipt"]["dataset"], view["receipt"]["sha256"]), (dataset, saved["sha256"]))
                self.assertEqual(view["raw_audit"]["witness"]["line_number"],
                                 {"ports": 5, "switchports": 9, "stp.10": 12}[dataset])
            version, = answer["continuity"][f"{side}_receipts"]
            self.assertEqual((version["dataset"], version["origin_snapshot"], version["sha256"]),
                             ("version", snapshot["id"], _result(snapshot, _LEAF, "version")["sha256"]))

    def test_reversal_and_separate_identical_runs_do_not_imply_elapsed_time(self):
        forward = self.compare()
        backward = self.compare(self.after, self.before)
        self.assertEqual(backward["changed_fields"], forward["changed_fields"])
        self.assertEqual(
            [(row["field"], row["after"], row["before"]) for row in backward["fields"]],
            [(row["field"], row["before"], row["after"]) for row in forward["fields"]],
        )
        same = self.compare(after=self.same_values)
        self.assertEqual(same["status"], "recorded_field_comparison")
        self.assertNotEqual(same["before"]["snapshot"], same["after"]["snapshot"])
        self.assertEqual(same["changed_fields"], [])
        same_id = self.compare(after=self.before)
        self.assertEqual((same_id["status"], same_id["reason"], same_id["fields"]),
                         ("inconclusive", "same_snapshot_id", []))
        self.assertEqual(same_id["before"], same_id["after"])

    def test_identical_port_tokens_without_known_continuity_not_compared(self):
        for stored, status, reason in (
            (self.missing_identity, "unconfirmed", "current_serial_identity_missing"),
            (self.replacement, "conflict", "serial_set_changed"),
            (self.changed_host, "conflict", "device_binding_changed"),
            (self.changed_account, "conflict", "account_assignment_changed"),
        ):
            with self.subTest(reason=reason):
                answer = self.compare(after=stored)
                self.assertEqual((answer["status"], answer["reason"], answer["fields"], answer["changed_fields"]),
                                 ("inconclusive", reason, [], []))
                self.assertEqual(answer["continuity"]["status"], status)
                self.assertEqual({answer[s]["status"] for s in ("before", "after")}, {"recorded_local_port_vlan_fields"})
                self.assertTrue(all(item["after"]["basis"] == "current" for item in answer["availability"]))

    def test_saved_omission_controller_and_scope_never_substitute(self):
        answer = self.compare(after=self.excluded)
        self.assertEqual((answer["status"], answer["reason"]), ("inconclusive", "device_not_present_in_both_runs"))
        self.assertEqual(answer["after"]["reason"], "exact_device_not_in_saved_snapshot")
        self.assertIsNone(answer["after"]["printed_fields"])
        self.assertTrue(all(item["after"]["status"] == "not_evaluated" for item in answer["availability"]))
        answer = self.compare(after=self.controller)
        self.assertEqual((answer["status"], answer["reason"]), ("inconclusive", "requires_direct_schema3_both_runs"))
        for options in ({"dataset": "stp.20"}, {"dataset": "stp.010"}, {"port": ""}, {"vlan": True}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.compare(**options)
        wrong_label = self.compare(switchport="Ethernet1/1")
        self.assertEqual(wrong_label["reason"], "exact_local_port_labels_do_not_correspond")
        self.assertTrue(all(wrong_label[side]["stp_evidence"] is None for side in ("before", "after")))
        wrong_name_case = self.compare(device="Leaf-02")
        self.assertEqual(wrong_name_case["reason"], "device_not_present_in_both_runs")
        vlan20 = self.compare(vlan=20, dataset="stp.20")
        self.assertEqual((vlan20["status"], vlan20["changed_fields"]), ("recorded_field_comparison", []))
        self.assertTrue(all(vlan20[side]["stp_evidence"]["receipt"]["dataset"] == "stp.20"
                            for side in ("before", "after")))

    def test_held_native_stp_and_missing_dataset_keep_other_independent_rows(self):
        for stored, reason in ((self.bad_stp, "root_port_mismatch"), (self.missing_stp, "native_result_not_accepted")):
            with self.subTest(reason=reason):
                answer = self.compare(after=stored)
                self.assertEqual((answer["status"], answer["reason"], answer["fields"]),
                                 ("inconclusive", "not_all_selected_saved_fields_qualified", []))
                self.assertEqual(answer["continuity"]["status"], "reported_identity_matches")
                self.assertEqual(answer["before"]["printed_fields"]["stp_state"], "BLK")
                self.assertIsNone(answer["after"]["printed_fields"])
                self.assertEqual(answer["after"]["stp_evidence"]["receipt"]["dataset"], "stp.10")
                self.assertEqual(answer["after"]["stp_evidence"]["reason"], reason)
                for name in ("port_status_evidence", "switchport_evidence"):
                    self.assertEqual(answer["after"][name]["basis"], "current")
                    self.assertIsNotNone(answer["after"][name]["raw_audit"]["witness"])
                stp_side = next(row for row in answer["availability"] if row["source"] == "stp_evidence")
                self.assertEqual((stp_side["before"]["status"], stp_side["after"]["reason"]),
                                 ("recorded_stp_port_fields", reason))

    def test_retained_recovered_and_continued_provenance_never_qualify_as_after(self):
        for stored, basis in ((self.retained, "retained"), (self.recovered, "recovery"), (self.continued, "continued")):
            with self.subTest(basis=basis):
                answer = self.compare(after=stored)
                self.assertEqual((answer["status"], answer["reason"], answer["fields"]),
                                 ("inconclusive", "earlier_or_recovered_identity", []))
                self.assertEqual(answer["after"]["basis"], basis)
                self.assertIsNone(answer["after"]["printed_fields"])
                self.assertEqual(answer["after"]["stp_evidence"]["reason"], "earlier_or_recovered")
                self.assertIsNone(answer["after"]["stp_evidence"]["raw_audit"])
                self.assertEqual(answer["before"]["basis"], "current")

    def test_exact_site_and_acquisition_method_boundaries(self):
        positive = self.compare(self.site_old, self.site_next)
        self.assertEqual(positive["status"], "recorded_field_comparison")
        for sooner, later in ((self.site_old, self.site_other), (self.before, self.site_other)):
            with self.subTest(snapshot=sooner[1]["id"]):
                answer = self.compare(sooner, later)
                self.assertEqual((answer["status"], answer["reason"], answer["fields"]),
                                 ("inconclusive", "site_assignment_changed_or_unpaired", []))
                self.assertNotIn("Lab-A", repr(answer))
        method = self.compare(self.ios_files, self.ios_toolkit, device="core-01", port="Gi1/0/1",
                              switchport="Gi1/0/1", dataset="stp")
        self.assertEqual((method["status"], method["reason"], method["fields"]),
                         ("inconclusive", "acquisition_method_changed_or_unpaired", []))
        for side, origin in (("before", "files"), ("after", "toolkit")):
            self.assertEqual((method[side]["basis"], method[side]["snapshot_source"],
                              method[side]["printed_fields"]["stp_state"]), ("current", origin, "FWD"))

    def test_saved_response_modified_after_verify_refuses_without_mutating_original(self):
        with TemporaryDirectory() as tmp:
            copied = Path(tmp) / "disposable verification test"
            copytree(self.after[0], copied)
            snapshot = verify(copied)
            ordinal = snapshot["devices"].index(_record(snapshot, _LEAF))
            name = f"{ordinal}-stp.10.bin"
            (copied / "raw" / name).write_bytes(b"changed offline source")
            with self.assertRaisesRegex(ValueError, "saved display changed after verification"):
                self.compare(after=(copied, snapshot))
        self.assertEqual(self.compare()["status"], "recorded_field_comparison")
