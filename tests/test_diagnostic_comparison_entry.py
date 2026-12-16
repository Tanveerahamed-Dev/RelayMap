"""Two pinned captured runs and the same explicit condition denominator."""

import os
from pathlib import Path
from shutil import copytree
from stat import S_IMODE
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import digest
from tests.test_route_evidence import LAB, cli


def _pin(path):
    return digest(path.read_bytes())


def _files(path):
    return {file.relative_to(path): (_pin(file), file.stat().st_mtime_ns)
            for file in path.rglob("*") if file.is_file()}


class DiagnosticComparisonEntryTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline file reads only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("no external command")))
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.question = LAB / "diagnostic-port-comparison-request.json"
        self.conditions = LAB / "diagnostic-port-comparison-expectations.json"
        self.fixture = LAB / "port-vlan-change.json"
        self.inputs = LAB / "port-vlan-change"
        self.before = self.capture(self.inputs / "before", "Before review")
        self.after = self.capture(self.inputs / "after", "After review")

    def capture(self, source, label):
        output = self.root / label
        code, result, error = cli("import", self.fixture, source, "--out", output)
        self.assertEqual((code,result["parsed"],result["requested"]), (0,5,5), error)
        return output

    def compare(self, *, before=None, after=None, question=None, replace_pins=None, report=None, extras=()):
        before, after, question = before or self.before, after or self.after, question or self.question
        options = {
            "--before-expected": _pin(before/"snapshot.json"),
            "--after-expected": _pin(after/"snapshot.json"),
            "--expected-request": _pin(question),
            "--expected-conditions": _pin(self.conditions),
        }
        options.update(replace_pins or {})
        flags = tuple(bit for pair in options.items() for bit in pair)
        return cli("diagnostic-expectations-compare",before,after,question,self.conditions,*flags,
                   *(("--report", report) if report is not None else ()),*extras)

    def test_equal_totals_do_not_hide_different_saved_values(self):
        snapshots = (_files(self.before),_files(self.after))
        rc, answer, error = self.compare()
        self.assertEqual((rc,error,answer["status"]),(0,"","recorded_condition_comparison"))
        self.assertEqual(answer["before"]["counts"],answer["after"]["counts"])
        self.assertEqual(answer["before"]["counts"],{"total":4,"met":2,"mismatch":1,"unknown":1})
        self.assertEqual(answer["counts"]["comparisons"],
                         {"reported_value_comparison":3,"same_independent_acl_model":0,"inconclusive":1})
        self.assertEqual(answer["counts"]["relations"],
                         {"same_recorded_value":1,"different_recorded_value":2,"same_modeled_decision":0})
        self.assertEqual([(r["field"],r["before"]["actual"],r["after"]["actual"]) for r in answer["conditions"]],
                         [("port_status","connected","connected"),("vlan_membership","listed","unlisted"),
                          ("stp_state","BLK","FWD"),("forward_rib",None,None)])
        self.assertEqual([r["availability"] for r in answer["conditions"]],["known_in_both"]*3+["known_in_neither"])
        self.assertEqual(answer["conditions_file_sha256"],_pin(self.conditions))
        self.assertNotEqual(answer["conditions_file_sha256"],answer["conditions_sha256"])
        self.assertEqual((_files(self.before),_files(self.after)),snapshots)

    def test_both_pins_are_verified_before_adjudicating_selected_layers(self):
        result = self.root / "Nothing should be created.html"
        for flag, reason in (("--before-expected","snapshot digest mismatch"),("--after-expected","snapshot digest mismatch"),
                             ("--expected-request","diagnostic request digest mismatch"),
                             ("--expected-conditions","condition set digest mismatch")):
            with self.subTest(flag=flag):
                with patch("relaymap.diagnostic_conditions_entry._assemble",
                           side_effect=AssertionError("did not verify all pinned inputs first")):
                    rc,answer,error = self.compare(replace_pins={flag:"0"*64},report=result)
                self.assertEqual((rc,answer),(1,None))
                self.assertIn(reason,error)
                self.assertFalse(result.exists())
        alternate = self.root / "same selection but new question bytes.json"
        alternate.write_bytes(b" " + self.question.read_bytes())
        rc,answer,error = self.compare(question=alternate,report=result)
        self.assertEqual((rc,answer),(1,None))
        self.assertIn("does not match the pinned diagnostic request",error)
        self.assertFalse(result.exists())
        rc,answer,error = self.compare(extras=("--acl-display",LAB/"diagnostic-acl.txt",
                                               "--expected-acl",_pin(LAB/"diagnostic-acl.txt")))
        self.assertEqual((rc,answer),(1,None))
        self.assertIn("only when the request selects an ACL model",error)

    def test_serial_change_and_duplicate_run_preserve_separate_selected_facts(self):
        changed = self.root / "Different reported identity"
        copytree(self.inputs/"after",changed)
        source = changed/"lab-leaf/version.txt"
        previous = source.read_bytes()
        self.assertIn(b"SIMLAB0059",previous)
        source.write_bytes(previous.replace(b"SIMLAB0059",b"SIMLAB0061"))
        other = self.capture(changed,"Changed sealed")
        rc, answer, error = self.compare(after=other)
        self.assertEqual((rc,error),(0,""))
        self.assertEqual([row["comparison"]["reason"] for row in answer["conditions"][:3]],["serial_set_changed"]*3)
        self.assertNotIn("SIMLAB0059",repr(answer))
        self.assertNotIn("SIMLAB0061",repr(answer))
        self.assertEqual((answer["conditions"][2]["before"]["actual"],answer["conditions"][2]["after"]["actual"]),
                         ("BLK","FWD"))
        self.assertEqual(answer["counts"]["comparisons"]["inconclusive"],4)
        rc, same, error = self.compare(after=self.before)
        self.assertEqual((rc,error,same["status"],same["reason"]),(2,"","inconclusive","same_snapshot_id"))
        self.assertEqual([x["before"] for x in same["conditions"]],[x["after"] for x in same["conditions"]])

    def test_local_report_byte_replay_cannot_overwrite_or_enter_either_input(self):
        report = self.root / "Private recorded comparison.html"
        rc,output,error = self.compare(report=report)
        self.assertEqual((rc,error),(0,""))
        view = report.read_bytes()
        self.assertEqual(self.compare()[1],output)
        self.assertNotIn(b"<script",view.lower())
        self.assertNotIn(b"192.0.2.94",view)
        self.assertNotIn(b"SIMLAB0059",view)
        if os.name=="posix":
            self.assertEqual(S_IMODE(report.stat().st_mode),0o600)
        self.assertEqual(self.compare(report=report)[0],1)
        self.assertEqual(view,report.read_bytes())
        for root in (self.before,self.after):
            target = root / "nested report.html"
            self.assertEqual(self.compare(report=target)[0],1)
            self.assertFalse(target.exists())
        moved_before,moved_after=self.root/"Moved left",self.root/"Moved right"
        self.before.rename(moved_before)
        self.after.rename(moved_after)
        another = self.root / "Cold replay.html"
        self.assertEqual(self.compare(before=moved_before,after=moved_after,report=another)[1],output)
        self.assertEqual(another.read_bytes(), view)
