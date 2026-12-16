"""An exact local saved review can be reopened as a selected topology receipt view."""

import os
from pathlib import Path
from stat import S_IMODE
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import digest
from tests.test_route_evidence import LAB, cli


def _snapshot(root):
    return {f.relative_to(root): (digest(f.read_bytes()),f.stat().st_mtime_ns)
            for f in root.rglob("*") if f.is_file()}


class SavedTopologyEntryTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=Path(cls.enterClassContext(TemporaryDirectory(prefix="RelayMap projected saved topology ")))
        cls.enterClassContext(patch("socket.socket",side_effect=AssertionError("offline-only fixture")))
        cls.enterClassContext(patch("subprocess.Popen",side_effect=AssertionError("no external command")))
        cls.source=cls.root/"Original Snapshot"
        cls.review=cls.root/"Original Review"
        cls.older=cls.root/"Selectively Refreshed"
        cls.older_review=cls.root/"Selective Review"
        files=(LAB/"topology-inventory.json",LAB/"topology-captures")
        rc, result, error=cli("import",*files,"--out",cls.source)
        if (rc,result["requested"],result["parsed"])!=(2,7,6):
            raise AssertionError(error)
        cls.pin=result["sha256"]
        rc, result, error=cli("evidence-review","create",cls.source,LAB/"topology-review.json",
                             "--out",cls.review,"--expected",cls.pin)
        if rc!=2 or result["counts"]!={"recorded":5,"needs_review":2}:
            raise AssertionError(error)
        cls.review_pin=result["review_sha256"]
        rc, result, error=cli("import",*files,"--refresh-from",cls.source,"--parent-sha256",cls.pin,
                             "--select","core-01","--select","floor-01","--out",cls.older)
        if rc!=2:
            raise AssertionError(error)
        cls.older_pin=result["sha256"]
        rc, result, error=cli("evidence-review","create",cls.older,LAB/"topology-review.json",
                             "--out",cls.older_review,"--expected",cls.older_pin,
                             "--before",cls.source,"--before-expected",cls.pin)
        if rc!=2:
            raise AssertionError(error)
        cls.older_review_pin=result["review_sha256"]

    def setUp(self):
        self.new=Path(self.enterContext(TemporaryDirectory()))

    def query(self, review=None, run=None, *, pin=None, review_pin=None, prior=None, prior_pin=None, report=None):
        args=(("--before",prior) if prior is not None else ())+(("--before-expected",prior_pin) if prior_pin is not None else ())
        return cli("evidence-topology",review or self.review,run or self.source,"--expected",pin or self.pin,
                   "--expected-review",review_pin or self.review_pin,*args,*(("--report",report) if report else ()))

    def test_exact_captured_lldp_and_cdp_records_draw_only_two_selected_edges(self):
        rc,v,err=self.query()
        self.assertEqual((rc,err,v["status"]),(0,"","drawable_selected_edges"))
        self.assertEqual(v["counts"],{"questions":7,"topology_questions":6,"drawable":3,"evidence_only":1,
                                     "needs_review":2,"not_selected":1,"nodes":4,"drawable_edges":2,"conflicting_ports":0})
        by_id={q["id"]:q for q in v["selected_questions"]}
        first=by_id["selected-lldp"]
        self.assertEqual(first["edge_id"],by_id["reversed-selection"]["edge_id"])
        self.assertEqual([(w["raw_lines"]["local_line"],w["raw_lines"]["remote_line"]) for w in first["locators"]],
                         [(2,4),(19,18)])
        cdp=by_id["selected-ios-cdp"]
        self.assertEqual([w["raw_lines"]["management_line"] for w in cdp["locators"]],[13,13])
        self.assertNotEqual(first["edge_id"],cdp["edge_id"])
        self.assertEqual(by_id["two-hops-held"]["selected_hop_count"],2)
        self.assertIsNone(by_id["one-sided-note"]["edge_id"])
        self.assertEqual(by_id["one-sided-note"]["locators"][0]["raw_lines"],{})
        self.assertEqual(by_id["not-a-topology-question"]["status"],"not_selected")
        self.assertEqual(by_id["same-pair-legacy-note"]["status"],"evidence_only")
        self.assertEqual((v["review_sha256"],v["run"]["sha256"]),(self.review_pin,self.pin))

    def test_earlier_origins_and_missing_baseline_cannot_draw(self):
        rc,v,error=self.query(self.older_review,self.older,pin=self.older_pin,review_pin=self.older_review_pin,
                              prior=self.source,prior_pin=self.pin)
        self.assertEqual((rc,error,v["status"]),(2,"","no_drawable_selected_edges"))
        self.assertEqual(v["drawable_edges"],[])
        self.assertEqual(v["counts"]["questions"],7)
        self.assertIn("link_origin_retained",v["selected_questions"][0]["evidence_gaps"])
        self.assertEqual(v["baseline"]["sha256"],self.pin)
        self.assertEqual(self.query(self.older_review,self.older,pin=self.older_pin,review_pin=self.older_review_pin)[0],1)
        self.assertEqual(self.query(self.older_review,self.older,pin=self.older_pin,review_pin=self.older_review_pin,
                                    prior=self.source,prior_pin="0"*64)[0],1)

    def test_pin_before_view_wrong_report_no_file_and_moved_replay(self):
        blocked=self.new/"Refused.html"
        for options in ({"pin":"0"*64},{"review_pin":"0"*64},{"prior":self.source}):
            rc,result,error=self.query(report=blocked,**options)
            self.assertEqual((rc,result),(1,None),error)
            self.assertFalse(blocked.exists())
        original=(_snapshot(self.source),_snapshot(self.review))
        report=self.new/"Local review view.html"
        rc,result,error=self.query(report=report)
        self.assertEqual((rc,error),(0,""))
        text=report.read_bytes()
        self.assertNotIn(b"<script",text.lower())
        if os.name=="posix":
            self.assertEqual(S_IMODE(report.stat().st_mode),0o600)
        self.assertEqual(self.query(report=report)[0],1)
        for folder in (self.source,self.review):
            target=folder/"not allowed here.html"
            self.assertEqual(self.query(report=target)[0],1)
            self.assertFalse(target.exists())
        self.assertEqual((_snapshot(self.source),_snapshot(self.review)),original)
        from shutil import copytree
        fresh_source,fresh_review=self.new/"Whole moved run",self.new/"Whole moved review"
        copytree(self.source,fresh_source)
        copytree(self.review,fresh_review)
        rebuilt=self.new/"Fresh local report.html"
        self.assertEqual(self.query(fresh_review,fresh_source,report=rebuilt)[1],result)
        self.assertEqual(rebuilt.read_bytes(),text)
