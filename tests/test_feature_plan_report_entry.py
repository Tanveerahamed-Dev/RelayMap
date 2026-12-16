"""Trace actual saved scope gates, not a live acquisition or vendor implementation."""

import os
from pathlib import Path
from stat import S_IMODE
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import digest
from tests.test_route_evidence import LAB, cli


class PinnedFeaturePlanReportEntryTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=Path(cls.enterClassContext(TemporaryDirectory(prefix="Reviewed local feature planning ")))
        cls.enterClassContext(patch("socket.socket",side_effect=AssertionError("offline replies only")))
        cls.enterClassContext(patch("subprocess.Popen",side_effect=AssertionError("no command execution")))
        cls.snapshot=cls.root/"Saved named table decisions"
        cls.source=LAB/"why-plan-scope-inputs"
        rc,sealed,error=cli("import",LAB/"why-plan-scopes.json",cls.source,"--out",cls.snapshot)
        if (rc,sealed["requested"],sealed["parsed"])!=(2,8,5):
            raise AssertionError(error)
        cls.pin=sealed["sha256"]

    def setUp(self):
        self.output=Path(self.enterContext(TemporaryDirectory()))

    def explain(self,name,*,report=None,pin=True):
        flags=("--expected",self.pin if pin is True else pin) if pin else ()
        return cli("why-plan",self.snapshot,"edge-01","ipv4-rib","--vrf",name,*flags,
                   *(("--report",report) if report is not None else ()))

    def test_same_files_gate_distinct_named_inputs_and_private_renderer_keeps_wire(self):
        for scope,expected_state,expected_reason in (
            ("BLUE",("accepted","accepted"),(None,None)),
            ("RED",("accepted","withheld"),(None,"bgp_route_limit")),
            ("AMBER",("withheld","not_evaluated"),("vrf_not_observed","named_vrf_prerequisite_withheld")),
            ("NEW",(),()),
        ):
            with self.subTest(scope=scope):
                expected=0 if scope=="BLUE" else 2
                page=self.output/(scope+".html")
                rc,v,error=self.explain(scope,report=page)
                self.assertEqual((rc,error),(expected,""))
                self.assertEqual(self.explain(scope),(rc,v,error))
                self.assertNotIn("snapshot_sha256",v)
                self.assertEqual([g["kind"] for g in v["dependencies"]],
                                 ["named_vrf","route_count"] if expected_state else [])
                self.assertEqual(tuple(g["state"] for g in v["dependencies"]),expected_state)
                self.assertEqual(tuple(g.get("reason") for g in v["dependencies"]),expected_reason)
                rows={r["dataset"]:r for r in v["tables"]}
                reply=rows["routes."+scope]
                actual_bytes=page.read_bytes()
                self.assertIn(self.pin.encode(),actual_bytes)
                self.assertNotIn(b"<script",actual_bytes.lower())
                self.assertNotIn(str(self.snapshot).encode(),actual_bytes)
                if scope=="BLUE":
                    expected_sha=digest((self.source/"edge-01/routes.BLUE.txt").read_bytes())
                    self.assertEqual(digest((self.snapshot/"raw/0-routes.BLUE.bin").read_bytes()),expected_sha)
                    self.assertEqual(reply["receipt"]["sha256"],expected_sha)
                    self.assertIn(expected_sha.encode(),actual_bytes)
                elif scope=="NEW":
                    self.assertEqual((reply["plan"],reply["planned_command"],reply["receipt"]),("not_planned",None,None))
                else:
                    self.assertEqual((reply["coverage"],reply["receipt"]["sha256"]),("skipped",None))
                    self.assertFalse((self.snapshot/f"raw/0-routes.{scope}.bin").exists())
                if os.name=="posix":
                    self.assertEqual(S_IMODE(page.stat().st_mode),0o600)

    def test_no_report_on_bad_pin_or_inside_saved_origin_and_exclusive_replay(self):
        refused=self.output/"Refused plan.html"
        for pin in (None,"0"*64):
            rc,value,error=self.explain("BLUE",report=refused,pin=pin)
            self.assertEqual((rc,value),(1,None),error)
            self.assertFalse(refused.exists())
        raw_before={f.relative_to(self.snapshot):digest(f.read_bytes())
                    for f in self.snapshot.rglob("*") if f.is_file()}
        inside=self.snapshot/"No plan report here.html"
        self.assertEqual(self.explain("BLUE",report=inside)[0],1)
        self.assertFalse(inside.exists())
        safe=self.output/"New local report.html"
        self.assertEqual(self.explain("BLUE",report=safe)[0],0)
        content=safe.read_bytes()
        self.assertEqual(self.explain("BLUE",report=safe)[0],1)
        self.assertEqual(safe.read_bytes(),content)
        self.assertEqual({f.relative_to(self.snapshot):digest(f.read_bytes())
                          for f in self.snapshot.rglob("*") if f.is_file()},raw_before)
