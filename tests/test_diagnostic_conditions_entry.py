"""Evidence-condition CLI: unknown cannot pass or erase a condition."""

from pathlib import Path
from stat import S_IMODE
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import os

from relaymap.engine import digest, encode
from relaymap.inventory import read_json
from tests.test_route_evidence import LAB, cli


class ConditionEntryTest(TestCase):
    @classmethod
    def setUpClass(cls):
        scratch=TemporaryDirectory(prefix="RelayMap diagnostic conditions")
        cls.addClassCleanup(scratch.cleanup)
        cls.root=Path(scratch.name)
        cls.saved=cls.root/"source"
        with patch("socket.socket",side_effect=AssertionError("offline only")):
            code, record, err=cli("import",LAB/"diagnostic-network.json",LAB/"diagnostic-network","--out",cls.saved)
            if (code,record["parsed"],record["requested"])!=(0,11,11):
                raise AssertionError(err)
            cls.source_pin=record["sha256"]
        cls.question=LAB/"diagnostic-request.json"
        cls.rule=LAB/"diagnostic-expectations.json"
        cls.acl=LAB/"diagnostic-acl.txt"

    def setUp(self):
        self.enterContext(patch("socket.socket",side_effect=AssertionError("offline read only")))
        self.enterContext(patch("subprocess.Popen",side_effect=AssertionError("offline read only")))
        self.tmp=Path(self.enterContext(TemporaryDirectory()))

    def query(self, *, request=None, conditions=None, expected_conditions=None, report=None, acl=True):
        request=request or self.question
        conditions=conditions or self.rule
        out=("--report",report) if report is not None else ()
        policy=("--acl-display",self.acl,"--expected-acl",digest(self.acl.read_bytes())) if acl else ()
        return cli("diagnostic-expectations",self.saved,request,conditions,"--expected",self.source_pin,
                   "--expected-request",digest(request.read_bytes()),
                   "--expected-conditions",expected_conditions or digest(conditions.read_bytes()),*policy,*out)

    def test_all_seven_declared_requirements_remain_and_token_results_differ(self):
        html=self.tmp/"safe new condition report.html"
        rc, answer, err=self.query(report=html)
        self.assertEqual((rc,err,answer["status"]),(2,"","recorded_condition_mismatch"))
        self.assertEqual(answer["counts"],{"total":7,"met":3,"mismatch":2,"unknown":2})
        self.assertEqual(answer["conditions_file_sha256"],digest(self.rule.read_bytes()))
        self.assertNotEqual(answer["conditions_file_sha256"],answer["conditions_sha256"])
        rows={x["field"]:x for x in answer["conditions"]}
        self.assertEqual((rows["return_rib"]["state"],rows["return_rib"]["actual"]),("unknown",None))
        self.assertEqual((rows["stp_state"]["state"],rows["stp_state"]["actual"]),("mismatch","BLK"))
        self.assertEqual((rows["acl_decision"]["basis"],rows["acl_decision"]["actual"]),("modeled_only","deny"))
        self.assertEqual((rows["vlan_membership"]["basis"],rows["vlan_membership"]["actual"]),("projection","listed"))
        self.assertIn("independent_acl_definition",repr(rows["acl_decision"]))
        found=html.read_text(encoding="utf-8")
        for token in ("3 recorded matches","2 recorded differences","2 need evidence","Independent ACL model only",
                      "Recorded evidence conditions","This is not network readiness","<caption>Fixed reviewed conditions"):
            self.assertIn(token,found)
        self.assertNotIn("<script",found)
        if os.name=="posix":
            self.assertEqual(S_IMODE(html.stat().st_mode),0o600)
        before=html.read_bytes()
        self.assertEqual(self.query()[1],answer)
        self.assertEqual(self.query(report=html)[0],1)
        self.assertEqual(html.read_bytes(),before)

    def test_a_separate_pin_and_exact_diagnostic_request_are_both_required(self):
        report=self.tmp/"not created.html"
        rc,out,err=self.query(expected_conditions="0"*64,report=report)
        self.assertEqual((rc,out),(1,None))
        self.assertIn("condition set digest mismatch",err)
        self.assertFalse(report.exists())
        changed=self.tmp/"same query text re-encoded.json"
        changed.write_bytes(encode(read_json(self.question)))
        rc,out,err=self.query(request=changed,report=report)
        self.assertEqual((rc,out),(1,None))
        self.assertIn("does not match the pinned diagnostic request",err)
        self.assertFalse(report.exists())

    def test_nonempty_known_subset_met_is_only_a_saved_result(self):
        user=read_json(self.rule)
        user["conditions"]=[
            {"id":"a","field":"forward_rib","expected":"recorded"},
            {"id":"b","field":"stp_state","expected":"BLK"},
            {"id":"c","field":"acl_decision","expected":"deny"},
        ]
        path=self.tmp/"only reviewed conditions.json";path.write_bytes(encode(user))
        rc, answer, err=self.query(conditions=path)
        self.assertEqual((rc,err,answer["status"]),(0,"","recorded_conditions_met"))
        self.assertEqual(answer["counts"],{"total":3,"met":3,"mismatch":0,"unknown":0})
        original=read_json(self.question)
        original.pop("acl")
        question=self.tmp/"nothing modeled.json";question.write_bytes(encode(original))
        user["diagnostic_request_sha256"]=digest(question.read_bytes())
        path.write_bytes(encode(user))
        rc, held, _=self.query(request=question,conditions=path,acl=False)
        self.assertEqual((rc,held["status"]),(2,"insufficient_recorded_evidence"))
        self.assertEqual(held["counts"],{"total":3,"met":2,"mismatch":0,"unknown":1})
        self.assertIsNone(held["conditions"][-1]["actual"])
