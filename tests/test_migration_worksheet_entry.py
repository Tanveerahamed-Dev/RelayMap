"""Exact role anchors, safe values-only migration export, no cutover implication."""

import csv
import re
from pathlib import Path
from shutil import copytree
from stat import S_IMODE
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import os

from relaymap.engine import digest, encode
from relaymap.inventory import read_json
from relaymap.migration_worksheet_csv import _cell
from tests.test_route_evidence import LAB, cli
from copy import deepcopy


def _sha(path):
    return digest(path.read_bytes())


def _snapshot(path):
    return {f.relative_to(path): (_sha(f),f.stat().st_mtime_ns) for f in path.rglob("*") if f.is_file()}


class MigrationWorksheetEntryTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home=Path(cls.enterClassContext(TemporaryDirectory(prefix="RelayMap migration worksheet example ")))
        cls.enterClassContext(patch("socket.socket",side_effect=AssertionError("offline only")))
        cls.enterClassContext(patch("subprocess.Popen",side_effect=AssertionError("no external command")))
        cls.source=cls.home/"Designated saved Nexus source"
        cls.target=cls.home/"Designated saved IOS target"
        hashes=[]
        for role, root, captured, wanted in (
            ("source",cls.source,LAB/"migration-source",4),
            ("target",cls.target,LAB.parent/"switching/responses",2),
        ):
            rc,result,error=cli("import",LAB/f"migration-{role}.json",captured,"--out",root)
            if (rc,result["requested"],result["parsed"]) != (0,wanted,wanted):
                raise AssertionError(error)
            hashes.append(result["sha256"])
        cls.source_pin,cls.target_pin=hashes
        cls.spec=read_json(LAB/"migration-plan-template.json")
        cls.spec["source_snapshot_sha256"], cls.spec["target_snapshot_sha256"]=hashes
        cls.plan=cls.home/"Exact reviewed synthetic plan.json"
        cls.plan.write_bytes(encode(cls.spec))
        cls.plan_pin=_sha(cls.plan)

    def setUp(self):
        self.new=Path(self.enterContext(TemporaryDirectory()))

    def inspect(self, source=None, target=None, plan=None, *, plan_pin=None, source_pin=None, target_pin=None,
                csv_path=None, page=None):
        args=(("--csv",csv_path) if csv_path is not None else ())+(("--report",page) if page is not None else ())
        return cli("migration-worksheet",source or self.source,target or self.target,plan or self.plan,
                   "--source-expected",source_pin or self.source_pin,"--target-expected",target_pin or self.target_pin,
                   "--expected-plan",plan_pin or self.plan_pin,*args)

    def test_real_matched_and_held_rows_survive_safe_values_only_csv(self):
        out=self.new/"Exact worksheet.csv"
        rc,x,error=self.inspect(csv_path=out)
        self.assertEqual((rc,error,x["status"]),(2,"","needs_review"))
        self.assertEqual((x["counts"]["reviewed_fields_recorded"],x["counts"]["needs_review"]),(1,1))
        self.assertEqual((x["source"]["sha256"],x["target"]["sha256"],x["plan_file_sha256"]),
                         (self.source_pin,self.target_pin,self.plan_pin))
        self.assertEqual([item["id"] for item in x["rows"]],["CABLE-LAB-01","CABLE-LAB-02"])
        first,second=x["rows"]
        self.assertEqual(first["source_endpoint"]["local_label_kind"],"selected_trunk_local_learned_label")
        self.assertEqual(first["declared_relation"]["equivalence"],"not_established")
        self.assertEqual(second["target"]["switchport_membership"]["state"],"recorded")
        self.assertEqual(second["target"]["switchport_membership"]["value"]["membership"],"unlisted")
        self.assertEqual(second["status"],"needs_review")
        proof=out.read_bytes()
        self.assertTrue(proof.startswith(b"\xef\xbb\xbf"))
        with out.open(encoding="utf-8-sig",newline="") as opened:
            rows=list(csv.DictReader(opened))
        self.assertEqual(len(rows),2)
        for role in ("Source","Target"):
            self.assertEqual(rows[0][role+" selected VLAN in saved field"],"listed")
        self.assertEqual(rows[1]["Target selected VLAN in saved field"],"unlisted")
        self.assertEqual(rows[0]["Source learned label meaning"],
                         "Source-local learned trunk label only; not a physical endpoint or cable landing")
        self.assertEqual(rows[0]["Source ARP context observed"],"default")
        self.assertIn("native row 1",rows[0]["Source VLAN field receipt"])
        self.assertIn("physical name line 1",rows[0]["Source VLAN field receipt"])
        self.assertIn("membership line 7",rows[0]["Source VLAN field receipt"])
        self.assertRegex(rows[1]["Target VLAN field receipt"],r"reply SHA-256 [0-9a-f]{64}")
        self.assertFalse(any(re.match(r"^\s*[=+\-@]",value) for row in rows for value in row.values()))
        self.assertNotIn(b"198.51.100.82",proof)
        self.assertNotIn(b"02:00:00:fe:00:82",proof)
        if os.name=="posix":
            self.assertEqual(S_IMODE(out.stat().st_mode),0o600)
        self.assertEqual(self.inspect(csv_path=out)[0],1)
        self.assertEqual(out.read_bytes(),proof)

    def test_contradictory_qualified_saved_fields_are_visible_but_label_is_held(self):
        captures = self.new/"Fictional contradictory source files"
        copytree(LAB/"migration-source", captures)
        raw = captures/"nexus-local"/"ports.txt"
        original = raw.read_bytes()
        changed = original.replace(b"connected trunk     ", b"connected routed    ", 1)
        self.assertEqual(len(original), len(changed))
        self.assertNotEqual(original, changed)
        raw.write_bytes(changed)
        source = self.new/"Independently saved contradictory source"
        rc, imported, err = cli("import", LAB/"migration-source.json", captures, "--out", source)
        self.assertEqual((rc, imported["parsed"], imported["requested"]), (0, 4, 4), err)
        plan_value = deepcopy(self.spec)
        plan_value["rows"] = plan_value["rows"][:1]
        plan_value["source_snapshot_sha256"] = imported["sha256"]
        reviewed = self.new/"Explicit revised role pins.json"
        reviewed.write_bytes(encode(plan_value))
        inputs = {"source": source, "source_pin": imported["sha256"], "plan": reviewed, "plan_pin": _sha(reviewed)}
        window = (_snapshot(source), _snapshot(self.target))
        result_csv, result_page = self.new/"Hold worksheet.csv", self.new/"Hold worksheet.html"
        ret, out, error = self.inspect(**inputs, csv_path=result_csv)
        ret2, from_html, err2 = self.inspect(**inputs, page=result_page)
        self.assertEqual((ret, ret2, error, err2), (2, 2, "", ""))
        self.assertEqual(out, from_html)
        item, = out["rows"]
        self.assertEqual((out["status"], item["source"]["status"], item["target"]["status"]),
                         ("needs_review", "needs_review", "recorded_fields"))
        self.assertEqual(item["source"]["port_status"]["value"]["vlan_id"], "routed")
        self.assertEqual(item["source"]["switchport_membership"]["value"]["mode"], "trunk")
        self.assertEqual([x["dataset"] for x in item["source_endpoint"]["locators"]], ["arp", "mac"])
        self.assertEqual(item["source_endpoint"]["observed_candidate"]["port"], "Eth1/17")
        self.assertIsNone(item["source_endpoint"]["local_label_kind"])
        with result_csv.open(encoding="utf-8-sig", newline="") as stream:
            saved, = list(csv.DictReader(stream))
        self.assertEqual((saved["Saved evidence state"], saved["Recorded source learned label"],
                          saved["Source learned label meaning"]), ("Needs review", "", "Not qualified"))
        self.assertIn("routed", saved["Review marks"])
        self.assertIn("trunk", saved["Review marks"])
        page = result_page.read_bytes()
        self.assertIn(b"A source-local candidate, not qualified for the reviewed source port", page)
        self.assertIn(b"saved_port_vlan_fields_disagree", page)
        self.assertIn(b">routed<", page)
        self.assertIn(b">trunk<", page)
        self.assertNotIn(b"A saved source-local trunk observation", page)
        for output in (page, result_csv.read_bytes()):
            self.assertNotIn(b"198.51.100.82", output)
            self.assertNotIn(b"02:00:00:fe:00:82", output)
        self.assertEqual((_snapshot(source), _snapshot(self.target)), window)

    def test_normally_safe_labels_do_not_become_formula_cells_on_export(self):
        self.assertEqual(_cell("CABLE-LAB-01"),"CABLE-LAB-01")
        self.assertEqual(_cell(381),381)
        self.assertEqual(_cell("  @placeholder"),"'  @placeholder")
        self.assertEqual(_cell("\t harmless"),"  harmless")
        self.assertEqual(_cell("-annotation"),"'-annotation")
        with self.assertRaises(ValueError):
            _cell("\u200b label")

    def test_role_and_plan_bytes_checked_before_output_and_two_full_moved_replays(self):
        originals=(_snapshot(self.source),_snapshot(self.target))
        for options in ({"source_pin":self.target_pin,"target_pin":self.source_pin},
                        {"source":self.target,"target":self.source},{"plan_pin":"0"*64}):
            refused=self.new/"Wrong attachment.csv"
            rc,value,error=self.inspect(csv_path=refused,**options)
            self.assertEqual((rc,value),(1,None),error)
            self.assertFalse(refused.exists())
        for root in (self.source,self.target):
            refused=root/"Do not write here.csv"
            rc,value,error=self.inspect(csv_path=refused)
            self.assertEqual((rc,value),(1,None),error)
            self.assertFalse(refused.exists())
        moved_a,moved_b=self.new/"Moved source tree",self.new/"Moved target tree"
        copytree(self.source,moved_a)
        copytree(self.target,moved_b)
        a,b=self.new/"A.csv",self.new/"B.csv"
        rc,expected,error=self.inspect(csv_path=a)
        self.assertEqual(rc,2,error)
        self.assertEqual(self.inspect(moved_a,moved_b,csv_path=b)[1],expected)
        self.assertEqual(a.read_bytes(),b.read_bytes())
        self.assertEqual((_snapshot(self.source),_snapshot(self.target)),originals)

    def test_private_html_repeats_exact_json_without_endpoint_ips(self):
        page=self.new/"Worksheet review.html"
        rc,result,error=self.inspect(page=page)
        self.assertEqual((rc,error),(2,""))
        self.assertEqual(self.inspect()[1],result)
        original=page.read_bytes()
        self.assertIn(b"CABLE-LAB-02",original)
        self.assertNotIn(b"198.51.100.82",original)
        self.assertNotIn(b"<script",original.lower())
        self.assertEqual(self.inspect(page=page)[0],1)
        self.assertEqual(page.read_bytes(),original)


    def test_authored_address_labels_do_not_bypass_either_export(self):
        spec=deepcopy(self.spec)
        # Valid operator labels may inadvertently copy values from the source.
        spec["rows"][0]["id"]="lab-198.51.100.82"
        spec["rows"][0]["source"]["l2_scope"]="198.51.100.82"
        spec["rows"][0]["target"]["l2_scope"]="02:00:00:fe:00:82"
        private=self.new/"Confidential authored labels.json"
        private.write_bytes(encode(spec))
        opts={"plan":private,"plan_pin":_sha(private)}
        a,b=self.new/"Safe values.csv",self.new/"Safe review.html"
        r1,q1,e1=self.inspect(csv_path=a,**opts)
        r2,q2,e2=self.inspect(page=b,**opts)
        self.assertEqual((r1,r2,e1,e2),(2,2,"",""))
        self.assertEqual(q1,q2)
        self.assertEqual(q1["rows"][0]["id"],"lab-198.51.100.82")
        for report in (a,b):
            view=report.read_bytes()
            self.assertNotIn(b"198.51.100.82",view)
            self.assertNotIn(b"02:00:00:fe:00:82",view)
            self.assertIn(b"Address-like label withheld",view)
        with a.open(encoding="utf-8-sig",newline="") as opened:
            self.assertEqual([row["Plan row ordinal"] for row in csv.DictReader(opened)],["1","2"])

    def test_multiple_output_formats_refuse_as_invalid_without_files(self):
        a,b=self.new/"Not written.csv",self.new/"Not written.html"
        rc,record,error=self.inspect(csv_path=a,page=b)
        self.assertEqual((rc,record),(1,None))
        self.assertIn("choose only one new worksheet output",error)
        self.assertFalse(a.exists())
        self.assertFalse(b.exists())
