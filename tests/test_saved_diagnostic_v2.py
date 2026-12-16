"""One explicitly selected asymmetric return view, no packet result."""

from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.diagnostic_request import validate_diagnostic_request
from relaymap.engine import Files, digest, encode, run
from relaymap.inventory import inventory, read_json
from tests.test_route_evidence import LAB, cli


_A, _B, _C = "fabric-a", "fabric-b", "fabric-c"


class V2DiagnosticEntryTests(TestCase):
    @classmethod
    def setUpClass(cls):
        folder=TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.reference=Path(folder.name)
        cls.sealed=cls.reference/"asymmetric original"
        cls.inputs=LAB/"diagnostic-return-network"
        cls.inventory=LAB/"diagnostic-return-network.json"
        cls.question=LAB/"diagnostic-return-request.json"
        cls.fleet=inventory(read_json(cls.inventory))
        with patch("socket.socket",side_effect=AssertionError("offline only")):
            result, view, stderr=cli("import",cls.inventory,cls.inputs,"--out",cls.sealed)
            if (result,view["parsed"],view["requested"])!=(0,9,9):
                raise AssertionError(stderr)

    def setUp(self):
        self.enterContext(patch("socket.socket",side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen",side_effect=AssertionError("offline only")))
        self.scratch=Path(self.enterContext(TemporaryDirectory()))
        self.manifest=read_json(self.question)

    def query(self,snapshot=None,question=None):
        snapshot=snapshot or self.sealed
        question=question or self.question
        return cli("reachability-diagnostic",snapshot,question,"--expected",digest((snapshot/"snapshot.json").read_bytes()),
                   "--expected-request",digest(question.read_bytes()))

    def spec(self):
        path=self.scratch/"reviewed flow.json"
        path.write_bytes(encode(self.manifest))
        return path

    def captured(self,label, *, edits=(), refresh=False):
        inputs=self.scratch/(label+" sources")
        target=self.scratch/(label+" sealed")
        copytree(self.inputs,inputs)
        for device,dataset,edit in edits:
            path=inputs/device/(dataset+".txt")
            if edit is None:
                path.unlink()
            else:
                path.write_bytes(edit(path.read_bytes()))
        options={}
        if refresh:
            options={"refresh":self.sealed,"expected":digest((self.sealed/"snapshot.json").read_bytes()),
                     "selected":(_A,_B)}
        run(self.fleet,Files(inputs),target,**options)
        return target

    def test_both_actual_directions_are_independent_and_asymmetric(self):
        code, data, error=self.query()
        self.assertEqual((code,error,data["schema"]),(0,"",2))
        self.assertEqual(data["counts"],{"recorded":4,"held":0,"not_selected":3,"modeled_only":0})
        self.assertEqual([(p["kind"],p["status"]) for p in data["correlations"]],
                         [("forward_rib_fib","matched_recorded_observations"),("forward_path_lldp","not_selected"),
                          ("forward_egress_port","not_selected"),("return_rib_fib","matched_recorded_observations")])
        for name, indices, path, address in (
            ("forward_fib",[(2,1),(1,2)],[_A,_B],"198.51.100.74"),
            ("return_fib",[(2,3),(2,1),(3,3)],[_B,_C,_A],"203.0.113.42"),
        ):
            view=data["layers"][name]["evidence"]
            self.assertEqual((view["destination"],[h["device"] for h in view["hops"]]),(address,path))
            self.assertEqual([(h["route_receipt"]["row"],h["forwarding_receipt"]["row"]) for h in view["hops"]],indices)
        self.assertEqual(data["unestablished"]["actual_return_delivery"],"not_evaluated")
        self.assertNotIn("return_fib",data["unestablished"])
        self.assertEqual(data["layers"]["acl_model"]["state"],"not_selected")

    def test_actual_drop_only_disrupts_return_fib_not_saved_ribs_or_forward_proof(self):
        drop=self.captured("reverse-specific drop",edits=[(_C,"fib",lambda b:(LAB/"diagnostic-return-drop.txt").read_bytes())])
        rc,data,err=self.query(drop)
        self.assertEqual((rc,err),(0,""))
        for field in ("forward_rib","return_rib","forward_fib"):
            self.assertEqual(data["layers"][field]["state"],"recorded")
        view=data["layers"]["return_fib"]
        self.assertEqual(view["state"],"held")
        self.assertIn("selected_prefix_mismatch",view["reasons"])
        self.assertEqual(data["correlations"][-1]["status"],"inconclusive")
        self.assertEqual(data["correlations"][-1]["receipts"],[])
        self.assertEqual(data["correlations"][0]["status"],"matched_recorded_observations")
        self.assertEqual(data["unestablished"]["actual_return_delivery"],"not_evaluated")
        self.assertNotIn("packet_dropped",data)

    def test_forward_loss_does_not_erase_the_independent_exact_return(self):
        def remove_outward(data):
            lines=data.splitlines(keepends=True)
            return b"".join(lines[:2]+lines[-2:])
        target=self.captured("only forward unknown",edits=[(_A,"routes",remove_outward)])
        rc,result,_=self.query(target)
        self.assertEqual(rc,0)
        self.assertEqual([result["layers"][f]["state"] for f in ("forward_rib","forward_fib","return_rib","return_fib")],
                         ["held","held","recorded","recorded"])
        self.assertEqual(result["correlations"][-1]["status"],"matched_recorded_observations")

    def test_recorded_local_return_on_wrong_declared_terminal_cannot_link(self):
        self.manifest["flow"]["source"]["ip"]="198.51.100.63"
        self.manifest["return_fib"]={_B:"fib"}
        rc, distinct, err = self.query(question=self.spec())
        self.assertEqual((rc,err),(0,""))
        self.assertEqual(distinct["layers"]["return_rib"]["state"],"held")
        self.assertIn("declared_terminal_device_not_reached",distinct["layers"]["return_rib"]["reasons"])
        self.assertEqual(distinct["layers"]["return_fib"]["state"],"recorded") # local captured FIB, not the declared endpoint
        self.assertEqual(distinct["correlations"][-1]["status"],"inconclusive")
        self.assertIn("return",distinct["correlations"][-1]["reason"])

    def test_old_schema_is_exact_and_explicit_null_does_not_fall_back(self):
        self.manifest["return_fib"]=None
        _, explicit, _=self.query(question=self.spec())
        self.assertEqual((explicit["layers"]["return_fib"]["state"],explicit["correlations"][-1]["status"]),
                         ("not_selected","not_selected"))
        del self.manifest["return_fib"]
        with self.assertRaisesRegex(ValueError,"request fields"):
            validate_diagnostic_request(self.manifest)
        self.manifest["schema"]=1
        _, legacy, _=self.query(question=self.spec())
        self.assertEqual(legacy["schema"],1)
        self.assertNotIn("return_fib",legacy["selection"])
        self.assertNotIn("return_fib",legacy["layers"])
        self.assertEqual(len(legacy["correlations"]),3)
        self.assertEqual(legacy["unestablished"]["return_fib"],"not_evaluated")


    def test_shipped_conditions_hold_only_two_return_positions_in_a_separate_saved_run(self):
        conditions=LAB/"diagnostic-return-expectations.json"
        for label, expected, edits in (
            ("asymmetric", (0,6,0), ()),
            ("separately held", (2,4,2), ((_C,"fib",lambda _: (LAB/"diagnostic-return-drop.txt").read_bytes()),)),
        ):
            saved=self.captured(label,edits=edits) if edits else self.sealed
            report=self.scratch/(label+" evidence.html")
            rc,out,error=cli("diagnostic-expectations",saved,self.question,conditions,
                             "--expected",digest((saved/"snapshot.json").read_bytes()),
                             "--expected-request",digest(self.question.read_bytes()),
                             "--expected-conditions",digest(conditions.read_bytes()),"--report",report)
            self.assertEqual(error,"")
            self.assertEqual((rc,out["counts"]["met"],out["counts"]["unknown"]),expected)
            self.assertEqual(out["counts"]["total"],6)
            unknown=[row["field"] for row in out["conditions"] if row["state"]=="unknown"]
            self.assertEqual(unknown,["return_fib","return_rib_fib"] if edits else [])
            self.assertIn(b"This is not network readiness",report.read_bytes())
