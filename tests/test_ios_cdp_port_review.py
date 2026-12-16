"""Scope recorded IOS CDP detail to two explicit saved management matches."""

from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import Files, digest, run
from relaymap.inventory import inventory, read_json
from tests.test_route_evidence import LAB, cli


class CdpPortReviewTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("saved evidence only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("saved evidence only")))
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.saved = self.root/"IOS CDP pair"
        self.source = "island-west"
        self.peer = "island-east"
        self.fleet = inventory(read_json(LAB/"cdp-pair.json"))

    def query(self, snapshot=None):
        snapshot = snapshot or self.saved
        return cli("cdp-port-evidence", snapshot, self.source, self.peer, "--expected",
                   digest((snapshot/"snapshot.json").read_bytes()))

    def test_actual_capture_calls_the_strict_reader_for_both_full_port_prints(self):
        rc, captured, err = cli("import", LAB/"cdp-pair.json", LAB/"cdp-pair", "--out", self.saved)
        self.assertEqual((rc, captured["parsed"], captured["requested"]), (0, 2, 2), err)
        rc, answer, err = self.query()
        self.assertEqual((rc,err,answer["status"]),(0,"","recorded_reciprocal_ios_cdp_detail"))
        self.assertEqual(answer["edge"],{"from":self.source,"from_port":"GigabitEthernet1/0/7",
                                        "to":self.peer,"to_port":"GigabitEthernet0/4"})
        w = [side["raw_audit"]["witness"] for side in answer["inputs"]]
        self.assertEqual([(row["local_line"],row["remote_line"],row["management_line"]) for row in w], [(5,5,13),(5,5,13)])
        self.assertEqual(w[0]["address_state"],"entry_differs")
        self.assertNotIn("192.0.2.46",repr(w))
        self.assertIn("not a proven device identity",answer["statement_scope"])
        review = self.root/"one exact IOS saved review"
        rc, item, err = cli("evidence-review","create",self.saved,LAB/"cdp-pair-review.json",
                            "--expected",captured["sha256"],"--out",review)
        self.assertEqual((rc,item["counts"]),(0,{"recorded":1,"needs_review":0}),err)
        self.assertEqual(cli("evidence-review","verify",review,self.saved,"--expected",captured["sha256"],
                             "--expected-review",item["review_sha256"])[0],0)

    def test_duplicate_hidden_remote_label_withholds_even_when_native_proof_does_not_change(self):
        before = run(self.fleet,Files(LAB/"cdp-pair"),self.root/"before duplicate")
        new = self.root/"changed CDP inputs"
        copytree(LAB/"cdp-pair",new)
        source=new/self.source/"cdp.txt"
        body=source.read_bytes()
        source.write_bytes(body.replace(b"Holdtime : 92 sec\n\nVersion :",
                         b"Holdtime : 92 sec\nPort ID (outgoing port): GigabitEthernet1/0/99\nVersion :",1))
        after=run(self.fleet,Files(new),self.saved)
        for key in ("rows","cdp_context"):
            self.assertEqual(before["devices"][0]["results"][0][key],after["devices"][0]["results"][0][key])
        self.assertEqual(cli("path",self.saved,self.source,self.peer,"--evidence")[1]["status"],"recorded_adjacency")
        rc, answer, err = self.query()
        self.assertEqual((rc,err,answer["reason"]),(2,"","not_all_cdp_detail_sources_qualified"))
        first,second=answer["inputs"]
        self.assertEqual((first["reason"],first["raw_audit"]["reason_line"]),("unexpected_remote_port",7))
        self.assertEqual(second["status"],"recorded_ios_cdp_detail_ports")

    def test_entry_only_and_older_peer_do_not_qualify_by_visible_name(self):
        before = self.root/"both local receipts"
        run(self.fleet,Files(LAB/"cdp-pair"),before)
        source=self.root/"local entry-only display"
        copytree(LAB/"cdp-pair",source)
        p=source/self.source/"cdp.txt"
        p.write_bytes(p.read_bytes().split(b"Management address(es):",1)[0])
        run(self.fleet,Files(source),self.saved)
        rc, held, err=self.query()
        self.assertEqual((rc,err,held["status"]),(2,"","inconclusive"))
        partial=self.root/"only west current"
        run(self.fleet,Files(LAB/"cdp-pair"),partial,refresh=before,selected=(self.source,),
            expected=digest((before/"snapshot.json").read_bytes()))
        rc, covered, err=self.query(partial)
        self.assertEqual((rc,err,covered["reason"]),(2,"","selected_edge_not_current_and_reciprocal"))
        self.assertEqual(covered["inputs"],[])
