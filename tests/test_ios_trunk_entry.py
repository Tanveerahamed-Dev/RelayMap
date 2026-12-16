"""Pinned saved Catalyst input, no command collection."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import digest
from tests.test_route_evidence import LAB, cli


class IOsTrunkEntryTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket",side_effect=AssertionError("saved display only")))
        self.enterContext(patch("subprocess.Popen",side_effect=AssertionError("no external command")))
        self.root=Path(self.enterContext(TemporaryDirectory()))
        self.original=LAB/"ios-trunk-display.txt"

    def inspect(self, port,vlan,source=None,expected=None):
        source=source or self.original
        return cli("ios-trunk-evidence",source,port,vlan,"--expected",expected or digest(source.read_bytes()))

    def test_three_captured_lists_hold_distinct_observations_at_exact_lines(self):
        original=self.original.read_bytes()
        for vlan, expected in (
            (10,("listed","listed","listed")),
            (20,("listed","listed","unlisted")),
            (40,("listed","unlisted","unlisted")),
            (50,("unlisted","unlisted","unlisted")),
        ):
            with self.subTest(vlan=vlan):
                code,result,error = self.inspect("Po12",vlan)
                self.assertEqual((code,error,result["status"]),(0,"","qualified"))
                self.assertEqual(result["kind"],"saved_ios_trunk_display")
                self.assertEqual(result["source"],{"sha256":digest(original),"bytes":len(original)})
                witness=result["witness"]
                self.assertEqual((witness["port"],witness["port_kind"],witness["native_vlan"]),
                                 ("Po12","bundle_label",1))
                receipts=(witness["allowed"],witness["allowed_active"],witness["stp_forwarding_not_pruned"])
                self.assertEqual(tuple((r["membership"],r["line_number"]) for r in receipts),
                                 tuple(zip(expected,(6,10,14),strict=True)))
                self.assertTrue(all(r["explicit_empty"] is False for r in receipts))
        self.assertEqual(original,self.original.read_bytes())

    def test_explicit_port_and_source_authority_are_separate_from_layout(self):
        body=self.original.read_bytes()
        for port,vlan,expected in (("Po99",20,2),("port-channel12",20,1),("Po12",0,1)):
            code,result,error=self.inspect(port,vlan)
            self.assertEqual(code,expected,error)
            self.assertIsNone(result and result["witness"])
        code,content,error=self.inspect("Po12",20,expected="0"*64)
        self.assertEqual((code,content),(1,None))
        self.assertIn("saved IOS trunk display digest mismatch",error)
        truncated=self.root/"truncated saved reply.txt"
        truncated.write_bytes(body[:-1])
        code,content,error=self.inspect("Po12",20,source=truncated)
        self.assertEqual((code,content["reason"],content["witness"]),(2,"unterminated_line",None),error)
