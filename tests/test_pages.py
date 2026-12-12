"""Bounded storage, row integrity, pagination and v3 report controls."""

import base64
import gzip
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from relaymap.analysis import compare, find, lookup
from relaymap.changes import changes
from relaymap.cli import main
from relaymap.endpoint import locate
from relaymap.engine import Files, digest, encode, recover, run, verify
from relaymap.inventory import Device
from relaymap.jobs import inspect_result
from relaymap.pages import INLINE_ROWS, MAX_PAGE, PAGE_ROWS, PagedRows, _expand
from relaymap.paths import route_candidates
from relaymap.report import workspace
from tests.test_evidence import LAB
from tests.test_report import Document


def example_mac(n):
    value = f"{n:08x}"
    return f"0200.{value[:4]}.{value[4:]}"


def macs(size):
    # Synthetic repetition of an attributed public row with local MAC values.
    lines = (LAB/"before/floor-01/mac.txt").read_bytes().splitlines(keepends=True)
    return b"".join(lines[:2]) + b"".join(
        lines[-1].replace(b"0200.0000.0055", example_mac(i).encode()) for i in range(1, size+1)
    )


class PageTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root / "run"
        self.device = Device("edge", "192.0.2.1", "cisco_ios", ("mac",))
        self.inputs = self.root / self.device.name
        self.inputs.mkdir()

    def capture(self, size, path=None):
        (self.inputs/"mac.txt").write_bytes(macs(size))
        path = path or self.out
        snap = run([self.device], Files(self.root), path)
        self.assertEqual(verify(path), snap)
        return snap["devices"][0]["results"][0]["rows"]

    def test_storage_boundary_is_exact(self):
        first = self.capture(INLINE_ROWS)
        self.assertIsInstance(first, list)
        next_table = self.capture(INLINE_ROWS+1, self.root/"plus-one")
        self.assertIsInstance(next_table, PagedRows)
        self.assertEqual(next_table[:-1], first)
        self.assertEqual(next_table[-1]["destination_address"], example_mac(INLINE_ROWS+1))

    def test_every_row_survives_and_queries_cross_page_boundaries(self):
        n = 2*PAGE_ROWS+7
        table = self.capture(n)
        self.assertEqual(len(table), n)
        self.assertEqual([r["destination_address"] for r in table], [example_mac(i) for i in range(1,n+1)])
        self.assertEqual([row["destination_address"] for row in table[1023:1025]],
                         [example_mac(1024),example_mac(1025)])
        self.assertEqual(table[4:1], [])
        with self.assertRaises(IndexError):
            _ = table[n]
        saved = json.loads((self.out/"snapshot.json").read_bytes())
        meta = saved["devices"][0]["results"][0]["rows"]
        self.assertEqual(len(meta["pages"]), 3)
        self.assertEqual(meta["length"], n)
        self.assertEqual(meta["format"], "gzip-json")
        snap = verify(self.out)
        self.assertEqual(locate(snap, example_mac(n))["mac"][0]["row_number"], n)
        result = find(snap, "dynamic", offset=1023, limit=2)
        self.assertEqual([h["row_number"] for h in result["hits"]], [1024,1025])
        self.assertEqual((result["next_offset"], result["total"]), (1025,n))
        self.assertEqual(find(snap, "02:00:00:00:04:01")["hits"][0]["row_number"], 1025)
        self.assertEqual(changes(snap,snap)["summary"], {"unchanged":1})
        self.assertFalse(compare(snap,snap)["changed"])

    def test_page_payload_and_digest_checked_against_source(self):
        rows = self.capture(900)
        file = next((self.out/"tables").glob("*.json.gz"))
        original = file.read_bytes()
        # A valid, correctly compressed file with a different value is also rejected.
        decoded = json.loads(gzip.decompress(original))
        decoded["rows"][2]["destination_address"] = example_mac(1000)
        altered = gzip.compress(encode(decoded))
        for body in [original[:-4], altered, original+original, b"not gzip"]:
            with self.subTest(size=len(body)):
                file.write_bytes(body)
                with self.assertRaises(ValueError):
                    verify(self.out)
                with self.assertRaises(ValueError):
                    _ = rows[2]
                file.write_bytes(original)
        self.assertEqual(len(verify(self.out)["devices"][0]["results"][0]["rows"]),900)

    def test_over_limit_decompression_refused(self):
        with self.assertRaisesRegex(ValueError,"page boundary"):
            _expand(gzip.compress(b"a"*(MAX_PAGE+1)))

    def test_embedded_gzip_contains_full_table_and_no_external_request(self):
        original = self.capture(1432)
        doc = Document(workspace(verify(self.out)))
        data = json.loads(doc.scripts[0])
        result = data["runs"][0]["devices"][0]["results"][0]
        parts = result["pages"]
        self.assertEqual(parts["length"],1432)
        unpacked=[]
        for block in parts["blocks"]:
            body=gzip.decompress(base64.b64decode(block["gzip"],validate=True))
            self.assertEqual(len(body),block["size"])
            page=json.loads(body)
            self.assertEqual(len(page["rows"]),block["count"])
            unpacked.extend(page["rows"])
        self.assertEqual(unpacked,list(original))
        self.assertNotRegex(doc.scripts[1],r"fetch\(|XMLHttpRequest|WebSocket|sendBeacon|eval\(")
        self.assertIn("DecompressionStream",doc.scripts[1])
        self.assertIn("default-src 'none'",doc.policy)
        self.assertNotIn("unsafe",doc.policy)

    def test_route_indexes_retain_global_ordinal_and_best_matches(self):
        # Shortened and address-adjusted IOS route records, same fixture as test_engine.ROUTES.
        body="Gateway of last resort is 192.0.2.1 to network 0.0.0.0\n\n"
        body+="".join(f"S    198.18.{i//256}.{i%256}/32 [1/0] via 192.0.2.1\n" for i in range(1050))
        (self.inputs/"routes.txt").write_text(body,encoding="utf8")
        d=Device("edge","192.0.2.3","cisco_ios",("routes",))
        run([d], Files(self.root),self.out)
        snap=verify(self.out)
        self.assertEqual(lookup(snap,"edge","198.18.4.0")["prefix_length"],32)
        path=route_candidates(snap,"edge","198.18.4.0")
        self.assertEqual(path["branches"][0]["steps"][0]["row"],1025)
        doc=Document(workspace(snap))
        r=json.loads(doc.scripts[0])["runs"][0]["devices"][0]["results"][0]
        block=json.loads(gzip.decompress(base64.b64decode(r["pages"]["blocks"][1]["gzip"])))
        self.assertEqual(block["route_index"][0][0],1025)

    def test_continuation_copies_retained_pages_to_an_independent_folder(self):
        class Cut(Files):
            def collect(self,d,limit,stop):
                if d.name=="second":
                    raise RuntimeError("break")
                yield from super().collect(d,limit,stop)

        (self.inputs/"mac.txt").write_bytes(macs(550))
        second=Device("second","192.0.2.2","cisco_ios",("mac",))
        (self.root/"second").mkdir()
        (self.root/"second/mac.txt").write_bytes(macs(520))
        devices=[self.device,second]
        with self.assertRaises(RuntimeError):
            run(devices,Cut(self.root),self.out,workers=1)
        recovered=self.root/"recovered"
        recover(self.out,recovered)
        continued=self.root/"continued"
        finished=run(devices,Files(self.root),continued,resume=recovered)
        (recovered/"tables/0-mac-0.json.gz").write_bytes(b"unavailable")
        self.assertEqual(verify(continued),finished)
        table=finished["devices"][0]["results"][0]["rows"]
        self.assertEqual(table[-1]["destination_address"],example_mac(550))

    def test_cli_page_and_verified_raw_export_never_replace_evidence(self):
        self.capture(1400)
        output=self.root/"copy.bin"
        with redirect_stdout(io.StringIO()) as text,redirect_stderr(io.StringIO()):
            args=["inspect",str(self.out),"edge","mac","--offset","1023","--limit","2","--raw-out",str(output)]
            self.assertEqual(main(args),0)
            result=json.loads(text.getvalue())
            self.assertEqual(result["next_offset"],1025)
            self.assertEqual(result["rows"][-1]["destination_address"],example_mac(1025))
            self.assertEqual(result["sha256"],digest(output.read_bytes()))
            self.assertEqual(output.read_bytes(),macs(1400))
            self.assertEqual(main(args),1)
        with self.assertRaises(ValueError):
            inspect_result(self.out,"edge","mac",offset=-1)
        with self.assertRaises(ValueError):
            inspect_result(self.out,"edge","../mac")
