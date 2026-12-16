"""Offline walkthrough: clean entry point, relocation, disclosure and tamper."""

from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from relaymap.inventory import read_json

from tests.test_route_evidence import cli


class LocalLinks(HTMLParser):
    links = ()
    scripts = 0

    def handle_starttag(self, tag, attributes):
        if tag == "script":
            self.scripts += 1
        self.links += tuple(v for k, v in attributes if k in {"href", "src"})


class EvidenceLabTests(unittest.TestCase):
    def test_saved_workflow_reopens_with_expected_proofs(self):
        with TemporaryDirectory() as tmp, patch("socket.socket", side_effect=AssertionError("offline only")):
            folder = Path(tmp) / "Original Lab"
            code, built, err = cli("evidence-lab", "--out", folder)
            self.assertEqual((code, err, built["integrity"]), (0, "", "verified"))
            self.assertFalse(built["expected_digest_checked"])
            self.assertEqual([built["stages"][name]["parsed"]
                              for name in ("before", "after", "selective")], [51, 49, 51])
            report = folder / "index.html"
            contents = report.read_text()
            self.assertIn("After IPv4 RIB receipt", contents)
            self.assertIn("Selective replay Endpoint receipt", contents)
            self.assertIn("They do not measure coverage of a physical network.", contents)
            html = LocalLinks()
            html.feed(contents)
            self.assertFalse(html.scripts)
            self.assertEqual(set(html.links), {
                "#main", "before/report.html", "after/report.html", "selective/report.html", "review.json",
            })
            self.assertTrue(all((folder / name).is_file() for name in html.links if not name.startswith("#")))

            data = read_json(folder / "review.json")
            self.assertEqual(data["schema"], 2)
            self.assertEqual(data["identity"]["family"]["family"], "ios-xe")
            item, = data["normalized_addresses"]
            self.assertEqual((item["interface"], item["address"], item["prefix_length"], item["row"]),
                             ("Vlan10", "192.0.2.11", None, 1))
            before, after, selective = (data["ipv4_rib"][key] for key in ("before", "after", "selective"))
            self.assertEqual((before["status"], after["status"], selective["status"]),
                             ("candidate", "inconclusive", "inconclusive"))
            self.assertIn("route_origin_retained", selective["evidence_gaps"])
            self.assertEqual(data["endpoint"]["before"]["candidate"]["port"], "Gi1/0/24")
            self.assertEqual(data["endpoint"]["after"]["status"], "scoped_candidate")
            self.assertIsNone(data["endpoint"]["selective"]["candidate"])
            self.assertEqual(data["neighbor"]["before"]["status"], "recorded_adjacency")
            self.assertEqual(data["neighbor"]["selective"]["status"], "inconclusive")
            self.assertIn("mixed_origins", data["neighbor"]["selective"]["evidence_gaps"])

            moved = folder.with_name("Reopened Lab")
            folder.rename(moved)
            args = ("evidence-lab", "--verify", moved, "--expected", built["sha256"])
            code, opened, err = cli(*args)
            self.assertEqual((code, err, opened["expected_digest_checked"]), (0, "", True))
            self.assertEqual(opened["report_sha256"], built["report_sha256"])
            self.assertEqual(opened["sha256"], built["sha256"])
            self.assertEqual(opened["stages"], built["stages"])

            path = moved / "index.html"
            path.write_text(contents.replace("Follow the evidence.", "Follow one reason."))
            code, opened, err = cli(*args)
            self.assertEqual((code, opened), (1, None))
            self.assertIn("differs from verified snapshots", err)
            path.write_text(contents, newline="\n")
            code, opened, err = cli("evidence-lab", "--verify", moved, "--expected", "0" * 64)
            self.assertEqual((code, opened), (1, None))
            self.assertIn("lab digest mismatch", err)
            source = moved / "before" / "raw" / "0-arp.bin"
            raw = source.read_bytes()
            source.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            code, opened, err = cli(*args)
            self.assertEqual((code, opened), (1, None))
            self.assertIn("response digest mismatch", err)
            source.write_bytes(raw)
            self.assertEqual(cli(*args)[0], 0)
