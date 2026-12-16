"""Run the existing RelayMap CLI against exact saved ACL and review inputs."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import digest
from tests.test_route_evidence import cli


LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
REPLY, QUESTION = LAB / "acl-review.txt", LAB / "acl-review.json"


class Ipv4AclEntryTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("no external process")))

    def replay(self, reply=REPLY, question=QUESTION, *, close=True):
        args = (["--expected", digest(reply.read_bytes()), "--expected-question", digest(question.read_bytes())]
                if close else [])
        return cli("acl-explain", reply, question, *args)

    def test_first_match_keeps_exact_line_and_no_operational_claim(self):
        prior = REPLY.read_bytes(), QUESTION.read_bytes()
        code, result, err = self.replay()
        self.assertEqual((code, err, result["status"]), (0, "", "modeled_deny"))
        self.assertTrue(result["source"]["sha256_matches"])
        self.assertTrue(result["expected_question_checked"])
        self.assertEqual(result["closure"]["observed_sequences"], [10, 20, 30])
        self.assertEqual(result["decision"], {
            "action": "deny", "kind": "first_recorded_match", "sequence": 10, "line": 2,
            "line_sha256": digest(prior[0].splitlines()[1]),
        })
        self.assertTrue(all(result["outcome_scope"][k] == "unverified" for k in
                            ("attachment", "enforcement", "nat", "state", "reachability", "return_path")))
        self.assertEqual((REPLY.read_bytes(), QUESTION.read_bytes()), prior)

    def test_permit_and_implicit_terminal_decision_are_not_same_witness(self):
        with TemporaryDirectory() as directory:
            query = Path(directory) / "review question.json"
            body = QUESTION.read_bytes()
            query.write_bytes(body.replace(b"192.0.2.10", b"192.0.2.11"))
            code, result, _ = self.replay(question=query)
            self.assertEqual((code, result["status"], result["decision"]["sequence"]), (0, "modeled_permit", 20))
            query.write_bytes(body.replace(b"192.0.2.10", b"192.0.2.11").replace(b"443", b"80"))
            code, result, _ = self.replay(question=query)
            self.assertEqual((code, result["status"], result["decision"]["kind"]), (0, "modeled_deny", "implicit_deny"))
            self.assertIsNone(result["decision"]["line"])

    def test_neither_partial_nor_unpinned_display_qualifies(self):
        code, result, _ = self.replay(close=False)
        self.assertEqual((code, result["status"], result["decision"]), (2, "inconclusive", None))
        self.assertEqual(result["advisory_match"]["sequence"], 10)
        with TemporaryDirectory() as directory:
            bad = Path(directory) / "limited display.txt"
            body = REPLY.read_bytes()
            for change in (body.rstrip(b"\r\n"), body.splitlines(keepends=True)[0],
                           body.replace(b" eq 443", b" established", 1), body.replace(b"30 permit", b"40 permit"),
                           body + b"--More--\n"):
                with self.subTest(change=change[:80]):
                    bad.write_bytes(change)
                    code, result, _ = self.replay(reply=bad)
                    self.assertEqual((code, result["status"], result["decision"], result["advisory_match"]),
                                     (2, "inconclusive", None, None))

    def test_stored_pins_and_local_nonexecuting_manifest_are_strict(self):
        for key in ("--expected", "--expected-question"):
            code, result, err = cli("acl-explain", REPLY, QUESTION, key, "0" * 64)
            self.assertEqual((code, result), (1, None))
            self.assertIn("digest mismatch", err)
        with TemporaryDirectory() as directory:
            file = Path(directory) / "check.json"
            body = QUESTION.read_bytes()
            for replacement in (body.replace(b"[10, 20, 30]", b"NaN"),
                                body.replace(b'"schema": 1', b'"schema": true'),
                                body.replace(b'"schema": 1', b'"schema": 1, "schema": 1'),
                                body.replace(b'"schema": 1', b'"schema": 1, "execute": "not supported"')):
                file.write_bytes(replacement)
                code, result, _ = self.replay(question=file)
                self.assertEqual((code, result), (1, None))
            code, result, _ = cli("acl-explain", REPLY, "//external/excluded.json")
            self.assertEqual((code, result), (1, None))
