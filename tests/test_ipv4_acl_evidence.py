"""Offline ACL definition replay; all addresses and names are invented."""
import hashlib
import itertools
import unittest
from unittest.mock import patch

from relaymap.ipv4_acl_evidence import MAX_ACL_BYTES, MAX_ACL_ROWS, explain_ipv4_acl

_NAME = "LAB_IN"
_HEADER = f"Extended IP access list {_NAME}".encode("ascii")
_FLOW = {"source": "192.0.2.19", "destination": "198.51.100.17", "protocol": "tcp",
         "source_port": 49001, "destination_port": 4403}


def _body(*rows, eol=b"\n"):
    return eol.join((_HEADER, *(row.encode("ascii") for row in rows))) + eol


def _sha(body):
    return hashlib.sha256(body).hexdigest()


def _review(body, sequences, **flow):
    return explain_ipv4_acl(body, {**_FLOW, **flow}, acl=_NAME,
                            expected_sha256=_sha(body), expected_sequences=sequences)


class IPv4AclEvidenceTests(unittest.TestCase):
    def test_exact_first_match_not_best_fit_with_source_ordinal(self):
        before = "  5 deny udp any any"
        first = "    17 permit tcp 192.0.2.0 0.0.0.255 host 198.51.100.17 eq 4403 (1 match)  "
        shadowed = "  90 deny tcp host 192.0.2.19 host 198.51.100.17"
        body = _body(before, first, shadowed, eol=b"\r\n")
        answer = _review(body, [5, 17, 90])
        self.assertEqual(answer["status"], "modeled_permit")
        self.assertEqual(answer["decision"], {
            "action": "permit", "kind": "first_recorded_match", "sequence": 17, "line": 3,
            "line_sha256": _sha(first.encode("ascii")),
        })
        self.assertEqual(answer["source"], {
            "sha256": _sha(body), "expected_sha256": _sha(body), "sha256_matches": True,
            "line_ending": "crlf", "header_line": 1, "row_count": 3,
        })
        self.assertEqual(answer["closure"], {
            "expected_sequences": [5, 17, 90], "observed_sequences": [5, 17, 90],
            "sequences_match": True, "supported_ace_count": 3, "qualified": True,
        })
        self.assertEqual(answer["gaps"], [])
        self.assertNotIn("4403 (1 match)", repr(answer))
        self.assertIsNone(answer["advisory_match"])
        for claim in ("device_identity", "capture_freshness", "attachment", "enforcement",
                      "policy_path", "state", "nat", "fib", "return_path", "reachability"):
            self.assertEqual(answer["outcome_scope"][claim], "unverified")
        self.assertEqual(answer["outcome_scope"]["packet_assumption"], "one_unfragmented_unicast_ipv4_packet")

    def test_explicit_and_implicit_deny_are_distinct(self):
        body = _body("10 deny tcp host 192.0.2.19 any eq 4403",
                     "30 permit ip host 192.0.2.19 any")
        explicit = _review(body, [10, 30])
        self.assertEqual(explicit["status"], "modeled_deny")
        self.assertEqual(explicit["decision"]["kind"], "first_recorded_match")
        self.assertEqual(explicit["decision"]["sequence"], 10)
        implicit = _review(body, [10, 30], source="192.0.2.221")
        self.assertEqual(implicit["status"], "modeled_deny")
        self.assertEqual(implicit["decision"], {"action": "deny", "kind": "implicit_deny",
                                               "sequence": None, "line": None, "line_sha256": None})
        body = _body("75 deny udp any any")
        self.assertEqual(_review(body, [75])["decision"]["kind"], "implicit_deny")
        self.assertEqual(_review(body, [75], protocol="udp")["decision"]["sequence"], 75)

    def test_both_review_pins_and_exact_membership_are_required(self):
        body = _body("10 permit tcp any any eq 4403", "30 deny ip any any")
        variants = ((None, None, "body_digest_not_reviewed", 2),
                    (_sha(body), None, "sequences_not_reviewed", 1),
                    (None, [10, 30], "body_digest_not_reviewed", 1))
        for digest, sequences, reason, gap_count in variants:
            with self.subTest(digest=digest, sequences=sequences):
                result = explain_ipv4_acl(body, _FLOW, acl=_NAME,
                                          expected_sha256=digest, expected_sequences=sequences)
                self.assertEqual(result["status"], "inconclusive")
                self.assertEqual(result["reason"], reason)
                self.assertEqual(result["gap_count"], gap_count)
                self.assertFalse(result["closure"]["qualified"])
                self.assertIsNone(result["decision"])
                self.assertEqual(result["advisory_match"]["sequence"], 10)
        for sequences in ([10], [10, 20, 30], [11, 30], []):
            with self.subTest(sequences=sequences):
                result = _review(body, sequences)
                self.assertEqual(result["reason"], "reviewed_sequences_mismatch")
                self.assertFalse(result["closure"]["sequences_match"])
                self.assertIsNone(result["advisory_match"])
                self.assertIsNone(result["decision"])
        contradictory = explain_ipv4_acl(body, _FLOW, acl=_NAME, expected_sha256="1" * 64,
                                         expected_sequences=[10, 30])
        self.assertEqual(contradictory["reason"], "body_digest_mismatch")
        self.assertIsNone(contradictory["closure"]["observed_sequences"])
        self.assertIsNone(contradictory["advisory_match"])
        self.assertFalse(contradictory["source"]["sha256_matches"])
        incomplete = explain_ipv4_acl(_body("10 deny udp any any"), _FLOW, acl=_NAME)
        self.assertIsNone(incomplete["advisory_match"])
        self.assertIsNone(incomplete["decision"])

    def test_wildcard_port_and_protocol_fields_against_independent_membership_oracle(self):
        # Reference membership is specified directly as finite octet sets.
        # No parser helper or inverse bit arithmetic is used in this oracle.
        body = _body("10 deny tcp 192.0.2.16 0.0.0.15 eq 49001 198.51.100.16 0.0.0.3",
                     "14 permit udp 192.0.2.0 0.0.0.255 any eq 4403",
                     "22 permit icmp any host 198.51.100.17",
                     "28 permit ip host 192.0.2.1 host 198.51.100.21")
        for so, de, pr, sp, dp in itertools.product(
            (1, 15, 16, 17, 31, 32), (15, 16, 17, 19, 20, 21), ("tcp", "udp", "icmp"),
            (49001, 4403), (49001, 4403),
        ):
            if pr == "tcp" and so in range(16, 32) and de in range(16, 20) and sp == 49001:
                want = ("modeled_deny", 10)
            elif pr == "udp" and dp == 4403:
                want = ("modeled_permit", 14)
            elif pr == "icmp" and de == 17:
                want = ("modeled_permit", 22)
            elif (so, de) == (1, 21):
                want = ("modeled_permit", 28)
            else:
                want = ("modeled_deny", None)
            with self.subTest(so=so, de=de, pr=pr, sp=sp, dp=dp):
                result = _review(body, [10, 14, 22, 28],
                                 source=f"192.0.2.{so}", destination=f"198.51.100.{de}",
                                 protocol=pr, source_port=None if pr == "icmp" else sp,
                                 destination_port=None if pr == "icmp" else dp)
                self.assertEqual((result["status"], result["decision"]["sequence"]), want)

    def test_wildcard_edge_forms_and_legacy_unsupported_grammar(self):
        allows = (
            "10 permit tcp 0.0.0.0 255.255.255.255 198.51.100.17 0.0.0.0",
            "10 permit tcp host 192.0.2.19 any (8 matches)",
            "10 permit tcp any eq 49001 any (0 matches)",
            "10 permit tcp any any eq 4403 (18446744073709551615 matches)",
        )
        for row in allows:
            with self.subTest(row=row):
                self.assertEqual(_review(_body(row), [10])["status"], "modeled_permit")
        denies = (
            "permit tcp 192.0.2.0 0.0.0.5 any",
            "permit tcp 192.0.2.17 0.0.0.15 any",
            "permit tcp 192.0.2.00 0.0.0.255 any",
            "permit tcp host 192.0.2.19 0.0.0.0 any",
            "permit tcp 192.0.2.19 any",
            "permit tcp any eq 49001 any eq 4403",
            "permit tcp any any eq 65536",
            "permit tcp any any eq 04403",
            "permit tcp any any eq 4403 49001",
            "permit tcp any any eq https",
            "permit tcp any any range 4403 4404",
            "deny tcp any any neq 4403",
            "deny tcp any any established",
            "deny tcp any any match-all +ack",
            "deny ip any any fragments",
            "deny ip any any option something",
            "deny tcp any any log",
            "deny udp any any time-range SOME_WINDOW (inactive)",
            "deny icmp any any echo",
            "permit udp object-group GROUP any",
            "permit gre any any",
            "permit 17 any any",
            "Dynamic lab permit ip any any",
            "remark NON-PUBLIC LABEL",
            "permit ip any any (1 matches)",
            "permit ip any any (0 match)",
            "permit ip any any (2 matches) (1 match)",
        )
        for row in denies:
            # No invalid row can be skipped, even when it follows a match.
            for rows in (("10 " + row, "30 permit ip any any"),
                         ("10 permit ip any any", "30 " + row)):
                with self.subTest(rows=rows):
                    result = _review(_body(*rows), [10, 30])
                    self.assertEqual(result["reason"], "unsupported_ace")
                    self.assertTrue(result["closure"]["sequences_match"])
                    self.assertIsNone(result["decision"])
                    self.assertIsNone(result["advisory_match"])
                    self.assertNotIn("NON-PUBLIC LABEL", repr(result))

    def test_text_frame_header_scope_order_and_transport_ambiguity_are_withheld(self):
        valid_row = b"10 permit ip any any\n"
        good = _HEADER + b"\n" + valid_row
        different = _HEADER + b"_OTHER\n" + valid_row
        known_bad = (
            (b"", "empty_body"),
            (good[:-1], "unterminated_body"),
            (good.replace(b"\n", b"\r\n", 1), "invalid_line_endings"),
            (_HEADER + b"\rX\n" + valid_row, "invalid_line_endings"),
            (different, "acl_name_mismatch"),
            (b"Standard IP access list LAB_IN\n" + valid_row, "unexpected_acl_header"),
            (b"IPv6 access list LAB_IN\n" + valid_row, "unexpected_acl_header"),
            (b"Device# saved command\n" + good, "unexpected_acl_header"),
            (b"ip access-list extended LAB_IN\n" + valid_row, "unexpected_acl_header"),
            (_HEADER + b"\n", "no_recorded_entries"),
            (good + b"Extended IP access list OTHER\n20 deny ip any any\n", "multiple_or_conflicting_acl_headers"),
            (good + b"FQDN IP access list OTHER\n20 deny ip any any\n", "multiple_or_conflicting_acl_headers"),
            (good + b"\n", "missing_or_invalid_sequence"),
            (good + b"Device#\n", "missing_or_invalid_sequence"),
            (good + b"--More--\n", "missing_or_invalid_sequence"),
            (good + b"permit ip any any\n", "missing_or_invalid_sequence"),
            (good + b"0 deny ip any any\n", "missing_or_invalid_sequence"),
            (good + b"014 deny ip any any\n", "missing_or_invalid_sequence"),
            (good + b"2147483648 deny ip any any\n", "missing_or_invalid_sequence"),
            (good + b"10 deny ip any any\n", "duplicate_or_out_of_order_sequence"),
            (good + b"9 deny ip any any\n", "duplicate_or_out_of_order_sequence"),
            (good + b"\t20 deny ip any any\n", "non_ascii_or_control_line"),
            (good + b"20 deny ip any any\x1b\n", "non_ascii_or_control_line"),
            (good + b"20 deny ip any any\x00\n", "non_ascii_or_control_line"),
            (good + b"20 deny ip any any\xc2\xa0\n", "non_ascii_or_control_line"),
        )
        for body, reason in known_bad:
            with self.subTest(reason=reason, body=body):
                result = _review(body, [10])
                self.assertEqual(result["reason"], reason)
                self.assertFalse(result["closure"]["qualified"])
                self.assertIsNone(result["decision"])
                self.assertIsNone(result["advisory_match"])
        for candidate in (b"permit ip any any", b"10 permit ip any any ignored"):
            truncated = _review(_HEADER + b"\n" + candidate, [10])
            self.assertEqual(truncated["reason"], "unterminated_body")

    def test_resource_bounds_and_gap_receipts(self):
        rows = [f"{seq} permit ip any any" for seq in range(1, MAX_ACL_ROWS)]
        rows.append("2147483647 deny ip any any")
        result = _review(_body(*rows), [*range(1, MAX_ACL_ROWS), 2147483647])
        self.assertEqual(result["closure"]["supported_ace_count"], MAX_ACL_ROWS)
        self.assertEqual(result["decision"]["sequence"], 1)
        for body, reason in ((_body(*rows, "2147483648 deny ip any any"), "row_limit_exceeded"),
                             (_body("5 permit ip any any" + " " * 512), "line_limit_exceeded"),
                             (b"X" * (MAX_ACL_BYTES + 1), "body_limit_exceeded")):
            with self.subTest(reason=reason):
                result = _review(body, [1])
                self.assertEqual(result["reason"], reason)
                self.assertIsNone(result["advisory_match"])
        result = _review(_body(*(f"{seq} unsupported" for seq in range(1, 26))), list(range(1, 26)))
        self.assertEqual(result["gap_count"], 25)
        self.assertEqual(len(result["gaps"]), 16)
        self.assertEqual(result["gaps"][0], {"reason": "unsupported_ace", "line": 2})
        self.assertEqual(result["gaps"][-1], {"reason": "unsupported_ace", "line": 17})
        self.assertEqual(result["closure"]["supported_ace_count"], 0)
        self.assertIsNone(result["decision"])

    def test_flow_and_review_request_inputs_are_strict(self):
        body = _body("10 permit ip any any")
        for updates in (
            {"source": "192.0.2.0/24"}, {"source": "0.0.0.0"}, {"source": 1},
            {"source": "127.0.0.1"}, {"source": "192.0.02.1"}, {"source": "2001:db8::1"},
            {"destination": "255.255.255.255"}, {"destination": "224.0.0.1"},
            {"destination": "240.0.0.1"}, {"destination": "198.51.100. 1"}, {"protocol": "ip"},
            {"protocol": "TCP"}, {"protocol": None}, {"source_port": "49001"}, {"source_port": True},
            {"source_port": 65536}, {"destination_port": -1}, {"destination_port": 4403.0},
            {"protocol": "icmp"}, {"destination_port": None}, {"scope": "global"},
        ):
            with self.subTest(updates=updates), self.assertRaises(ValueError):
                _review(body, [10], **updates)
        with self.assertRaises(ValueError):
            explain_ipv4_acl(body, {"protocol": "icmp"}, acl=_NAME)
        for acl in ("150", "LAB IN", "LAB_IN\n", "x" * 65, "", None):
            with self.subTest(acl=acl), self.assertRaises(ValueError):
                explain_ipv4_acl(body, _FLOW, acl=acl)
        for digest in ("x" * 64, "A" * 64, "a" * 63, 42, True):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                explain_ipv4_acl(body, _FLOW, acl=_NAME, expected_sha256=digest)
        for seq in ([10, 10], [20, 10], [True], [0], [-1], [2147483648], [10.0], ["10"],
                    {"10": 10}, "10", [*range(1, MAX_ACL_ROWS + 2)]):
            with self.subTest(seq=seq), self.assertRaises(ValueError):
                explain_ipv4_acl(body, _FLOW, acl=_NAME, expected_sequences=seq)
        with self.assertRaises(ValueError):
            explain_ipv4_acl(body.decode(), _FLOW, acl=_NAME)
        for first, last in ((0, 65535), (65535, 0)):
            with self.subTest(first=first, last=last):
                self.assertEqual(_review(body, [10], source_port=first, destination_port=last)["status"],
                                 "modeled_permit")

    def test_model_has_no_io_or_external_process_dependency(self):
        body = _body("10 permit ip any any")
        with (patch("socket.socket", side_effect=AssertionError("socket")),
              patch("subprocess.Popen", side_effect=AssertionError("process")),
              patch("builtins.open", side_effect=AssertionError("file"))):
            result = _review(body, (10,))
        self.assertEqual(result["status"], "modeled_permit")
        self.assertEqual(result["kind"], "ipv4_acl_evidence")
        self.assertEqual(result["schema_version"], 1)


if __name__ == "__main__":
    unittest.main()
