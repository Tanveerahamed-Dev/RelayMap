"""Printed ACL title and direction receipts. All raw examples are fictional."""

from copy import deepcopy
import hashlib
from itertools import repeat
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from relaymap import ios_ip
from relaymap.catalog import parse
from relaymap.ios_acl_reference_audit import audit_ios_acl_reference
from relaymap.engine import Files, run, verify
from relaymap.inventory import inventory
from relaymap.pages import PAGED, PAGE_ROWS, PagedRows, compact

_NAME = "LAB-REVIEW-IN"
_OTHER = "LAB-REVIEW-OUT"
_WRONG = "CONFIDENTIAL-WRONG-LABEL"
_IF = "Vlan701"
_TITLE = b"Vlan701 is up, line protocol is up"
_HEAD = _TITLE + b"\n  Internet address is 192.0.2.171/25\n  MTU is 1472 bytes\n"
_USE_IN = b"  Inbound  access list is LAB-REVIEW-IN\n"
_USE_OUT = b"  Outgoing access list is LAB-REVIEW-OUT\n"
_COMMON_OFF = b"  Inbound Common access list is not set\n"
_GOOD = _HEAD + _USE_OUT + _COMMON_OFF + _USE_IN
_SECOND = (_HEAD.replace(b"Vlan701", b"Port-channel51").replace(b"192.0.2.171", b"198.51.100.61")
           + _USE_IN.replace(_NAME.encode("ascii"), _WRONG.encode("ascii")))


def _projection(body):
    return parse(ios_ip.PROFILE, ios_ip.IP, body), ios_ip.context(body)


def _digest(value):
    return hashlib.sha256(value).hexdigest()


class IosAclReferenceAuditTests(unittest.TestCase):
    def setUp(self):
        self.full = _GOOD + b"\n" + _SECOND
        self.rows, self.contexts = _projection(self.full)

    def _call(self, body=None, rows=None, contexts=None, **choice):
        return audit_ios_acl_reference(
            self.full if body is None else body,
            self.rows if rows is None else rows,
            self.contexts if contexts is None else contexts,
            **({"interface": _IF, "direction": "inbound", "acl_name": _NAME} | choice),
        )

    def _from(self, body, **choice):
        return self._call(body, *_projection(body), **choice)

    def _hold(self, reason, body=None, **choice):
        answer = self._call(body, **choice)
        self.assertEqual(answer["status"], "inconclusive")
        self.assertEqual(answer["reason"], reason)
        self.assertIsNone(answer["observation"])
        return answer

    def test_exact_direction_scope_and_original_body_and_line_receipts(self):
        for eol in (b"\n", b"\r\n", b"\r\r\n"):
            body = self.full.replace(b"\n", eol)
            result = self._from(body)
            self.assertEqual((result["schema_version"], result["kind"], result["status"], result["reason"]),
                             (1, "ios_acl_reference", "recorded_reference", "exact_printed_interface_reference"))
            self.assertEqual(result["source"], {
                "sha256": _digest(body), "byte_count": len(body), "line_count": 11,
                "line_hash_basis": "exact_physical_line_without_terminator",
            })
            self.assertEqual(result["reconciliation"], {
                "raw_sections": 2, "native_rows": 2, "contexts": 2, "matched": True,
            })
            self.assertEqual(result["observation"], {
                "state": "interface", "common_state": "not_set", "native_row": 1,
                "heading_line": 1, "heading_sha256": _digest(_TITLE), "line_number": 6,
                "line_sha256": _digest(_USE_IN[:-1]), "common_line": 5,
                "common_line_sha256": _digest(_COMMON_OFF[:-1]), "matches_requested_name": True,
            })
            for unavailable in ("interface_attachment", "acl_contents", "enforcement", "packet_treatment",
                                "permit_deny", "flow_path", "reachability"):
                self.assertIn(unavailable, result["unestablished"])
            self.assertNotIn("Internet address", repr(result))
            self.assertNotIn(_WRONG, repr(result))

        outgoing = self._call(direction="outgoing", acl_name=_OTHER)["observation"]
        self.assertEqual((outgoing["common_state"], outgoing["line_number"], outgoing["common_line"]),
                         ("unreported", 4, None))
        second = self._call(interface="Port-channel51", acl_name=_WRONG)
        self.assertEqual(second["status"], "recorded_reference")
        self.assertEqual((second["observation"]["native_row"], second["observation"]["line_number"]), (2, 11))

    def test_unset_unreported_common_and_alternate_literal_do_not_substitute(self):
        for raw, state, reason, common in (
            (_HEAD + b"  Inbound access list is not set\n", "not_set", "direction_explicitly_not_set", "unreported"),
            (_HEAD + _USE_OUT, "unreported", "direction_not_reported", "unreported"),
            (_HEAD + _USE_OUT + _COMMON_OFF, "unreported", "direction_not_reported", "not_set"),
            (_HEAD + _COMMON_OFF.replace(b"not set", _NAME.encode("ascii")), "common",
             "common_reference_not_supported", "named"),
            (_HEAD + _COMMON_OFF.replace(b"not set", _NAME.encode("ascii")) + b"  Inbound access list is not set\n",
             "common", "common_reference_not_supported", "named"),
            (_HEAD + _USE_IN.replace(_NAME.encode("ascii"), b"117"), "unsupported_reference",
             "unsupported_reference_value", "unreported"),
            (_HEAD + _USE_IN.replace(_NAME.encode("ascii"), b"permit Any"), "unsupported_reference",
             "unsupported_reference_value", "unreported"),
            (_HEAD + _USE_IN.replace(_NAME.encode("ascii"), b"LAB.REVIEW"), "unsupported_reference",
             "unsupported_reference_value", "unreported"),
        ):
            with self.subTest(reason=reason, common=common):
                out = self._from(raw)
                self.assertEqual((out["status"], out["reason"]), ("inconclusive", reason))
                self.assertTrue(out["reconciliation"]["matched"])
                self.assertEqual((out["observation"]["state"], out["observation"]["common_state"]), (state, common))
                self.assertIsNone(out["observation"]["matches_requested_name"])
        for choice in ({"acl_name": _NAME.lower()}, {"acl_name": _OTHER}, {"direction": "outgoing"}):
            out = self._call(**choice)
            self.assertEqual(out["reason"], "acl_name_does_not_match")
            self.assertFalse(out["observation"]["matches_requested_name"])
        for name in ("vlan701", "Vl701", "Vlan702"):
            result = self._hold("literal_interface_not_in_display", interface=name)
            self.assertTrue(result["reconciliation"]["matched"])
        self.assertEqual(self._call(acl_name=_WRONG)["reason"], "acl_name_does_not_match")

    def test_hidden_acl_like_lines_can_pass_legacy_but_not_this_audit(self):
        for hidden in (
            b"  Inbound ACL stray shadow\n", b"  Outgoing side-policy silently omitted\n",
            b"  IP access group OTHER-REFERENCE\n", b"  Outgoing access List is UNKNOWN-WORD\n",
        ):
            raw = _GOOD + hidden
            rows, context = _projection(raw)
            self.assertEqual((rows, context), _projection(_GOOD))
            actual = self._hold("unrecognized_access_list_line", raw, rows=rows, contexts=context)
            self.assertEqual(actual["reason_line"], 7)
            self.assertNotIn("UNKNOWN-WORD", repr(actual))
        for hidden in (
            b"  Outbound access list is alternate\n", b"  Ingress access-group UNKNOWN\n",
            b"  Common access list is SECONDARY\n", b"  Inbound dynamic/reflective direction note\n",
            b"  IP verify source reachable access-list UNKNOWN\n",
        ):
            self._hold("unrecognized_access_list_line", self.full + hidden)

    def test_duplicate_or_competing_roles_and_malformed_tokens_withhold_the_whole_body(self):
        for tail, reason in (
            (_USE_IN, "duplicate_directional_role"),
            (_COMMON_OFF, "duplicate_directional_role"),
            (_USE_OUT, "duplicate_directional_role"),
            (_GOOD, "duplicate_or_case_alias_interface_heading"),
            (_GOOD.replace(b"Vlan701", b"VLAN701"), "duplicate_or_case_alias_interface_heading"),
        ):
            self._hold(reason, _GOOD + tail)
        for roles in ((_USE_IN + _COMMON_OFF.replace(b"not set", _NAME.encode("ascii"))),
                      (_COMMON_OFF.replace(b"not set", b"LAB-COMMON-CHECK") + _USE_IN)):
            self._hold("competing_interface_and_common_references", _HEAD + roles)
        for value in (b"not", b"set", b"not set truncated", b"ACL-X, ACL-Y", b"ACL-Z trailing metadata"):
            self._hold("unsupported_access_list_value", _HEAD + _USE_IN.replace(_NAME.encode("ascii"), value))
        self._hold("access_list_line_outside_interface", _USE_IN + _GOOD)
        self._hold("unsupported_interface_heading", _GOOD.replace(b"Vlan701", b"Inbound1"))

    def test_catalog_and_saved_context_replay_is_exact_across_all_rows(self):
        late = deepcopy(self.rows)
        late[1]["link_status"] = "down"
        self._hold("native_rows_mismatch", rows=late)
        self._hold("native_rows_mismatch", rows=list(reversed(self.rows)))
        self._hold("native_rows_mismatch", rows=self.rows[:1])
        self._hold("native_rows_mismatch", rows=self.rows + self.rows[:1])
        late_context = deepcopy(self.contexts)
        late_context[1]["inbound_acl"] = "not_set"
        self._hold("saved_contexts_mismatch", contexts=late_context)
        self._hold("saved_contexts_mismatch", contexts=self.contexts + self.contexts[:1])
        self._hold("native_display_not_qualified", self.full + b"  unknown platform diagnostics\n")
        self._hold("native_display_not_qualified", _TITLE + b"\n" + _USE_IN)
        self._hold("invalid_native_rows", rows={"interface": _IF})
        self._hold("invalid_saved_contexts", contexts=42)

    def test_framing_size_bounds_and_paged_late_corruption(self):
        for raw, reason in ((b"", "missing_saved_response"),
                            (_GOOD[:-1], "unterminated_saved_response"),
                            (_GOOD + b"  \x1b[3m\n", "unsupported_body_bytes"),
                            (_GOOD + b"  \x00\n", "unsupported_body_bytes"),
                            (_GOOD + b"  hello\rworld\n", "unsupported_body_bytes"),
                            (_GOOD + b"  hello\xe2\x80\x8bworld\n", "unsupported_body_bytes"),
                            (_GOOD + b"  " + b"x" * 4096 + b"\n", "line_limit_exceeded")):
            self._hold(reason, raw)
        with patch("relaymap.ios_acl_reference_audit.MAX_REFERENCE_BYTES", len(_GOOD) - 1):
            result = self._hold("response_limit_exceeded", _GOOD)
            self.assertIsNone(result["source"]["sha256"])
        with patch("relaymap.ios_acl_reference_audit._MAX_LINES", 5):
            self._hold("physical_line_limit_exceeded", _GOOD)
        with patch("relaymap.ios_acl_reference_audit._MAX_SECTIONS", 2):
            self._hold("native_projection_limit_exceeded", rows=repeat(self.rows[0]))
        with patch("relaymap.ios_acl_reference_audit._MAX_SECTIONS", 1):
            self._hold("section_limit_exceeded", rows=self.rows[:1], contexts=self.contexts[:1])

        def corrupt_rows():
            yield self.rows[0]
            raise ValueError("saved page digest mismatch")

        for raw in (self.full, self.full + b"  Inbound alternate hidden line\n"):
            with self.assertRaisesRegex(ValueError, "saved page digest mismatch"):
                self._call(raw, rows=corrupt_rows())

    def test_optional_native_storage_shape_remains_bound_after_late_changed_line(self):
        body = _GOOD + b"".join(
            _SECOND.replace(b"Port-channel51", f"Vlan{1000 + i}".encode("ascii"))
            for i in range(PAGE_ROWS)
        )
        rows, context = _projection(body)
        bundle = {"results": [{"dataset": ios_ip.IP, "status": "ok", "rows": rows}]}
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        # ip_interfaces is presently inline in the engine. Exercise its
        # accepted iterable contract with the real page codec without changing
        # that production storage choice.
        with patch("relaymap.pages.PAGED", PAGED | {ios_ip.IP}):
            compact(root, 0, bundle, create=True)
        pages = bundle["results"][0]["rows"]
        self.assertTrue(isinstance(pages, PagedRows))
        before = deepcopy(pages.manifest())
        self.assertEqual(self._call(body, rows=pages, contexts=context)["status"], "recorded_reference")
        drift = body[:-len(_WRONG) - 1] + b"UNREVIEWED-NEW-REFERENCE\n"
        self._hold("native_rows_mismatch", drift, rows=pages, contexts=context)
        self.assertEqual(pages.manifest(), before)

    def test_actual_captured_and_verified_native_context_and_deliberate_body_pin_boundary(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        files = folder / "inputs" / "router-lab"
        files.mkdir(parents=True)
        (files / "ip_interfaces.txt").write_bytes(self.full)
        fleet = inventory({"devices": [{"name": "router-lab", "host": "203.0.113.79",
                                       "platform": "cisco_ios", "datasets": ["ip_interfaces"]}]})
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            run(fleet, Files(files.parent), folder / "saved")
            snapshot = verify(folder / "saved")
        native = snapshot["devices"][0]["results"][0]
        self.assertEqual(native["dataset"], ios_ip.IP)
        self.assertEqual(native["status"], "ok")
        raw = (folder / "saved" / "raw" / "0-ip_interfaces.bin").read_bytes()
        self.assertEqual(raw, self.full)
        output = self._call(raw, native["rows"], native["ipv4_context"])
        self.assertEqual(output["status"], "recorded_reference")
        self.assertEqual(output["source"]["sha256"], native["sha256"])
        # Equal normalized values are not equal original bytes. The caller
        # must independently bind the audit source SHA to this saved result.
        changed = self._call(raw.replace(b"\n", b"\r\n"), native["rows"], native["ipv4_context"])
        self.assertEqual(changed["status"], "recorded_reference")
        self.assertNotEqual(changed["source"]["sha256"], native["sha256"])
        self.assertEqual(changed["observation"]["line_sha256"], output["observation"]["line_sha256"])

    def test_invalid_selectors_and_no_live_dependencies(self):
        for choice in ({"interface": "no label"}, {"interface": "Inbound1"}, {"interface": "Vlan../701"},
                       {"acl_name": "125"}, {"acl_name": "not"}, {"acl_name": "two values"},
                       {"direction": "outbound"}, {"direction": "Inbound"}, {"direction": None}):
            with self.subTest(choice=choice), self.assertRaises(ValueError):
                self._call(**choice)
        with (patch("socket.socket", side_effect=AssertionError("socket")),
              patch("subprocess.Popen", side_effect=AssertionError("process"))):
            self.assertEqual(self._call()["status"], "recorded_reference")


if __name__ == "__main__":
    unittest.main()
