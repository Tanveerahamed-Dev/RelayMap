"""Public Nexus saved-table controls; no collection or external device."""

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.nxos_switchport_audit import (
    audit_nxos_switchport, nxos_ethernet_pair, nxos_switchport_selector,
)


_ROOT = Path(__file__).resolve().parents[1] / "examples" / "switching"
_SINGLE = (_ROOT / "responses/nexus-01/switchports.txt").read_bytes()
_PAIR = (_ROOT / "per-vlan/responses/leaf-02/switchports.txt").read_bytes()
_PORT = "Ethernet1/1"


def native(body):
    return parse("cisco_nxos", "switchports", body)


def check(body=_SINGLE, *, port=_PORT, vlan=20, rows=None):
    return audit_nxos_switchport(body, native(body) if rows is None else rows, port=port, vlan=vlan)


def section(name, *, style="short", mode="trunk", monitor="Not enabled"):
    """Independent lab rows with a native VLAN not in the selected trunk list."""
    lines = ["Name: " + name, "Switchport: Enabled", "Switchport Monitor: " + monitor]
    if style == "voice":
        lines.append("Switchport Isolated : Not enabled")
    if style in ("voice", "bridge"):
        lines.extend("Switchport Block " + kind + ": Not enabled" for kind in ("Multicast", "Unicast"))
    lines.extend(["Operational Mode: " + mode, "Access Mode VLAN: 40 (Local-40)",
                  "Trunking Native Mode VLAN: 50 (Native_50)", "Trunking VLANs Allowed: 1,10-20,77,4094"])
    if style in ("short", "voice"):
        lines.append("Voice VLAN: none")
    if style == "voice":
        lines.append("Extended Trust State : not trusted [COS = 0]")
    if style == "fabric":
        lines.append("FabricPath Topology List Allowed: 0")
    if style != "short":
        for role in ("host-association", "mapping"):
            for order in ("primary", "secondary"):
                lines.append(f"Administrative private-vlan {order} {role}: none")
        for field in ("native VLAN", "encapsulation", "normal VLANs", "private VLANs"):
            value = "dot1q" if field == "encapsulation" else "none"
            lines.append(f"Administrative private-vlan trunk {field}: {value}")
        lines.append("Operational private-vlan: none")
    if style == "bridge":
        lines.append("Virtual Ethernet Bridge Forwarding : Disabled")
    return ("\n  ".join(lines) + "\n").encode()


class NexusSwitchportAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))

    def held(self, result, reason=None, status="unqualified"):
        self.assertEqual(result["status"], status, result)
        self.assertIsNone(result["witness"])
        self.assertEqual(result["membership"], "unknown")
        self.assertTrue(result["reason"])
        if reason:
            self.assertEqual(result["reason"], reason)
        self.assertNotIn("private-canary", json.dumps(result))

    def test_shipped_short_trunk_literal_and_full_field_coordinates(self):
        self.assertEqual(check(), {
            "status": "qualified", "reason": None, "reason_line": None,
            "raw_count": 1, "parsed_count": 1, "match_count": 1, "membership": "listed",
            "witness": {
                "row_number": 1, "line_number": 1, "port": _PORT, "vlan": 20,
                "mode": "trunk", "mode_line": 4, "access_vlan": 1, "access_line": 5,
                "native_vlan": 20, "native_line": 6, "allowed": "10,20", "allowed_line": 7,
                "source_field": "trunking_vlans", "source_line": 7,
            },
        })
        result = check(vlan=1)
        self.assertEqual((result["status"], result["membership"]), ("qualified", "unlisted"))
        self.assertEqual(result, json.loads(json.dumps(result)))
        self.held(check(port="Ethernet2/1"), "no_captured_match")

    def test_blank_lines_crlf_and_one_based_physical_source_in_second_row(self):
        for ending in (b"\n", b"\r\n", b"\r\r\n"):
            body = b"\n\n" + _PAIR.replace(b"Name: Ethernet1/2", b"\nName: Ethernet1/2")
            result = check(body.replace(b"\n", ending), port="Ethernet1/2")
            self.assertEqual((result["raw_count"], result["parsed_count"]), (2, 2))
            witness = result["witness"]
            self.assertEqual((witness["row_number"], witness["line_number"], witness["source_line"]), (2, 12, 18))

    def test_access_uses_only_access_field_and_trunk_only_complete_allowed_list(self):
        for style in ("short", "fabric", "voice", "bridge"):
            for mode in ("trunk", "access"):
                body = section("Ethernet3/7/1", style=style, mode=mode)
                rows = native(body)
                for vlan in (1, 9, 10, 11, 20, 21, 40, 50, 77, 4094):
                    out = check(body, port="Ethernet3/7/1", rows=iter(rows), vlan=vlan)
                    listed = vlan in (1, 10, 11, 20, 77, 4094) if mode == "trunk" else vlan == 40
                    self.assertEqual(out["status"], "qualified")
                    self.assertEqual(out["membership"], "listed" if listed else "unlisted")
                    witness = out["witness"]
                    field, line_key = (("access_vlan", "access_line") if mode == "access" else
                                       ("trunking_vlans", "allowed_line"))
                    self.assertEqual((witness["source_field"], witness["source_line"]), (field, witness[line_key]))

    def test_monitors_and_uncreated_vlans_are_context_not_positive_membership(self):
        monitor = section(_PORT, style="bridge", monitor="Enabled")
        pair = monitor + section("port-channel42", style="bridge")
        self.held(check(pair), "monitor_port")
        self.assertEqual(check(pair, port="port-channel42")["membership"], "listed")
        for original in (b"Local-40", b"Native_50"):
            data = section(_PORT, style="voice").replace(original, b"Vlan not created")
            self.held(check(data), "vlan_not_created")
        self.held(check(_SINGLE.replace(b"Switchport: Enabled", b"Switchport: Disabled")), "disabled_switchport")

    def test_actual_native_projection_silently_collapses_five_distinct_ambiguities(self):
        for clean, altered, expected in (
            (b"Operational Mode: trunk", b"Operational Mode: access\n  Operational Mode: trunk", "duplicate_field"),
            (b"Switchport: Enabled", b"Switchport: Disabled\n  Switchport: Enabled", "duplicate_field"),
            (b"Ethernet1/1", b"Ethernet1/1 Ethernet1/2", "unsupported_name"),
            (b"Allowed: 10,20", b"Allowed: 10,20 30", "unsupported_vlan_list"),
            (b"Allowed: 10,20", b"Allowed: none\n  Trunking VLANs Allowed: 10,20", "duplicate_field"),
        ):
            body = _SINGLE.replace(clean, altered)
            self.assertEqual(native(body), native(_SINGLE))
            self.held(check(body), expected)
        for tail in (b"private-canary\n", b"  New flag: private-canary\n", b"  Administrative Mode: access\n"):
            self.assertEqual(native(_SINGLE + tail), native(_SINGLE))
            self.held(check(_SINGLE + tail))

    def test_never_promote_a_partial_or_unknown_long_form_to_short(self):
        for style in ("fabric", "bridge", "voice"):
            body = section(_PORT, style=style)
            for trimmed in range(1, len(body.splitlines())):
                prefix = b"\n".join(body.splitlines()[:trimmed]) + b"\n"
                self.held(check(prefix, rows=native(body)))
            for value in (b"trunk native VLAN: 800", b"primary mapping: 8"):
                original = value.split(b":")[0] + b": none"
                changed = body.replace(original, value)
                self.assertEqual(native(body), native(changed))
                self.held(check(changed), "unsupported_context")
        self.held(check(_SINGLE + section("Ethernet1/4", style="voice")), "mixed_layout")

    def test_unknown_operational_flag_or_hidden_voice_scope_is_never_membership(self):
        for original, replacement in (
            (b"Monitor: Not enabled", b"Monitor: Unknown"), (b"Switchport: Enabled", b"Switchport: Other"),
            (b"Operational Mode: trunk", b"Operational Mode: down"), (b"Voice VLAN: none", b"Voice VLAN: 20"),
            (b"VLAN: 20 (Research)", b"VLAN: 20 (Research) private-canary"),
            (b"VLAN: 20 (Research)", b"VLAN: 4095 (name)"), (b"VLAN: 20 (Research)", b"VLAN: 020 (name)"),
            (b"VLAN: 20 (Research)", b"VLAN: 20 ()"), (b"Voice VLAN: none\n", b""),
        ):
            self.held(check(_SINGLE.replace(original, replacement), rows=native(_SINGLE)))

    def test_vlan_list_cannot_skip_an_invalid_trailer_or_invent_empty_semantics(self):
        for raw in ("0", "4095", "10,020", "all", "none", "10,20,21,", "10,20-20", "10-20,20",
                    "10,20-10", "10,20,19", "10,20,20", "10,20,20-31", "10,20-30,22-35",
                    "10,20--22", "10,20,30+", "10,20 private-canary", "10,20, 30", "10,20,1-4095"):
            self.held(check(_SINGLE.replace(b"10,20", raw.encode())), "unsupported_vlan_list")

    def test_duplicates_anywhere_and_wrong_native_order_or_count_invalidate_witness(self):
        duplicate = _PAIR + _SINGLE
        out = check(duplicate)
        self.held(out, "duplicate_section")
        self.assertEqual((out["reason_line"], out["match_count"]), (17, 2))
        self.held(check(duplicate, port="Ethernet1/2"), "duplicate_section")
        rows = native(_PAIR)
        for bad in (rows[:1], rows + rows[:1], []):
            self.held(check(_PAIR, rows=bad), "row_count_mismatch", "mismatch")
        self.held(check(_PAIR, rows=reversed(rows)), "row_mismatch", "mismatch")
        for key in rows[-1].keys() | {"extra"}:
            out = check(_PAIR, rows=[rows[0], {**rows[-1], key: "private-canary"}])
            self.held(out, "row_mismatch", "mismatch")
            self.assertEqual(out["reason_line"], 9)
        self.held(check(_PAIR, rows=[rows[0], None]), "row_mismatch", "mismatch")

    def test_bounds_late_drift_and_iterator_errors_not_hidden_by_bad_first_line(self):
        rows = native(_SINGLE)
        for body, reason in (
            (_SINGLE[:-1], "unterminated_line"), (_SINGLE + b"\r\r\r\n", "unsupported_bytes"),
            (_SINGLE + b"\x1b[0m\n", "unsupported_bytes"), (_SINGLE + b"\xc2\xa0\n", "unsupported_bytes"),
            (_SINGLE + b" " * 4097 + b"\n", "line_limit"), (b"\n" * ((16 << 20) + 1), "response_limit"),
            (b"", "missing_response"), ("raw", "missing_response"),
        ):
            self.held(check(body, rows=rows), reason)
        self.held(check(b"\n", rows=[]), "no_data_rows")
        for invalid in (True, "rows", {}, None, 18, b""):
            self.held(audit_nxos_switchport(_SINGLE, invalid, port=_PORT, vlan=20), "invalid_rows")

        def late_error():
            yield from rows
            raise ValueError("storage mismatch")

        for body in (_SINGLE, b"invalid\n"):
            with self.assertRaisesRegex(ValueError, "storage mismatch"):
                check(body, rows=late_error())
        body = b"".join(section(f"Ethernet4/{n}") for n in range(1, 1031))
        many = native(body)
        self.assertEqual(check(body, rows=iter(many), port="Ethernet4/1030")["witness"]["row_number"], 1030)
        many[-1]["access_vlan"] = "90"
        self.held(check(body, rows=iter(many), port="Ethernet4/1"), "row_mismatch", "mismatch")

    def test_selectors_and_interface_pairing_are_separate_and_exact(self):
        for part in ("1/1", "101/47", "9999/9999"):
            self.assertTrue(nxos_ethernet_pair("Eth" + part, "Ethernet" + part))
            self.assertFalse(nxos_ethernet_pair("Eth" + part, "Ethernet" + part + "1"))
            self.assertFalse(nxos_ethernet_pair("Ethernet" + part, "Eth" + part))
        for part in ("", "0/1", "01/2", "1/01", "1/2/3", "1/2.3", "1/2 ", "1/2\n", "１/２"):
            self.assertFalse(nxos_ethernet_pair("Eth" + part, "Ethernet" + part))
        for short, full in (("Po7", "port-channel7"), ("eth1/1", _PORT), ("Eth1/1", "ethernet1/1"),
                            (b"Eth1/1", _PORT), ("Eth1/1", [_PORT]), (None, None)):
            self.assertFalse(nxos_ethernet_pair(short, full))
        for port in ("Ethernet1/5", "Ethernet1/1/1", "port-channel79"):
            self.assertEqual(nxos_switchport_selector(port, 4094), (port, 4094))
        for value in ("Eth1/1", "ethernet1/1", "Ethernet1/1.1", "Ethernet01/2", "Ethernet0/1",
                      "Ethernet1/1\n", "Po7", "port-channel07", "", None, True):
            with self.assertRaises(ValueError):
                nxos_switchport_selector(value, 20)
        for value in (False, 0, 20.0, "20", 4095):
            with self.assertRaises(ValueError):
                nxos_switchport_selector(_PORT, value)
