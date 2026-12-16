"""Independent controls for the saved IOS switchport field gate."""

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.ios_switchport_audit import audit_ios_switchport, ios_switchport_selector


_PORT = "Gi1/0/1"
_LAB = Path(__file__).resolve().parents[1] / "examples" / "switching"
_PAIR = (_LAB / "responses/core-01/switchports.txt").read_bytes()
_SHORT = _PAIR.split(b"\n\n")[0] + b"\n"


def native(body):
    return parse("cisco_ios", "switchports", body)


def check(body=_SHORT, *, port=_PORT, vlan=20, rows=None):
    return audit_ios_switchport(body, native(body) if rows is None else rows, port=port, vlan=vlan)


def frame(name, *, mode="trunk", admin=None, allowed="1,20-29,51,4094", voice="none", flags=2):
    """Synthetic long format. A separate native parse supplies actual rows."""
    admin = admin or mode
    dynamic = admin == "dynamic auto"
    lines = [
        "Name: " + name, "Switchport: Enabled", "Administrative Mode: " + admin, "Operational Mode: " + mode,
        "Administrative Trunking Encapsulation: " + ("negotiate" if dynamic else "dot1q"),
    ]
    if mode != "down":
        lines.append("Operational Trunking Encapsulation: " + ("dot1q" if mode == "trunk" else "native"))
    lines.extend([
        "Negotiation of Trunking: " + ("Off" if admin == "static access" else "On"),
        "Access Mode VLAN: 60 (Lab_60)", "Trunking Native Mode VLAN: 80 (Lab-80)",
        "Administrative Native VLAN tagging: disabled", "Voice VLAN: " + voice,
    ])
    for item in ("host-association", "mapping", "trunk native VLAN", "trunk Native VLAN tagging",
                 "trunk encapsulation", "trunk normal VLANs", "trunk associations", "trunk mappings"):
        value = {"trunk Native VLAN tagging": "enabled", "trunk encapsulation": "dot1q"}.get(item, "none")
        lines.append("Administrative private-vlan " + item + ": " + value)
    lines.extend([
        "Operational private-vlan: none", "Trunking VLANs Enabled: " + allowed, "Pruning VLANs Enabled: 2-1001",
        "Capture Mode Disabled", "Capture VLANs Allowed: ALL", "", "Protected: false",
    ])
    lines.extend(("Unknown unicast blocked: disabled", "Unknown multicast blocked: disabled",
                  "Vepa Enabled: false", "App Interface: false")[:flags])
    lines.append("Appliance trust: none")
    return ("\n".join(lines) + "\n").encode()


class IosSwitchportAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))

    def held(self, out, reason=None, status="unqualified"):
        self.assertEqual((out["status"], out["membership"]), (status, "unknown"), out)
        self.assertIsNone(out["witness"])
        self.assertTrue(out["reason"])
        if reason:
            self.assertEqual(out["reason"], reason)
        self.assertNotIn("private-canary", json.dumps(out))

    def test_shipped_pair_separates_configured_and_operational_modes_and_lines(self):
        out = check(_PAIR, port="Gi1/0/2")
        self.assertEqual(out, {
            "status": "qualified", "membership": "listed", "reason": None, "reason_line": None,
            "raw_count": 2, "parsed_count": 2, "match_count": 1,
            "witness": {
                "row_number": 2, "line_number": 13, "port": "Gi1/0/2", "vlan": 20,
                "admin_mode": "trunk", "admin_mode_line": 15, "mode": "trunk", "mode_line": 16,
                "access_vlan": 1, "access_line": 20, "native_vlan": 1, "native_line": 21,
                "allowed": "1,10,20", "allowed_line": 23, "allowed_end_line": 23,
                "source_field": "trunking_vlans", "source_line": 23, "source_end_line": 23,
            },
        })
        self.assertEqual(out, json.loads(json.dumps(out)))
        self.held(check(_PAIR, port="Gi1/0/3"), "no_captured_match")
        for key in ("access-01", "relay-01"):
            body = (_LAB / "responses" / key / "switchports.txt").read_bytes()
            data = check(body, port="Gi1/0/2")
            self.assertEqual(data["membership"], "unlisted" if key == "access-01" else "listed")

    def test_wrapped_ranges_and_source_span_include_physical_blank_lines(self):
        for ending in (b"\n", b"\r\n", b"\r\r\n"):
            body = b"\n" + _SHORT.replace(b"1,10,20", b"1,10,\n     20-30,72,\n     101,4094")
            body = body.replace(b"\n", ending)
            rows = native(body)
            self.assertEqual(rows[0]["trunking_vlans"], ["1", "10", "20-30", "72", "101", "4094"])
            for vid in (1, 9, 10, 20, 25, 30, 31, 72, 99, 101, 4094):
                out = check(body, vlan=vid, rows=iter(rows))
                self.assertEqual(out["status"], "qualified")
                self.assertEqual(out["membership"], "unlisted" if vid in (9, 31, 99) else "listed")
                self.assertEqual((out["witness"]["source_line"], out["witness"]["source_end_line"]), (12, 14))
                self.assertEqual(out["witness"]["allowed"], "1,10,20-30,72,101,4094")

    def test_configured_access_only_not_native_or_allowed_and_dynamic_auto_is_preserved(self):
        for admin in ("static access", "dynamic auto"):
            body = frame("Fa0/12", mode="static access", admin=admin, allowed="ALL", flags=0)
            for vlan in (1, 60, 80, 4094):
                out = check(body, port="Fa0/12", vlan=vlan)
                self.assertEqual(out["membership"], "listed" if vlan == 60 else "unlisted")
                w = out["witness"]
                self.assertEqual((w["admin_mode"], w["mode"]), (admin, "static access"))
                self.assertEqual((w["source_field"], w["source_line"], w["source_end_line"]), ("access_vlan", 8, 8))
                self.assertEqual(w["allowed"], "ALL")
        trunk = frame("Po12", flags=4)
        for vlan in (20, 60, 80):
            out = check(trunk, port="Po12", vlan=vlan)
            self.assertEqual(out["membership"], "listed" if vlan == 20 else "unlisted")
            self.assertEqual(out["witness"]["port"], "Po12")
            self.assertNotIn("members", out["witness"])
        for vid in (1, 999, 4094):
            self.assertEqual(check(frame(_PORT, allowed="ALL"), vlan=vid)["membership"], "listed")

    def test_down_and_voice_observations_are_preserved_only_as_nonqualifying_context(self):
        body = (frame("Gi1/0/3", mode="down", admin="trunk") +
                frame("Gi1/0/4", mode="static access", voice="21 (VoiceLab)", flags=4) +
                frame(_PORT, flags=3))
        self.held(check(body, port="Gi1/0/3"), "operational_down")
        for vlan in (21, 60, 100):
            self.held(check(body, port="Gi1/0/4", vlan=vlan), "voice_vlan_context")
        out = check(body)
        self.assertEqual((out["membership"], out["witness"]["row_number"]), ("listed", 3))
        self.assertEqual(out["raw_count"], 3)

    def test_native_same_rows_but_conflicting_context_holds(self):
        for original, replacement in (
            (b"Operational Mode: trunk", b"  Operational Mode: static access\nOperational Mode: trunk"),
            (b"Administrative Mode: trunk", b"  Administrative Mode: static access\nAdministrative Mode: trunk"),
            (b"Switchport: Enabled", b"  Switchport: Disabled\nSwitchport: Enabled"),
            (b"Negotiation of Trunking: Off", b"Negotiation of Trunking: On\nNegotiation of Trunking: Off"),
            (b"Trunking Encapsulation: dot1q", b"Trunking Encapsulation: unknown"),
            (b"Enabled: 1,10,20", b"Enabled: 1,10,20\nOperational private-vlan: 20 (active)"),
            (b"Enabled: 1,10,20", b"Enabled: 1,10,20\nTrunking VLANs Active: 1"),
        ):
            altered = _PAIR.replace(original, replacement, 1)
            self.assertEqual(native(altered), native(_PAIR))
            self.held(check(altered))

    def test_no_unreviewed_inactive_variant_member_alias_or_hidden_context(self):
        base = frame(_PORT, flags=4)
        for original, replacement in (
            (b"Mode: trunk", b"Mode: trunk (member of bundle Po12)"),
            (b"Operational Mode: trunk", b"Operational Mode: static access"),
            (b"Access Mode VLAN: 60 (Lab_60)", b"Access Mode VLAN: 60 (Inactive)"),
            (b"80 (Lab-80)", b"80 (Suspended)"),
            (b"Administrative Native VLAN tagging: disabled", b"Administrative Native VLAN tagging: unknown"),
            (b"Operational private-vlan: none", b"Operational private-vlan: 20"),
            (b"Capture Mode Disabled", b"Capture Mode Enabled"),
            (b"Protected: false", b"Protected: true"),
            (b"Unknown multicast blocked: disabled", b"Unknown multicast blocked: enabled"),
            (b"Vepa Enabled: false", b"Vepa Enabled: true"), (b"App Interface: false", b"App Interface: true"),
            (b"Appliance trust: none", b"Appliance trust: private-canary"),
            (b"Access Mode VLAN: 60", b"Access Mode VLAN: 4095"),
            (b"Trunking Native Mode VLAN: 80", b"Trunking Native Mode VLAN: 080"),
            (b"Gi1/0/1", b"Gi1/0/1 Gi1/0/2"),
        ):
            altered = base.replace(original, replacement, 1)
            self.held(check(altered, rows=native(base)))
        for n in range(1, len(base.splitlines())):
            prefix = b"\n".join(base.splitlines()[:n]) + b"\n"
            self.held(check(prefix, rows=native(base)))
        self.held(check(_SHORT + frame("Gi2/0/1")), "mixed_layout")

    def test_list_closure_does_not_accept_none_partial_tokens_ranges_or_unknown_flags(self):
        for value in (b"0", b"4095", b"20,0", b"20,020", b"ALL,20", b"NONE", b"all",
                      b"10-20,20", b"10-20,19-32", b"20-20", b"20-19", b"20,10", b"20,30,30",
                      b"20,", b"20,,30", b"20, 30", b"20,30x", b"20,\n\n    30", b"20\n    30",
                      b"20,\n    private-canary", b"20,\n30", b"20,\n    30,\n    40-,50"):
            self.held(check(_SHORT.replace(b"1,10,20", value), rows=native(_SHORT)))
        for value in (b"20,20", b"20,10", b"NONE", b"20-19"):
            self.held(check(_SHORT.replace(b"1,10,20", value)), "unsupported_vlan_list")

    def test_duplicates_mismatch_extra_row_reorder_and_final_drift_block_the_first_row(self):
        out = check(_PAIR + _SHORT)
        self.held(out, "duplicate_section")
        self.assertEqual(out["match_count"], 2)
        self.held(check(_PAIR + _SHORT, port="Gi1/0/2"), "duplicate_section")
        rows = native(_PAIR)
        for bad in (rows[:1], rows + rows[:1], []):
            self.held(check(_PAIR, rows=bad), "row_count_mismatch", "mismatch")
        self.held(check(_PAIR, rows=reversed(rows)), "row_mismatch", "mismatch")
        for key in rows[-1].keys() | {"extra"}:
            out = check(_PAIR, rows=[rows[0], {**rows[-1], key: "private-canary"}])
            self.held(out, "row_mismatch", "mismatch")
            self.assertEqual(out["reason_line"], 13)
        self.held(check(_PAIR, rows=[rows[0], None]), "row_mismatch", "mismatch")

    def test_exact_selectors_and_bounded_framing_do_not_infer_aliases(self):
        for port in ("Gi1/0/1", "Gi0/1", "Po1", "Te5/0/1", "Fa0/1"):
            self.assertEqual(ios_switchport_selector(port, 1), (port, 1))
        for port in ("GigabitEthernet1/0/1", "gi1/0/1", "Gi1/0/01", "Port-channel1", "Po01", "Po0",
                     "Gi1/0/1\n", "Gi1/0/1.20", " Gi1/0/1", "Gi1/0/１", "Gi1/0/1/1", None, b"Po1"):
            with self.assertRaises(ValueError):
                ios_switchport_selector(port, 1)
        for vlan in (False, 0, 1.1, "20", 4095):
            with self.assertRaises(ValueError):
                ios_switchport_selector(_PORT, vlan)
        for invalid in ("rows", {}, b"", True, None):
            self.held(audit_ios_switchport(_SHORT, invalid, port=_PORT, vlan=20), "invalid_rows")
        for body, reason in (
            (b"", "missing_response"), (_SHORT[:-1], "unterminated_line"),
            (_SHORT + b"\r\r\r\n", "unsupported_bytes"), (_SHORT + b"\xc2\xa0\n", "unsupported_bytes"),
            (_SHORT + b"\x1b[0m\n", "unsupported_bytes"), (_SHORT + b" " * 4097 + b"\n", "line_limit"),
            (b"\n" * ((16 << 20) + 1), "response_limit"),
        ):
            self.held(check(body, rows=native(_SHORT)), reason)
        self.held(check(b"\n", rows=[]), "no_data_rows")

    def test_late_page_error_outranks_early_hold(self):
        def late():
            yield native(_SHORT)[0]
            raise ValueError("stored table mismatch")

        for body in (_SHORT, b"private-canary\n"):
            with self.assertRaisesRegex(ValueError, "stored table mismatch"):
                check(body, rows=late())
