"""Generated lab captures: use the real native projection; never open a socket."""

from pathlib import Path
import json
import unittest
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.port_status_audit import audit_port_status, port_status_selector


IOS = "cisco_ios"
NX = "cisco_nxos"
_DEMO = Path(__file__).resolve().parents[1] / "examples" / "demo" / "responses"
_IOS_TITLE = b"Port      Name               Status       Vlan       Duplex  Speed Type\n"


def nx_title(wide=False):
    ruler = "-" * 80 + "\n"
    title = ("Port".ljust(17 if wide else 14) + "Name").ljust(33)
    return (ruler + title + "Status    Vlan      Duplex  Speed   Type\n" + ruler).encode()


def ios(port="Gi2/0/3", name="private-canary", state="connected", vlan="83", duplex="a-full",
        speed="a-1000", kind="10/100/1000BaseTX"):
    return (port.ljust(10) + name.ljust(19) + state.ljust(13) + vlan.ljust(11) +
            duplex.rjust(6) + " " + speed.rjust(6) + (" " + kind if kind else "") + "\n").encode()


def nx(port="Eth2/3", name="private-canary", state="connected", vlan="trunk", duplex="full",
       speed="1000", kind="1000base-T", *, wide=False):
    left = port.ljust(17 if wide and not port.startswith("Vlan") else 14) + name
    return (left.ljust(33) + state.ljust(10) + vlan.ljust(10) + duplex.ljust(8) +
            speed.ljust(8) + kind + "\n").encode()


def native(profile, body):
    return parse(profile, "ports", body)


def check(profile, body, port=None, *, rows=None):
    if port is None:
        port = "Gi2/0/3" if profile == IOS else "Eth2/3"
    return audit_port_status(profile, body, native(profile, body) if rows is None else rows, port=port)


_IOS = _IOS_TITLE + ios() + b"\n" + ios("Fa0/5", "", "disabled", "301", "auto", "auto", "10/100BaseTX")
_NX = nx_title() + nx() + nx("Eth2/4", "--", "notconnec", "routed", "auto", "auto", "--")
_NX_MIXED = (nx_title(True) + nx("mgmt0", "--", "connected", "routed", "full", "a-1000", "--", wide=True) +
             nx("Eth2/3", "--", "disabled", "routed", "auto", "auto", "QSFP-H40G-A", wide=True) +
             nx("Po81", "--", "noOperMem", "routed", "auto", "auto", "--", wide=True) +
             nx("Po82", "--", "connected", "115", "full", "a-10G", "--", wide=True) +
             nx("Lo17", "--", "connected", "routed", "auto", "auto", "--", wide=True) +
             nx("Vlan115", "--", "down", "routed", "auto", "auto", "--", wide=True))


class PortStatusAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))

    def held(self, out, reason=None, status="unqualified"):
        self.assertEqual(out["status"], status, out)
        self.assertTrue(out["reason"])
        if reason:
            self.assertEqual(out["reason"], reason)
        self.assertIsNone(out["witness"])
        self.assertNotIn("private-canary", json.dumps(out))

    def test_keyword_inside_name_is_not_a_status_or_vlan_even_if_native_accepted(self):
        for name, projected in (("disabled 10", "disabled"), ("notconnect 3", "notconnect"),
                                ("connected 1", "connected"), ("label connected", "connected")):
            body = _IOS_TITLE + ios(name=name)
            rows = native(IOS, body)
            self.assertNotEqual(rows[0]["name"], name)
            self.assertEqual(rows[0]["status"], projected)
            if name != "label connected":
                self.assertNotEqual(rows[0]["vlan_id"], "83")
            out = check(IOS, body, rows=iter(rows))
            self.held(out, "row_mismatch", "mismatch")
            self.assertEqual(out["reason_line"], 2)
        # Same description on Nexus is a normal name when all fields agree.
        out = check(NX, nx_title() + nx(name="disabled 10"))
        self.assertEqual(out["witness"]["status"], "connected")
        self.assertNotIn("disabled", json.dumps(out))

    def test_shipped_demo_positive_and_same_width_name_change(self):
        floor = (_DEMO / "floor-02" / "ports.txt").read_bytes()
        core = (_DEMO / "core-01" / "ports.txt").read_bytes()
        self.assertEqual(check(IOS, floor, "Gi1/0/1")["witness"]["status"], "notconnect")
        good = check(IOS, floor, "Gi1/0/2")
        self.assertEqual(good["witness"]["line_number"], 3)
        self.assertEqual(good["witness"]["vlan_id"], "20")
        self.assertEqual(check(NX, core, "Eth1/1")["witness"]["line_number"], 4)
        altered = floor.replace(b"workstation-02", b"disabled 10   ")
        self.assertEqual(len(altered), len(floor))
        self.assertEqual(native(IOS, altered)[1]["status"], "disabled")
        for port in ("Gi1/0/1", "Gi1/0/2", "Gi1/0/24"):
            out = check(IOS, altered, port)
            self.held(out, "row_mismatch", "mismatch")
            self.assertEqual(out["reason_line"], 3)

    def test_preserve_disabled_and_notconnec_literally_under_supported_newlines(self):
        for ending in (b"\n", b"\r\n", b"\r\r\n"):
            out = check(IOS, (b"\n" + _IOS).replace(b"\n", ending), "Fa0/5")
            self.assertEqual(out, {
                "status": "qualified", "reason": None, "reason_line": None, "header_line": 2,
                "parsed_count": 2, "raw_count": 2, "match_count": 1,
                "witness": {"row_number": 2, "line_number": 5, "port": "Fa0/5", "status": "disabled",
                            "vlan_id": "301", "duplex": "auto", "speed": "auto", "type": "10/100BaseTX"},
            })
            other = check(NX, _NX.replace(b"\n", ending), "Eth2/4")
            self.assertEqual(other["header_line"], 2)
            self.assertEqual(other["witness"]["line_number"], 5)
            self.assertEqual(other["witness"]["status"], "notconnec")
            self.assertEqual(other["witness"]["type"], "--")
        for profile, body in ((IOS, _IOS), (NX, _NX)):
            out = check(profile, body)
            self.assertEqual(out["status"], "qualified")
            self.assertEqual(json.loads(json.dumps(out)), out)
            self.assertNotIn("name", out["witness"])
            self.assertNotIn("private-canary", json.dumps(out))

    def test_explicit_context_can_shift_ordinals_but_not_determine_another_port(self):
        out = check(NX, _NX_MIXED, "Po81")
        self.assertEqual(out["raw_count"], 6)
        self.assertEqual(out["witness"]["row_number"], 3)
        self.assertEqual(out["witness"]["line_number"], 6)
        self.assertEqual(out["witness"]["status"], "noOperMem")
        self.assertEqual(check(NX, _NX_MIXED, "Po82")["witness"]["speed"], "a-10G")
        self.assertEqual(check(NX, _NX_MIXED)["witness"]["status"], "disabled")
        self.held(check(NX, _NX_MIXED, "Po9"), "no_captured_match")
        for bad in (b"Vlan000", b"Vlan9999", b"Vlan115.2"):
            changed = _NX_MIXED.replace(b"Vlan115", bad)
            self.held(check(NX, changed, rows=native(NX, _NX_MIXED)))
        nve = nx("nve1", "--", "connected", "--", "auto", "auto", "--")
        self.assertEqual(check(NX, _NX + nve)["status"], "qualified")
        self.held(check(NX, _NX + nve.replace(b"connected", b"disabled ")), "unsupported_context")

    def test_only_reviewed_logical_ios_row_can_end_at_speed(self):
        data = _IOS_TITLE + ios("Po81", "", "connected", "trunk", kind="")
        obj = check(IOS, data, "Po81")
        self.assertEqual(obj["status"], "qualified")
        self.assertEqual(obj["witness"]["type"], "")
        self.held(check(IOS, data.replace(b"trunk", b"83   "), "Po81"), "unsupported_bundle_row")
        self.held(check(IOS, _IOS_TITLE + ios(kind="")), "unsupported_type")
        self.held(check(NX, nx_title() + nx(kind="")), "unsupported_type")

    def test_shifted_columns_and_hidden_title_or_ruler_block_whole_body(self):
        for changed in (_NX + nx_title(), _NX + nx_title().splitlines(keepends=True)[1],
                        _NX + b"---\n", _NX + b"-" * 80 + b"\n", _NX[:-1]):
            self.assertEqual(native(NX, changed), native(NX, _NX))
            self.held(check(NX, changed))
        for profile, body in ((IOS, _IOS), (NX, _NX)):
            rows = native(profile, body)
            for changed in (body.replace(b"private-canary", b" private-canary"),
                            body.replace(b"private-canary", b"private\tcanary"),
                            body.replace(b"Duplex", b"Duplex "),
                            body.replace(b"connected", b" connected"),
                            body + b"private-canary\n", body + body, body + b"    orphan\n"):
                self.held(check(profile, changed, rows=rows))
        self.held(check(NX, _NX.replace(nx_title(), nx_title(True)), rows=native(NX, _NX)))

    def test_unknown_markers_suffixes_and_out_of_range_values_are_not_opaque_media(self):
        for profile, title, render in ((IOS, _IOS_TITLE, ios), (NX, nx_title(), nx)):
            original = native(profile, title + render())
            for field, value in (("vlan", "0"), ("vlan", "4095"), ("vlan", "3,4"), ("vlan", "010"),
                                 ("vlan", "private"), ("state", "unknown"), ("speed", "x"),
                                 ("duplex", "extra"), ("kind", "private-canary"), ("kind", "-- unknown")):
                self.held(check(profile, title + render(**{field: value}), rows=original))
            for suffix in (b" private-canary", b"\t1000", b" E", b": TD"):
                changed = title + render()[:-1] + suffix + b"\n"
                self.held(check(profile, changed, rows=original))
        self.held(check(IOS, _IOS_TITLE + ios(kind="10/100/1000BaseT")), "unsupported_type")
        self.held(check(NX, nx_title() + nx(kind="SFP-H10GB-C")), "unsupported_type")
        self.assertEqual(check(NX, nx_title() + nx(kind="SFP-H25GB-CU1M", speed="25G"))["status"], "qualified")

    def test_duplicate_selected_or_unrelated_label_never_collapses_to_first_row(self):
        for profile, data, render, foreign in ((IOS, _IOS, ios, "Fa0/5"), (NX, _NX, nx, "Eth2/4")):
            for port, count in ((None, 2), (foreign, 1)):
                out = check(profile, data + (render() if not port else render(port)))
                self.held(out, "duplicate_port")
                self.assertEqual(out["match_count"], count)
        self.held(check(IOS, _IOS_TITLE, rows=[]), "no_data_rows")
        self.held(check(NX, nx_title(), rows=[]), "no_data_rows")

    def test_every_native_field_order_and_row_is_bound_even_after_selection(self):
        for profile, data in ((IOS, _IOS), (NX, _NX)):
            rows = native(profile, data)
            for key in set(rows[1]) | {"extra"}:
                altered = [rows[0], {**rows[1], key: "private-canary"}]
                out = check(profile, data, rows=iter(altered))
                self.held(out, "row_mismatch", "mismatch")
                self.assertEqual(out["reason_line"], 4 if profile == IOS else 5)
            for altered in (rows[:1], rows + rows, []):
                self.held(check(profile, data, rows=altered), "row_count_mismatch", "mismatch")
            for altered in (reversed(rows), [rows[0], None]):
                self.held(check(profile, data, rows=altered), "row_mismatch", "mismatch")

    def test_exact_selectors_not_aliases_and_no_implicit_platform(self):
        for profile, valid in ((IOS, ("Po12", "Gi2/0/3", "Fa0/1")), (NX, ("Po12", "Eth2/3"))):
            for port in valid:
                self.assertEqual(port_status_selector(profile, port), port)
            for port in ("Po012", "Po12\n", "mgmt0", "Lo17", "Vlan115", "nve1", "Po０", "Gi01/0/2",
                         "Gi1/00/2", "GigabitEthernet2/0/3", "Ethernet2/3", "Eth1/1/1", "po1", None, 1, True):
                with self.assertRaises(ValueError):
                    port_status_selector(profile, port)
        for profile, port in (("arista_eos", "Po1"), (IOS, "Eth2/3"), (NX, "Gi2/0/3"), (None, "Po1"), ([], "")):
            with self.assertRaises(ValueError):
                port_status_selector(profile, port)

    def test_bounded_inputs_terminal_framing_and_late_storage_integrity(self):
        rows = native(IOS, _IOS)
        for body, reason in ((b"", "missing_response"), (_IOS[:-1], "unterminated_line"),
                             (_IOS + b"\r\r\r\n", "unsupported_bytes"), (_IOS + b"\xc2\xa0\n", "unsupported_bytes"),
                             (_IOS + b"\x1b[1m\n", "unsupported_bytes"), (_IOS + b" " * 4097 + b"\n", "line_limit"),
                             (b"\n" * ((16 << 20) + 1), "response_limit")):
            self.held(check(IOS, body, rows=rows), reason)
        with patch("relaymap.port_status_audit._PORT_LIMIT", 1):
            self.held(check(IOS, _IOS, rows=rows), "port_limit")
        for bad in (None, True, {}, b"", "rows"):
            self.held(audit_port_status(IOS, _IOS, bad, port="Gi2/0/3"), "invalid_rows")

        def late():
            yield rows[0]
            raise ValueError("bad storage page")

        for body in (_IOS, b"malformed\n"):
            with self.assertRaisesRegex(ValueError, "bad storage page"):
                check(IOS, body, rows=late())
