"""Offline STP port receipts use synthetic rows and the real catalog parser."""

import json
from pathlib import Path
import unittest
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.stp_port_audit import audit_stp_port, stp_port_selector
from relaymap.switch_tables import tree_headers


IOS = "cisco_ios"
NX = "cisco_nxos"
_EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "switching"


def row(port, role, status, number, *, cost=4, priority=128, kind="P2p", wide=False):
    label = port.ljust(20 if wide else 17)
    return f"{label}{role} {status} {cost:<9} {str(priority) + '.' + str(number):<8} {kind}\n".encode()


def section(profile, vlan=17, *, full=True, ports=None):
    ios = profile == IOS
    protocol = "ieee" if ios else "rstp"
    short = "Gi2/0/" if ios else "Eth2/"
    long = "GigabitEthernet2/0/" if ios else "Ethernet2/"
    width = 19 if ios else 16
    timers = "             Hello Time  2 sec  Max Age 20 sec  Forward Delay 15 sec"
    lines = [
        f"VLAN{vlan:04d}", f"  Spanning tree enabled protocol {protocol}",
        f"  Root ID    Priority    {32768 + vlan}", "             Address     0200.0abc.0001",
    ]
    if full or not ios:
        lines.extend(("             Cost        12", f"             Port        11 ({long}7)", timers))
    if full:
        lines.extend(("", f"  Bridge ID  Priority    {36864 + vlan}  (priority 36864 sys-id-ext {vlan})",
                      "             Address     0200.0abc.0002", timers))
        if ios:
            lines.append("             Aging Time  300 sec")
    lines.extend(("", "Interface".ljust(width + 1) + "Role Sts Cost      Prio.Nbr Type",
                  "-" * width + " ---- --- --------- -------- " + "-" * 32))
    if ports is None:
        ports = row(short + "7", "Root", "FWD", 11, wide=ios)
        ports += row(short + "8", "Altn", "BLK", 12, wide=ios)
        ports += row(short + "9", "Desg", "FWD", 13, wide=ios)
    return ("\n".join(lines) + "\n").encode() + ports


def native(profile, key, body):
    return parse(profile, key, body)


def check(profile, key, body, *, vlan=17, port=None, rows=None):
    if port is None:
        port = "Gi2/0/8" if profile == IOS else "Eth2/8"
    rows = native(profile, key, body) if rows is None else rows
    return audit_stp_port(profile, key, body, rows, port=port, vlan=vlan)


_SINGLE = section(IOS)
_LEAF = section(NX)
_FULL = section(IOS, 24) + b"\n\n" + _SINGLE


class StpPortAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))

    def held(self, report, reason=None, status="unqualified"):
        self.assertEqual(report["status"], status, report)
        self.assertTrue(report["reason"])
        if reason is not None:
            self.assertEqual(report["reason"], reason)
        self.assertIsNone(report["witness"])
        self.assertNotIn("private-canary", json.dumps(report))

    def test_whole_ios_later_section_physical_line_and_global_native_ordinal(self):
        for ending in (b"\n", b"\r\n", b"\r\r\n"):
            data = _FULL.replace(b"\n", ending)
            rows = native(IOS, "stp", data)
            out = check(IOS, "stp", data, rows=iter(rows))
            self.assertEqual(out, {
                "status": "qualified", "reason": None, "reason_line": None, "raw_count": 6,
                "parsed_count": 6, "section_count": 2, "match_count": 1,
                "witness": {"vlan_line": 21, "protocol_line": 22, "header_line": 34,
                            "row_number": 5, "line_number": 37, "protocol": "ieee", "vlan_id": "17",
                            "interface": "Gi2/0/8", "role": "Altn", "status": "BLK", "cost": "4",
                            "port_priority": "128", "port_id": "12", "type": "P2p"},
            })
            self.assertEqual(out, json.loads(json.dumps(out)))
            first = check(IOS, "stp", data, rows=rows, vlan=24)
            self.assertEqual(first["witness"]["row_number"], 2)
            self.assertEqual(first["witness"]["vlan_line"], 1)
            self.assertEqual(first["witness"]["vlan_id"], "24")
        self.held(check(IOS, "stp", _FULL, vlan=1), "no_captured_vlan")
        self.held(check(IOS, "stp", _FULL, port="Gi2/0/17"), "no_captured_match")

    def test_actual_lab_same_literal_port_opposite_recorded_states_by_vlan(self):
        folder = _EXAMPLES / "per-vlan" / "responses" / "leaf-02"
        for vid, role, status, ordinal in ((10, "Altn", "BLK", 2), (20, "Root", "FWD", 2)):
            data = (folder / f"stp.{vid}.txt").read_bytes()
            out = check(NX, f"stp.{vid}", data, vlan=vid, port="Eth1/2")
            self.assertEqual(out["status"], "qualified")
            item = out["witness"]
            self.assertEqual((item["role"], item["status"], item["row_number"]), (role, status, ordinal))
            self.assertEqual((item["port_id"], item["protocol"]), ("178", "rstp"))
            self.assertEqual(data.splitlines()[item["line_number"] - 1].split()[0], b"Eth1/2")
            self.assertNotIn("forwarding", out)
        body = (_EXAMPLES / "responses" / "access-01" / "stp.txt").read_bytes()
        out = check(IOS, "stp", body, vlan=10, port="Gi1/0/1")
        self.assertEqual((out["witness"]["status"], out["witness"]["type"]), ("BLK", "Shr"))
        self.assertEqual(out["section_count"], 2)

    def test_scoped_one_section_and_no_nexus_whole_dataset_fallback(self):
        rows = native(IOS, "stp", _FULL)
        self.held(check(IOS, "stp.17", _FULL, rows=rows), "vlan_scope_mismatch")
        self.held(check(IOS, "stp.24", _FULL, rows=rows, vlan=24), "vlan_scope_mismatch")
        self.held(check(IOS, "stp", _SINGLE + _SINGLE, rows=rows), "duplicate_vlan_section")
        only = native(NX, "stp.17", _LEAF)
        for wrong in ("stp", "stp.017", "stp.18", "stp_roots", 17, None):
            self.held(check(NX, wrong, _LEAF, rows=only))
        self.held(check(NX, "stp.17", _LEAF + _LEAF, rows=only), "duplicate_vlan_section")
        self.held(check(NX, "stp.17", _LEAF.replace(b"VLAN0017", b"VLAN0018"), rows=only),
                  "vlan_scope_mismatch")
        self.assertEqual(check(IOS, "stp.17", _SINGLE)["status"], "qualified")
        self.assertEqual(check(NX, "stp.17", _LEAF)["status"], "qualified")

    def test_changed_header_can_pass_native_and_original_tree_check_but_not_audit(self):
        key = "stp.17"
        baseline = native(NX, key, _LEAF)
        for before, after, reason in (
            (b"Ethernet2/7", b"Ethernet2/8", "root_port_mismatch"),
            (b"11 (Ethernet", b"12 (Ethernet", "root_port_mismatch"),
            (b"Cost        12", b"Cost        1", "root_cost_contradiction"),
            (b"32785", b"32786", "root_priority_scope_mismatch"),
            (b"sys-id-ext 17", b"sys-id-ext 18", "bridge_priority_scope_mismatch"),
            (b"Address     0200.0abc.0002", b"Address     0200.0abc.0001", "unsupported_bridge_identity"),
            (b"  Root ID", b"  private-canary\n  Root ID", None),
            (b"  Address", b"  Address     0200.0abc.0033\n             Address", None),
            (b"  Hello Time", b"  Hello Time  1 sec\n             Hello Time", None),
            (b"----- ", b"---- ", "unsupported_table_ruler"),
        ):
            changed = _LEAF.replace(before, after, 1)
            self.assertNotEqual(changed, _LEAF)
            rows = native(NX, key, changed)
            self.assertEqual(rows, baseline)
            self.assertEqual(tree_headers(changed, rows)["state"], "matched")
            out = check(NX, key, changed, rows=rows)
            self.held(out, reason)
            if reason == "root_port_mismatch":
                self.assertEqual(out["reason_line"], 6)

    def test_earlier_selection_cannot_hide_an_unsupported_or_late_foreign_vlan(self):
        early = section(IOS, 24)
        for suffix in (_SINGLE.replace(b"protocol ieee", b"protocol mst"), _SINGLE[:-1], b"VLAN0017\n",
                       _SINGLE.replace(b"protocol ieee", b"protocol rstp"), _SINGLE.replace(b"BLK", b"FWD"),
                       _SINGLE + b"private-canary\n", _SINGLE.replace(b"VLAN0017", b"MST0017")):
            self.held(check(IOS, "stp", early + suffix, vlan=24, rows=native(IOS, "stp", _FULL)))
        data = _SINGLE.replace(b"  Root ID", b"  Spanning tree enabled protocol mst\n  Root ID", 1)
        self.assertEqual(native(IOS, "stp", data), native(IOS, "stp", _SINGLE))
        self.held(check(IOS, "stp", data))

    def test_repeated_port_coordinates_or_root_roles_block_every_selection(self):
        key = "stp.17"
        for old, new, reason in (
            (b"Eth2/9", b"Eth2/8", "duplicate_port"),
            (b"Eth2/9", b"Eth2/7", "duplicate_port"),
            (b"128.13", b"128.12", "duplicate_port_id"),
            (b"Desg FWD", b"Root FWD", "multiple_root_roles"),
            (b"Root FWD", b"Desg FWD", "missing_root_role"),
            (b"Altn BLK", b"Altn FWD", "unsupported_role_status"),
            (b"Root FWD", b"Root BLK", "unsupported_role_status"),
        ):
            body = _LEAF.replace(old, new)
            out = check(NX, key, body)
            self.held(out, reason)

    def test_unknown_type_vpc_wrapping_and_other_roles_do_not_promote(self):
        for old, new in (
            (b"Desg FWD", b"Back BLK"), (b"P2p", b"(vPC) P2p"), (b"P2p", b"Edge P2p"),
            (b"P2p", b"Shr"), (b"P2p", b"P2p\n  private-canary"), (b"FWD 4", b"FWD 04"),
            (b"FWD 4", b"FWD 0"), (b"FWD 4", b"FWD 200000001"), (b"128.11", b"129.11"),
            (b"128.11", b"256.11"), (b"128.11", b"128.0"), (b"128.11", b"128.4096"),
            (b"Eth2/7 ", b"Po12 "), (b"Eth2/7 ", b"Ethernet2/7 "),
            (b"0200.0abc.0001", b"0000.0000.0000"), (b"0200.0abc.0001", b"0300.0abc.0001"),
            (b"VLAN0017", b"VLAN17"), (b"VLAN0017", b"VLAN0000"), (b"VLAN0017", b"MST0017"),
        ):
            changed = _LEAF.replace(old, new, 1)
            self.assertNotEqual(changed, _LEAF)
            self.held(check(NX, "stp.17", changed, rows=native(NX, "stp.17", _LEAF)))

    def test_short_ios_scope_requires_own_header_and_no_misleading_absence(self):
        alone = section(IOS, full=False, ports=row("Gi0/0", "Desg", "FWD", 1, wide=True))
        out = check(IOS, "stp", alone, port="Gi0/0")
        self.assertEqual(out["status"], "qualified")
        self.assertEqual(out["witness"]["role"], "Desg")
        bare = section(IOS, full=False, ports=b"")
        self.held(check(IOS, "stp", bare, rows=[]), "empty_section")
        self.held(check(IOS, "stp", bare + alone, rows=native(IOS, "stp", alone)))
        unsupported = section(IOS, full=False, ports=row("Gi0/0", "Altn", "BLK", 1, wide=True))
        self.held(check(IOS, "stp", unsupported, port="Gi0/0"), "missing_root_role")

    def test_late_donor_changes_any_native_field_even_when_selection_is_unchanged(self):
        rows = native(IOS, "stp", _FULL)
        for key in set(rows[-1]) | {"extra"}:
            drift = rows[:-1] + [{**rows[-1], key: "private-canary"}]
            out = check(IOS, "stp", _FULL, vlan=24, rows=iter(drift))
            self.held(out, "row_mismatch", "mismatch")
            self.assertEqual(out["reason_line"], 38)
        for changed in (rows[:-1], rows + rows[:1], []):
            self.held(check(IOS, "stp", _FULL, rows=changed), "row_count_mismatch", "mismatch")
        self.held(check(IOS, "stp", _FULL, rows=reversed(rows)), "row_mismatch", "mismatch")

    def test_explicit_literal_selectors_no_profile_vrf_or_vlan_inference(self):
        for profile, port, ceiling in ((IOS, "Gi0/0", 4094), (NX, "Eth1/1", 3967)):
            for vlan in (1, 20, ceiling):
                self.assertEqual(stp_port_selector(profile, port, vlan), (port, vlan))
            for invalid in (0, -1, 1.0, "17", None, True, ceiling + 1):
                with self.assertRaises(ValueError):
                    stp_port_selector(profile, port, invalid)
            for wrong in ("Po1", "Eth1/01", "Gi02/0", "Eth0/1", "Gi1/0.2", "Gi0/0\n", "Gi0/０", b"Gi0/0",
                          "GigabitEthernet0/0", "Ethernet1/1", "Eth1/1/1", "Vlan20", None):
                with self.assertRaises(ValueError):
                    stp_port_selector(profile, wrong, 17)
        for profile in ("arista_eos", "cisco_ios_xe", None, []):
            with self.assertRaises(ValueError):
                stp_port_selector(profile, "Gi0/0", 17)

    def test_caps_framing_and_early_issue_must_not_mask_storage_error(self):
        rows = native(IOS, "stp", _SINGLE)
        for body, reason in ((b"", "missing_response"), (_SINGLE[:-1], "unterminated_line"),
                             (_SINGLE + b"\r\r\r\n", "unsupported_bytes"), (_SINGLE + b"\xc2\xa0\n", "unsupported_bytes"),
                             (_SINGLE + b"\x1b[1m\n", "unsupported_bytes"), (_SINGLE + b" " * 4097 + b"\n", "line_limit"),
                             (b"\n" * ((16 << 20) + 1), "response_limit")):
            self.held(check(IOS, "stp", body, rows=rows), reason)
        with patch("relaymap.stp_port_audit._PORT_LIMIT", 1):
            self.held(check(IOS, "stp", _SINGLE, rows=rows), "port_limit")
        for invalid in (None, True, "", b"", {}):
            self.held(audit_stp_port(IOS, "stp", _SINGLE, invalid, port="Gi0/0", vlan=17), "invalid_rows")

        def late():
            yield rows[0]
            raise ValueError("unreadable page")

        for body in (_SINGLE, b"unrecognized\n"):
            with self.assertRaisesRegex(ValueError, "unreadable page"):
                check(IOS, "stp", body, rows=late())
