"""Offline, generated LLDP detail blocks checked against actual native rows."""

import json
from pathlib import Path
import unittest
from unittest.mock import patch

from relaymap.catalog import parse
from relaymap.lldp_port_audit import audit_lldp_ports


IOS = "cisco_ios"
NX = "cisco_nxos"
_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
_DEMO = _EXAMPLES / "demo" / "responses"


def block(profile, *, local=None, remote=None, chassis="0200.00aa.0001", name="private-canary",
          address="192.0.2.77", description="private-label", vlan="18", software=False):
    ios = profile == IOS
    local = local or ("Gi4/0/1" if ios else "Eth4/1")
    remote = remote or ("Eth7/2" if ios else "Gi7/0/2")
    lines = ["-" * 48, "Local Intf: " + local] if ios else []
    lines.extend(("Chassis id: " + chassis, "Port id: " + remote))
    if not ios:
        lines.append("Local Port id: " + local)
    lines.extend(("Port Description: " + description, "System Name: " + name))
    if software:
        lines.extend(("System Description: Cisco Nexus Operating System (NX-OS) Software 9.3(8)",
                      "TAC support: http://www.cisco.com/tac",
                      "Copyright (c) 2002-2021, Cisco Systems, Inc. All rights reserved."))
    capabilities = "B,R" if ios else "B, R"
    lines.extend(("Time remaining: 87 seconds", "System Capabilities: " + capabilities,
                  "Enabled Capabilities: " + capabilities))
    if ios:
        lines.extend(("Management Addresses:", "    IP: " + address))
    else:
        lines.append("Management Address: " + address)
    if software:
        lines.append("Management Address IPV6: not advertised")
    lines.append("Vlan ID: " + vlan)
    return ("\n".join(lines) + "\n").encode()


def table(profile, *blocks):
    title = b""
    if profile == NX:
        descriptions = ["Router", "Bridge", "Telephone", "DOCSIS Cable Device",
                        "WLAN Access Point", "Repeater", "Station", "Other"]
        pairs = [f"({code}) {label}" for code, label in zip("RBTCWPSO", descriptions)]
        title = ("Capability codes:\n  " + ", ".join(pairs[:4]) + "\n  " + ", ".join(pairs[4:]) +
                 "\nDevice ID            Local Intf      Hold-time  Capability  Port ID\n\n").encode()
    return title + b"\n".join(blocks) + f"\nTotal entries displayed: {len(blocks)}\n".encode()


def native(profile, data):
    return parse(profile, "lldp", data)


def check(profile, data, *, row=1, local=None, remote=None, rows=None):
    if local is None:
        local = "Gi4/0/1" if profile == IOS else "Eth4/1"
    if remote is None:
        remote = "Eth7/2" if profile == IOS else "Gi7/0/2"
    if rows is None:
        rows = native(profile, data)
    return audit_lldp_ports(profile, data, rows, row_number=row, local_port=local, remote_port=remote)


_IOS = table(IOS, block(IOS))
_NX = table(NX, block(NX))
_PARALLEL = table(NX, block(NX), block(NX, local="Eth4/2", remote="Gi7/0/3"))


class LldpPortAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))

    def private(self, report):
        text = json.dumps(report)
        self.assertEqual(report, json.loads(text))
        for token in ("private-", "192.0.", "0200.", "Software", "Description", "core-01", "floor-"):
            self.assertNotIn(token, text)

    def held(self, report, reason=None, status="unqualified"):
        self.assertEqual(report["status"], status, report)
        self.assertTrue(report["reason"])
        if reason is not None:
            self.assertEqual(report["reason"], reason)
        self.assertIsNone(report["witness"])
        self.private(report)

    def test_literal_pairs_and_one_based_lines_only_even_in_different_record_orders(self):
        cases = (
            (IOS, "floor-02", 1, "Gi1/0/24", "Eth1/2", 1, 15, 2, 4, 3, 6, 12),
            (NX, "core-01", 2, "Eth1/2", "Gi1/0/24", 3, 39, 19, 18, 17, 21, 25),
        )
        for p, name, row, local, remote, count, total, left, right, chassis, identity, address in cases:
            base = (_DEMO / name / "lldp.txt").read_bytes()
            for ending in (b"\n", b"\r\n", b"\r\r\n"):
                data = base.replace(b"\n", ending)
                report = check(p, data, row=row, local=local, remote=remote, rows=iter(native(p, data)))
                self.assertEqual(report, {
                    "status": "qualified", "reason": None, "reason_line": None, "raw_count": count,
                    "parsed_count": count, "declared_entries": count, "total_line": total,
                    "witness": {"row_number": row, "local_line": left, "remote_line": right,
                                "chassis_line": chassis, "name_line": identity, "address_line": address,
                                "local_port": local, "remote_port": remote},
                })
                self.private(report)

    def test_dual_identity_tokens_in_actual_demo_are_not_excused_by_same_native_rows(self):
        for p, name, row, local, remote, target, changed, reason, number in (
            (IOS, "floor-02", 1, "Gi1/0/24", "Eth1/2", b"Local Intf: Gi1/0/24",
             b"Local Intf: Gi1/0/29\nLocal Intf: Gi1/0/24", "unexpected_local_port", 3),
            (IOS, "floor-02", 1, "Gi1/0/24", "Eth1/2", b"Port id: Eth1/2",
             b"Port id: Eth1/9\nPort id: Eth1/2", "unexpected_remote_port", 5),
            (NX, "core-01", 2, "Eth1/2", "Gi1/0/24", b"Local Port id: Eth1/2",
             b"Local Port id: Eth1/9\nLocal Port id: Eth1/2", "unexpected_local_port", 20),
            (NX, "core-01", 2, "Eth1/2", "Gi1/0/24", b"Port id: Gi1/0/24\nLocal Port id: Eth1/2",
             b"Port id: Gi1/0/29\nPort id: Gi1/0/24\nLocal Port id: Eth1/2", "unexpected_remote_port", 19),
            (NX, "core-01", 2, "Eth1/2", "Gi1/0/24", b"Total entries displayed: 3\n",
             b"Total entries displayed: 3\nLocal Port id: Eth1/9\n", "unexpected_trailer", 40),
        ):
            data = (_DEMO / name / "lldp.txt").read_bytes()
            altered = data.replace(target, changed, 1)
            self.assertNotEqual(data, altered)
            self.assertEqual(native(p, data), native(p, altered))
            out = check(p, altered, row=row, local=local, remote=remote)
            self.held(out, reason)
            self.assertEqual(out["reason_line"], number)

    def test_shifted_second_remote_and_overwritten_name_not_in_native_rows(self):
        for p, data in ((IOS, _IOS), (NX, _NX)):
            for old, replacement in (
                (b"Port id:", b"Port id: Gi1/0/19\nPort id:"),
                (b"Port Description:", b" Port id: Eth1/9\nPort Description:"),
                (b"System Name:", b"System Name: private-second\nSystem Name:"),
            ):
                altered = data.replace(old, replacement, 1)
                self.assertEqual(native(p, altered), native(p, data))
                self.held(check(p, altered))

    def test_description_is_not_remote_identity_and_no_canonicalization(self):
        for p, data, remote, other in ((IOS, _IOS, "Eth7/2", "Eth7/3"), (NX, _NX, "Gi7/0/2", "Gi7/0/3")):
            updated = data.replace(b"private-label", other.encode())
            row = native(p, updated)[0]
            self.assertEqual(row["neighbor_interface"], other if p == IOS else remote)
            out = check(p, updated)
            self.assertEqual(out["witness"]["remote_port"], remote)
            self.held(check(p, updated, remote=other), "port_pair_mismatch")
            self.private(out)
        self.held(check(IOS, _IOS, remote="Ethernet7/2"), "port_pair_mismatch")
        self.held(check(IOS, _IOS, local="GigabitEthernet4/0/1"), "unsupported_selection")
        altered = _NX.replace(b"private-label", b"Port id: Gi1/0/9")
        self.assertEqual(native(NX, altered), native(NX, _NX))
        self.held(check(NX, altered), "unsupported_port_description")

    def test_duplicate_local_or_remote_endpoint_holds_even_if_earlier_row_is_exact(self):
        self.assertEqual(check(NX, _PARALLEL)["status"], "qualified")
        self.assertEqual(check(NX, _PARALLEL, row=2, local="Eth4/2", remote="Gi7/0/3")["status"], "qualified")
        self.held(check(NX, _PARALLEL, row=2), "port_pair_mismatch")
        self.held(check(NX, _PARALLEL, row=3), "no_captured_match")
        for other, reason in (
            (block(NX), "duplicate_local_port"),
            (block(NX, remote="Gi7/0/3"), "duplicate_local_port"),
            (block(NX, local="Eth4/2"), "duplicate_remote_port"),
            (block(NX, local="Eth4/2", remote="Gi7/0/3", address="192.0.2.33"), "ambiguous_identity"),
            (block(NX, local="Eth4/2", remote="Gi7/0/3", name="private-second"), "ambiguous_identity"),
            (block(NX, local="Eth4/2", remote="Gi7/0/3", chassis="0200.00aa.0002"), "ambiguous_identity"),
        ):
            self.held(check(NX, table(NX, block(NX), other)), reason)
        # A common remote ID on two unrelated neighbors is not by itself a collision.
        second = block(NX, local="Eth4/2", chassis="0200.00aa.0003", address="192.0.2.33", name="private-other")
        self.assertEqual(check(NX, table(NX, block(NX), second))["status"], "qualified")

    def test_real_missing_local_id_and_context_only_labels_are_not_repaired(self):
        absent = (_EXAMPLES / "lab" / "before" / "floor-02" / "lldp.txt").read_bytes()
        self.assertFalse(native(IOS, absent)[0]["local_interface"])
        self.held(check(IOS, absent, local="Gi1/0/24", remote="Eth1/2"), "unsupported_local_port")
        context = (_EXAMPLES / "lab" / "before" / "core-01" / "lldp.txt").read_bytes()
        out = check(NX, context, row=1, local="Eth1/1", remote="Gi1/0/24")
        self.assertEqual((out["status"], out["raw_count"]), ("qualified", 5))
        self.held(check(NX, context, row=5, local="Eth1/5", remote="ge-0/0/0"), "unsupported_selection")
        self.held(check(NX, context.replace(b"ge-0/0/0", b"unknown-port"),
                        row=1, local="Eth1/1", remote="Gi1/0/24", rows=native(NX, context)), "unsupported_remote_port")

    def test_disclosed_nexus_extra_fields_are_complete_or_held_not_ignored(self):
        data = table(NX, block(NX, remote="Ethernet3/5", software=True, vlan="not advertised"))
        rows = native(NX, data)
        self.assertEqual(rows[0]["vlan_id"], "")
        out = check(NX, data, remote="Ethernet3/5", rows=rows)
        self.assertEqual(out["status"], "qualified")
        self.assertEqual(out["witness"]["address_line"], 17)
        self.private(out)
        for old, value in (
            (b"TAC support:", b"Local Port id: Eth1/3\nTAC support:"),
            (b"Copyright", b"private-canary"),
            (b"not advertised", b"2001:db8::1"),
            (b"Software 9.3(8)", b"Software 9.3(8) private-canary"),
        ):
            self.held(check(NX, data.replace(old, value, 1), remote="Ethernet3/5", rows=rows))

    def test_metadata_addresses_and_incomplete_interface_strings_do_not_qualify(self):
        for profile, body in ((IOS, _IOS), (NX, _NX)):
            rows = native(profile, body)
            for old, new in (
                (b"0200.00aa.0001", b"0100.00aa.0001"), (b"0200.00aa.0001", b"0000.0000.0000"),
                (b"192.0.2.77", b"192.0.2.777"), (b"192.0.2.77", b"192.0.2.077"),
                (b"192.0.2.77", b"0.0.0.1"), (b"192.0.2.77", b"224.1.1.1"),
                (b"192.0.2.77", b"127.0.0.1"), (b"192.0.2.77", b"169.254.1.1"),
                (b"192.0.2.77", b"192.0.2.77 192.0.2.78"), (b"private-canary", b"--"),
                (b"87 seconds", b"0 seconds"), (b"87 seconds", b"65536 seconds"),
                (b"Vlan ID: 18", b"Vlan ID: 4095"), (b"Vlan ID: 18", b"Vlan ID: 018"),
                (b"Enabled Capabilities: B", b"Enabled Capabilities: T"),
                (b"Port id: ", b"Port id: Gi1/2 "), (b"Port id: ", b"Port id: Gi1/3,"),
            ):
                altered = body.replace(old, new, 1)
                self.assertNotEqual(altered, body)
                self.held(check(profile, altered, rows=rows))
        self.held(check(NX, _NX.replace(b"Capability codes:", b"Capability:"), rows=native(NX, _NX)),
                  "unsupported_header")
        self.held(check(IOS, _IOS.replace(b"-" * 48, b"-" * 47), rows=native(IOS, _IOS)), "unsupported_entry_separator")

    def test_total_count_and_final_record_are_required_even_after_good_first_entry(self):
        for p, data in ((IOS, _IOS), (NX, _NX)):
            rows = native(p, data)
            self.held(check(p, data.replace(b"displayed: 1", b"displayed: 2"), rows=rows), "entry_count_mismatch")
            self.held(check(p, data.split(b"Total")[0], rows=rows), "missing_total")
            self.held(check(p, data + b"Total entries displayed: 1\n", rows=rows), "unexpected_trailer")
            self.held(check(p, table(p), rows=[]), "no_data_rows")
        with patch("relaymap.lldp_port_audit._LIMIT", 1):
            self.held(check(NX, _PARALLEL), "entry_limit")

    def test_native_all_fields_order_and_late_rows(self):
        for p, data in ((IOS, _IOS), (NX, _PARALLEL)):
            rows = native(p, data)
            for key in set(rows[-1]) | {"extra"}:
                changed = rows[:-1] + [{**rows[-1], key: "private-second"}]
                self.held(check(p, data, rows=iter(changed)), "row_mismatch", "mismatch")
            for wrong in (rows[:-1], rows + rows[:1], []):
                self.held(check(p, data, rows=wrong), "row_count_mismatch", "mismatch")
        self.held(check(NX, _PARALLEL, rows=reversed(native(NX, _PARALLEL))), "row_mismatch", "mismatch")

    def test_bounds_invalid_rows_and_storage_drain(self):
        rows = native(IOS, _IOS)
        for body, reason in ((b"", "missing_response"), (_IOS[:-1], "unterminated_line"),
                             (_IOS + b"\r\r\r\n", "unsupported_bytes"), (_IOS + b"\xc2\xa0\n", "unsupported_bytes"),
                             (_IOS + b"\x1b[1m\n", "unsupported_bytes"), (_IOS + b" " * 4097 + b"\n", "line_limit"),
                             (b"\n" * ((16 << 20) + 1), "response_limit")):
            self.held(check(IOS, body, rows=rows), reason)
        for invalid in (None, True, "", b"", {}):
            self.held(audit_lldp_ports(IOS, _IOS, invalid, row_number=1,
                                       local_port="Gi4/0/1", remote_port="Eth7/2"), "invalid_rows")
        for bad in (0, True, 1.0, "1", None, 999999):
            self.held(check(IOS, _IOS, row=bad, rows=rows), "unsupported_selection")
        for bad in ("arista_eos", [], None):
            self.held(check(bad, _IOS, rows=rows), "unsupported_profile")

        def late():
            yield rows[0]
            raise ValueError("unreadable page")

        for raw in (_IOS, b"unrecognized\n"):
            with self.assertRaisesRegex(ValueError, "unreadable page"):
                check(IOS, raw, rows=late())
