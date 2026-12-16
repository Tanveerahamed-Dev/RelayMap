"""File-only synthetic CDP controls using the installed IOS native reader."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from relaymap import ios_cdp
from relaymap.catalog import parse
from relaymap.engine import Files, run, verify
from relaymap.inventory import inventory
from relaymap.ios_cdp_port_audit import audit_ios_cdp_ports
from relaymap.neighbor_evidence import explain_neighbor_evidence


_LOCAL = "GigabitEthernet1/0/7"
_REMOTE = "GigabitEthernet0/4"
_DASH = b"-------------------------\n"
_ADDRESS = "192.0.2.15"
_OTHER = "198.51.100.15"
_EXTRA = b"Port ID (outgoing port): GigabitEthernet1/0/99"


def block(*, name="private-switch", entry=_ADDRESS, management=_ADDRESS, local=_LOCAL,
          remote=_REMOTE, series=None):
    # Fabricated lab values. No stored network reply or host configuration.
    model, features = "cisco", "Switch"
    release = ["Simulated software"]
    extra = []
    if series:
        family = "C2960" if series == "2960" else "C3560E"
        model = "cisco WS-C2960-8TC-L" if series == "2960" else "cisco WS-C3560X-24P"
        features += " IGMP"
        release = [
            f"Cisco IOS Software, {family} Software ({family}-LAB-M), Version 12.2(1)SE3, RELEASE SOFTWARE (fc4)",
            "Technical Support: http://www.cisco.com/techsupport",
            "Copyright (c) 1986-2013 by Cisco Systems, Inc.",
            "Compiled Fri 01-Feb-13 10:11 by private-lab",
        ]
        extra = [
            "Protocol Hello:  OUI=0x00000C, Protocol ID=0x0112; payload len=27, value=" + "ab" * 27,
            "VTP Management Domain: ''", "Native VLAN: 101", "Duplex: full",
        ]
        if series == "3560X":
            extra.extend(("Power Available TLV:", "",
                          "    Power request id: 0, Power management id: 1, Power available: 0, Power management level: -1"))
    lines = [
        f"Device ID: {name}", "Entry address(es):", f"  IP address: {entry}",
        f"Platform: {model},  Capabilities: {features}",
        f"Interface: {local},  Port ID (outgoing port): {remote}", "Holdtime : 92 sec", "",
        "Version :", *release, "", "advertisement version: 2", *extra, "Management address(es):",
        f"  IP address: {management}",
    ]
    return ("\n".join(lines) + "\n").encode()


def native(data):
    rows = parse("cisco_ios", "cdp", data)
    return rows, ios_cdp.context(data, rows)


def check(data, *, source=None, row=1, local=_LOCAL, remote=_REMOTE):
    rows, roles = source if source is not None else native(data)
    return audit_ios_cdp_ports(data, rows, roles, row_number=row, local_port=local, remote_port=remote)


_BASE = block()
_DIFFERENT = block(entry=_OTHER)
_SWITCH = block(series="3560X")
_PARALLEL = _BASE + _DASH + block(local="GigabitEthernet1/0/8", remote="GigabitEthernet0/5")
_TOTAL = b"Total cdp entries displayed : 2\n"


class IosCdpPortAudit(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("files only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("files only")))

    def private(self, result):
        text = json.dumps(result)
        self.assertEqual(result, json.loads(text))
        for phrase in ("private-", _ADDRESS, _OTHER, "Switch", "software", "Device ID", "cisco", "VLAN", "abab"):
            self.assertNotIn(phrase, text)

    def held(self, report, reason=None, status="unqualified"):
        self.assertEqual(report["status"], status, report)
        self.assertTrue(report["reason"])
        if reason:
            self.assertEqual(report["reason"], reason)
        self.assertIsNone(report["witness"])
        self.private(report)

    def test_two_address_roles_port_pair_and_exact_lines_without_a_claimed_count(self):
        for base, state, management in (
            (_BASE, "explicit", 13), (_DIFFERENT, "entry_differs", 13),
            (block(series="2960"), "explicit", 20), (_SWITCH, "explicit", 23),
        ):
            for newline in (b"\n", b"\r\n", b"\r\r\n"):
                data = base.replace(b"\n", newline)
                rows, roles = native(data)
                self.assertEqual(rows[0]["mgmt_address"], _OTHER if state == "entry_differs" else _ADDRESS)
                self.assertEqual(roles[0]["management_ipv4"], _ADDRESS)
                view = check(data, source=(iter(rows), iter(roles)))
                self.assertEqual(view, {
                    "status": "qualified", "reason": None, "reason_line": None,
                    "raw_count": 1, "parsed_count": 1, "context_count": 1,
                    "declared_entries": None, "total_line": None,
                    "witness": {"row_number": 1, "local_port": _LOCAL, "remote_port": _REMOTE,
                                "name_line": 1, "entry_line": 3, "management_line": management,
                                "local_line": 5, "remote_line": 5, "address_state": state},
                })
                self.private(view)

    def test_second_bare_port_can_leave_both_native_and_complete_context_unchanged(self):
        for base in (_BASE, _DIFFERENT, _SWITCH):
            for gap, line in ((b"sec\n\n", 7), (b"\n\nadvertisement", 10 if base != _SWITCH else 13)):
                changed = base.replace(gap, gap.replace(b"\n\n", b"\n" + _EXTRA + b"\n"))
                self.assertNotEqual(changed, base)
                self.assertEqual(native(changed), native(base))
                result = check(changed)
                self.held(result, "unexpected_remote_port")
                self.assertEqual(result["reason_line"], line)

    def test_verified_legacy_pair_is_not_enough_to_ignore_a_second_port(self):
        inventory_data = inventory({"devices": [
            {"name": name, "host": host, "platform": "cisco_ios", "datasets": ["cdp"]}
            for name, host in (("west", "192.0.2.14"), ("east", _ADDRESS))
        ]})
        west = block(name="east", entry=_OTHER)
        east = block(name="west", entry="192.0.2.14", management="192.0.2.14", local=_REMOTE, remote=_LOCAL)
        with TemporaryDirectory() as folder:
            for altered in (False, True):
                replies = {"east": east, "west": west.replace(b"sec\n\n", b"sec\n" + _EXTRA + b"\n")
                           if altered else west}
                source, root = Path(folder) / f"source-{altered}", Path(folder) / f"saved-{altered}"
                for name, data in replies.items():
                    (source / name).mkdir(parents=True)
                    (source / name / "cdp.txt").write_bytes(data)
                run(inventory_data, Files(source), root)
                snap = verify(root)
                projected = explain_neighbor_evidence(snap, "west", "east")
                self.assertEqual(projected["status"], "recorded_adjacency")
                self.assertEqual(len(projected["hops"][0]["witnesses"]), 2)
                for index, device in enumerate(snap["devices"]):
                    table = device["results"][0]
                    link = next(x for x in snap["links"] if x["source"] == device["name"])
                    self.assertEqual(link["match"], "management_ip")
                    body = (root / "raw" / f"{index}-cdp.bin").read_bytes()
                    self.assertEqual(hashlib.sha256(body).hexdigest(), link["sha256"])
                    result = audit_ios_cdp_ports(body, table["rows"], table["cdp_context"],
                                                 row_number=link["row"], local_port=link["local_port"],
                                                 remote_port=link["remote_port"])
                    if altered and device["name"] == "west":
                        self.held(result, "unexpected_remote_port")
                    else:
                        self.assertEqual(result["status"], "qualified")

    def test_parallel_endpoints_preserve_native_ordinal_and_optional_footer(self):
        data = b"\n" + _DASH + _PARALLEL + b"\n" + _TOTAL
        selected = check(data, row=2, local="GigabitEthernet1/0/8", remote="GigabitEthernet0/5")
        self.assertEqual(selected["status"], "qualified")
        self.assertEqual((selected["declared_entries"], selected["total_line"]), (2, 31))
        self.assertEqual(selected["witness"]["local_line"], 21)
        self.assertEqual(selected["witness"]["management_line"], 29)
        self.held(check(data, row=2), "port_pair_mismatch")
        self.held(check(data, row=3), "no_captured_match")
        self.held(check(data.replace(b" : 2\n", b" : 1\n")), "entry_count_mismatch")
        source = native(data)
        for tail in (_TOTAL, b"tenant-blue\n", _EXTRA + b"\n", _DASH):
            self.held(check(data + tail, source=source), "unexpected_trailer")
        for tail in (_DASH, _BASE, b"Total entries displayed: 1\n", b"Total cdp entries displayed : 01\n"):
            self.held(check(_BASE + tail, source=native(_BASE)))
        self.held(check(b"Total cdp entries displayed : 0\n", source=([], [])), "no_data_rows")

    def test_duplicate_or_inconsistent_endpoint_anywhere_blocks_the_first(self):
        for second, reason in (
            (block(remote="GigabitEthernet0/9"), "duplicate_local_port"),
            (block(local="GigabitEthernet1/0/8"), "duplicate_remote_port"),
            (block(local="GigabitEthernet1/0/8", remote="GigabitEthernet0/9", name="other"), "ambiguous_identity"),
            (block(local="GigabitEthernet1/0/8", remote="GigabitEthernet0/9", management=_OTHER), "ambiguous_identity"),
            (block(local="GigabitEthernet1/0/8", remote="GigabitEthernet0/9",
                   name="Private-Switch"), "ambiguous_identity"),
        ):
            self.held(check(_BASE + _DASH + second), reason)

    def test_all_native_columns_and_all_role_fields_are_compared_in_order(self):
        rows, roles = native(_PARALLEL)
        for field in list(rows[1]) + ["unrecognized"]:
            changed = {**rows[1], field: "other"}
            self.held(check(_PARALLEL, source=([rows[0], changed], roles)), "row_mismatch", "mismatch")
        for field, value in (("entry_line", float(roles[1]["entry_line"])), ("management_line", 13),
                             ("management_ipv4", _OTHER), ("state", "entry_only"), ("extra", "value")):
            changed = {**roles[1], field: value}
            self.held(check(_PARALLEL, source=(rows, [roles[0], changed])), "context_mismatch", "mismatch")
        for source, reason in (
            ((rows[::-1], roles), "row_mismatch"), ((rows, roles[::-1]), "context_mismatch"),
            ((rows[:-1], roles), "row_count_mismatch"), ((rows, roles * 2), "context_count_mismatch"),
            ((rows * 2, roles), "row_count_mismatch"), ((rows, []), "context_count_mismatch"),
        ):
            self.held(check(_PARALLEL, source=source), reason, "mismatch")
        self.held(check(_PARALLEL, source=(rows, None)), "invalid_contexts")
        self.held(check(_PARALLEL, source=(None, roles)), "invalid_rows")

    def test_missing_management_never_falls_back_to_entry_or_name(self):
        partial = _DIFFERENT.split(b"Management address(es):")[0]
        for suffix in (b"", b"Management address(es):\n", b"Management address(es):\n  IPv6 address: 2001:db8::1\n"):
            body = partial + suffix
            rows, roles = native(body)
            self.assertEqual(rows[0]["mgmt_address"], _OTHER)
            self.assertIsNone(roles[0]["management_ipv4"])
            self.held(check(body), "unsupported_management")
        for old, new in (
            (b"Management address(es):", b"Management address(es):\n  IP address: 192.0.2.29"),
            (b"Entry address(es):", b"Entry address(es):\n  IP address: 192.0.2.29"),
            (b"Entry address(es):", b"Entry address(es):\n"),
            (b"Management address(es):", b"Management address(es):\n"),
            (b"192.0.2.15", b"192.0.2.015"), (b"192.0.2.15", b"239.0.0.1"),
            (b"198.51.100.15", b"0.0.0.0"), (b"198.51.100.15", b"127.0.0.1"),
        ):
            self.held(check(_DIFFERENT.replace(old, new), source=native(_DIFFERENT)))

    def test_unsupported_banner_tlv_framing_and_unseen_secondary_fields(self):
        source = native(_SWITCH)
        for old, new in (
            (b"Switch IGMP", b"Switch IGMP Host"), (b"Holdtime : 92", b"Holdtime : 0"),
            (b"1/0/7,", b"1/0/7, tenant,"), (b"0/4\n", b"0/4 GigabitEthernet0/8\n"),
            (b"C3560E Software", b"C2960 Software"), (b"SE3", b"SE3 Port ID"),
            (b"Compiled", b"tenant-override\nCompiled"), (b"by private-lab", b"by private-lab:port"),
            (b"version: 2", b"version: 1"), (b"len=27", b"len=26"), (b"ababab", b"abab"),
            (b"Domain: ''", b"Domain: '' blue"), (b"VLAN: 101", b"VLAN: 4095"),
            (b"Duplex: full", b"Duplex: full\nDuplex: half"), (b"level: -1", b"level: -1 standby"),
            (b"Power Available TLV:", b"Power Available TLV:\nInterface: GigabitEthernet0/3"),
            (b"Management address(es):", b"--More--\nManagement address(es):"),
        ):
            changed = _SWITCH.replace(old, new)
            self.assertNotEqual(changed, _SWITCH)
            self.held(check(changed, source=source))
        damaged = _PARALLEL.replace(b"1/0/8,", b"1/0/08,")
        self.held(check(damaged, source=native(_PARALLEL)), "unsupported_port_pair")

    def test_literal_selector_no_alias_or_scalar_coercion(self):
        for old in (True, 1.0, "1", 0, -1, 16385, None):
            self.held(check(_BASE, row=old), "unsupported_selection")
        for port in ("Gi0/4", "gigabitethernet0/4", "GigabitEthernet00/4", "GigabitEthernet0/4.8",
                     "GigabitEthernet0/4 ", "GigabitEthernet０/4", "Ethernet0/4", "", 4, None):
            self.held(check(_BASE, remote=port), "unsupported_selection")
        self.held(check(_BASE, remote="GigabitEthernet0/5"), "port_pair_mismatch")
        self.held(check(_BASE, local=_REMOTE, remote=_LOCAL), "port_pair_mismatch")

    def test_reject_unsafe_or_partial_bytes_and_still_surface_late_storage_errors(self):
        source = native(_BASE)
        for body, reason in (
            (_BASE[:-1], "unterminated_line"), (_BASE + b"\x1b\n", "unsupported_bytes"),
            (_BASE + b"\r\r\r\n", "unsupported_bytes"), (_BASE + b"\xc2\xa0\n", "unsupported_bytes"),
            (_BASE + b" " * 4097 + b"\n", "line_limit"), (b"\n" * ((16 << 20) + 1), "response_limit"),
            (b"", "missing_response"), (bytearray(_BASE), "missing_response"),
        ):
            self.held(check(body, source=source), reason)

        def late(items):
            yield from items
            raise ValueError("broken page")

        for data in (b"unsupported\n", _BASE):
            for pair in ((late(source[0]), source[1]), (source[0], late(source[1]))):
                with self.assertRaisesRegex(ValueError, "broken page"):
                    check(data, source=pair)
