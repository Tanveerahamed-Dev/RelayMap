"""Independent, fully fictional EOS display and native-row evidence controls."""

import tempfile
import unittest
from copy import deepcopy
from itertools import repeat
from pathlib import Path
from unittest.mock import patch

from relaymap.catalog import CATALOG, parse
from relaymap.eos_endpoint_audit import audit_eos_arp_mac
from relaymap.pages import PAGE_ROWS, PagedRows, compact

_ARP_MIN = b"Address    Age (min)  Hardware Addr  Interface"
_ARP_SEC = _ARP_MIN.replace(b"(min)", b"(sec)")
_SCOPE = b"VRF: Demo-blue_2"
_A = b"192.0.2.71    6   0200.0000.aa71   Vlan471, Ethernet16/2"
_B = b"192.0.2.72    8   0200.0000.aa72   Vlan471, Port-Channel47"
_C = b"192.0.2.73    2   0200.0000.aa73   Management3"
_FDB = (b"Mac Address Table", b"-" * 65, b"Vlan Mac Address Type Ports Moves Last Move",
        b"---- ----------- ---- ----- ----- ---------")
_TOTAL = b"Total Mac Addresses for this criterion: "
_MCAST = (b"Multicast Mac Address Table", b"-" * 61, b"Vlan Mac Address Type Ports",
          b"---- ----------- ---- -----", _TOTAL + b"0")
_D1 = b" 471  0200.0000.aa71  DYNAMIC  Et16/2  1  0:14:05 ago"
_D2 = b" 471  0200.0000.aa72  DYNAMIC  Po47   2  4 days, 8:09:54 ago"
_S = b" 471  0200.0000.bbc5  STATIC   Et33"


def _bytes(*lines, eol=b"\n"):
    return eol.join(lines) + eol


def _arp(*rows, scope=_SCOPE, header=_ARP_MIN, eol=b"\n"):
    return _bytes(*((scope,) if scope else ()), header, *rows, eol=eol)


def _mac(*rows, total=None, trail=(), eol=b"\n"):
    counter = len(rows) if total is None else total
    return _bytes(*_FDB, *rows, _TOTAL + str(counter).encode("ascii"), *trail, eol=eol)


def _native(which, body):
    return parse("arista_eos", which, body)


class EosEndpointAuditTests(unittest.TestCase):
    def setUp(self):
        self.arp = _arp(_A, _B)
        self.mac = _mac(_D1, _D2)
        self.arp_rows = _native("arp", self.arp)
        self.mac_rows = _native("mac", self.mac)

    def _call(self, arp=None, mac=None, arp_rows=None, mac_rows=None, **indices):
        return audit_eos_arp_mac(
            self.arp if arp is None else arp, self.mac if mac is None else mac,
            self.arp_rows if arp_rows is None else arp_rows,
            self.mac_rows if mac_rows is None else mac_rows, **indices,
        )

    def _held(self, table, reason, status="unqualified", **changes):
        result = self._call(**changes)
        self.assertEqual(result["status"], status, result)
        self.assertEqual(result[table]["status"], status)
        self.assertEqual(result[table]["reason"], reason)
        self.assertEqual(result[table]["witnesses"], [])
        self.assertIsNone(result[table]["closure"])
        if table == "arp":
            self.assertIsNone(result[table]["vrf"])
        return result[table]

    def test_actual_catalog_rows_match_exact_literal_scope_and_physical_positions(self):
        self.assertEqual(CATALOG["arista_eos"]["arp"], "show ip arp")
        self.assertEqual(CATALOG["arista_eos"]["mac"], "show mac address-table")
        arp = _arp(_A.replace(b"    6", b"    0:13:15"), _B, header=_ARP_SEC, eol=b"\r\r\n")
        # The current pinned NTC ARP start rule refuses interior blank lines;
        # the FDB supports a blank between counted table sections.
        mac = _mac(_D1, _S, _D2, trail=(b"", *_MCAST), eol=b"\r\n")
        arp_rows, mac_rows = _native("arp", arp), _native("mac", mac)
        result = self._call(arp, mac, arp_rows, mac_rows, arp_indices=(2, 1, 2), mac_indices=(2, 3, 1))
        self.assertEqual(result["status"], "qualified")
        a, m = result["arp"], result["mac"]
        self.assertEqual((a["vrf"], a["vrf_line"], a["age_unit"], a["closure"]),
                         ("Demo-blue_2", 1, "sec", "whole_saved_body_no_device_count"))
        self.assertEqual((m["unicast_total"], m["unicast_total_line"], m["multicast_total"],
                          m["multicast_total_line"], m["dynamic_count"], m["closure"]),
                         (3, 8, 0, 14, 2, "whole_saved_counted_unicast"))
        self.assertEqual([(w["row_number"], w["line_number"]) for w in a["witnesses"]],
                         [(1, 3), (2, 4)])
        self.assertEqual([(w["row_number"], w["line_number"]) for w in m["witnesses"]],
                         [(1, 5), (2, 6), (3, 7)])
        self.assertEqual(a["witnesses"][0], {
            "row_number": 1, "line_number": 3, "address": "192.0.2.71", "mac": "02:00:00:00:aa:71",
            "interface": "Vlan471, Ethernet16/2", "local_interface": "Vlan471",
            "displayed_l2_interface": "Ethernet16/2", "vlan": "471", "vrf": "Demo-blue_2",
            "age": "0:13:15", "age_unit": "sec", "kind": "resolved_unicast_arp",
            "endpoint_eligible": True, "reason": None,
        })
        self.assertEqual(m["witnesses"][0]["port"], "Et16/2")
        self.assertNotEqual(a["witnesses"][0]["displayed_l2_interface"], m["witnesses"][0]["port"])
        self.assertEqual(m["witnesses"][1]["kind"], "static_unicast_context")
        self.assertFalse(m["witnesses"][1]["endpoint_eligible"])
        self.assertEqual(m["witnesses"][2]["last_move"], "4 days, 8:09:54")
        self.assertEqual(m["witnesses"][2]["vlan"], "471")

    def test_no_imputed_vrf_or_vlan_and_late_scope_changes_veto_earlier_rows(self):
        arp = _arp(_A, _C, _B.replace(b"    8", b"    -"), scope=None)
        rows = _native("arp", arp)
        self.assertEqual(rows[0]["vrf"], "")
        a = self._call(arp=arp, arp_rows=rows, arp_indices=[1, 2, 3])["arp"]
        self.assertEqual(a["status"], "qualified")
        self.assertEqual((a["vrf"], a["vrf_line"]), (None, None))
        self.assertEqual([w["reason"] for w in a["witnesses"]],
                         ["vrf_not_printed", "vlan_not_printed", "arp_age_unconfirmed"])
        self.assertFalse(any(w["endpoint_eligible"] for w in a["witnesses"]))
        self.assertIsNone(a["witnesses"][1]["vlan"])
        forged = deepcopy(rows)
        forged[0]["vrf"] = "default"
        self._held("arp", "row_mismatch", "mismatch", arp=arp, arp_rows=forged, arp_indices=[1])
        explicit = _arp(_A, scope=b"VRF: default")
        self.assertEqual(self._call(arp=explicit, arp_rows=_native("arp", explicit))["arp"]["vrf"], "default")
        for extra in (_arp(_C), _arp(_C, scope=b"VRF: Other-blue"), _arp(_C, scope=None)):
            self._held("arp", "multiple_scope_or_headers", arp=self.arp + extra, arp_indices=[1])
        for header in (b"VRF: all", b"VRF: test name", b"VRF: x suffix"):
            self._held("arp", "unsupported_vrf_header", arp=_arp(_A, scope=header), arp_indices=[1])

    def test_full_fdb_counter_and_section_closure(self):
        for total in (0, 1, 3):
            result = self._held("mac", "declared_count_mismatch", "mismatch", mac=_mac(_D1, _D2, total=total))
            self.assertEqual((result["raw_count"], result["unicast_total"]), (2, total))
        no_total = _bytes(*_FDB, _D1, _D2)
        self._held("mac", "missing_unicast_total", mac=no_total, mac_indices=[1])
        self._held("mac", "after_unicast_total", mac=self.mac + _bytes(*_FDB, _D1), mac_indices=[1])
        self._held("mac", "missing_multicast_total", mac=_mac(_D1, _D2, trail=_MCAST[:-1]), mac_indices=[1])
        nonempty = _mac(_D1, _D2, trail=(*_MCAST[:-1], b"471 0100.0000.0123 STATIC Et34", _TOTAL + b"1"))
        self._held("mac", "unsupported_multicast_entries", mac=nonempty, mac_indices=[1])
        self._held("mac", "after_multicast_total", mac=_mac(_D1, _D2, trail=(*_MCAST, b"Device>")), mac_indices=[1])
        zero = self._call(mac=_mac(), mac_rows=[])
        self.assertEqual((zero["mac"]["status"], zero["mac"]["dynamic_count"]), ("qualified", 0))
        with self.assertRaisesRegex(ValueError, "unrecognized_output"):
            _native("mac", _mac())
        self._held("arp", "no_data_rows", arp=_arp(scope=None), arp_rows=[])

    def test_native_late_drift_duplicates_wrong_order_and_exact_fields(self):
        for table, before, changes in (
            ("arp", self.arp_rows, {"interface": "Vlan471, Po47", "mac_address": "0200.0000.FF72",
                                    "age": "09", "vrf": "demo-blue_2", "extra": ""}),
            ("mac", self.mac_rows, {"destination_port": ["Port-Channel47"], "vlan_id": "0471",
                                    "last_move": "4 days, 08:09:54", "moves": 2, "type": "dynamic"}),
        ):
            for key, value in changes.items():
                with self.subTest(table=table, key=key):
                    drift = deepcopy(before)
                    drift[-1][key] = value
                    chosen = {f"{table}_rows": drift, f"{table}_indices": [1]}
                    result = self._held(table, "row_mismatch", "mismatch", **chosen)
                    self.assertEqual(result["reason_line"], 4 if table == "arp" else 6)
            self._held(table, "row_mismatch", "mismatch", **{f"{table}_rows": before[::-1]})
            self._held(table, "row_count_mismatch", "mismatch", **{f"{table}_rows": before[:1]})
            self._held(table, "row_count_mismatch", "mismatch", **{f"{table}_rows": before + before[1:]})
        arp, mac = _arp(_A, _A, _B), _mac(_D1, _D1, _D2)
        duplicated = self._call(arp, mac, _native("arp", arp), _native("mac", mac),
                                arp_indices=[2, 1], mac_indices=[2, 1])
        self.assertEqual(duplicated["status"], "qualified")
        self.assertEqual([x["line_number"] for x in duplicated["mac"]["witnesses"]], [5, 6])

    def test_unsupported_rows_never_become_usable_via_an_earlier_valid_prefix(self):
        for wrong, reason in (
            (_A.replace(b"192.0.2.71", b"192.0.2.071"), "invalid_ipv4_address"),
            (_A.replace(b"192.0.2.71", b"224.0.0.1"), "not_unicast_ipv4_address"),
            (_A.replace(b"0200.0000.aa71", b"0000.0000.0000"), "not_unicast_mac"),
            (_A.replace(b"0200.0000.aa71", b"0100.0000.aa71"), "not_unicast_mac"),
            (_A.replace(b"0200.0000.aa71", b"Incomplete"), "invalid_mac_address"),
            (_A.replace(b"Vlan471", b"Vlan4095"), "unsupported_arp_interface"),
            (_A.replace(b"Vlan471", b"Vlan0471"), "unsupported_arp_interface"),
            (_A.replace(b"Ethernet16/2", b"Vxlan1"), "unsupported_arp_interface"),
            (_A + b", Ethernet18", "unsupported_arp_interface"),
            (_A.replace(b"    6", b"    1:44:21"), "unsupported_arp_age"),
            (b" --More-- ", "unsupported_arp_row"),
        ):
            with self.subTest(wrong=wrong):
                self._held("arp", reason, arp=_arp(_B, wrong), arp_indices=[1])

        for wrong, reason in (
            (_D1.replace(b"0200.0000.aa71", b"jenn.0000.0001"), "invalid_mac_address"),
            (_D1.replace(b"0200.0000.aa71", b"0100.0000.aa71"), "not_unicast_mac"),
            (_D1.replace(b"Et16/2", b"Vx1"), "unsupported_fdb_port"),
            (_D1.replace(b"Et16/2", b"CPU"), "unsupported_fdb_port"),
            (_D1.replace(b"Et16/2", b"Et16/2,Et22"), "unsupported_fdb_port"),
            (_D1.replace(b"Et16/2", b"Et16/2 Et22"), "unsupported_fdb_row"),
            (_D1.replace(b"Et16/2", b"Et16.201"), "unsupported_fdb_port"),
            (_D1.replace(b"471", b"4095"), "invalid_vlan"),
            (_D1.replace(b"DYNAMIC", b"EVPN"), "unsupported_fdb_row"),
            (_D1.split(b"  1")[0], "unsupported_fdb_row"),
            (_D1.replace(b"0:14:05", b"sensitive diagnostic"), "unsupported_fdb_row"),
        ):
            with self.subTest(wrong=wrong):
                withheld = self._held("mac", reason, mac=_mac(_D2, wrong), mac_indices=[1])
                self.assertNotIn("sensitive diagnostic", repr(withheld))

    def test_terminal_framing_and_request_bounds(self):
        self._held("arp", "unterminated_line", arp=self.arp[:-1], arp_indices=[1])
        self._held("mac", "unterminated_line", mac=self.mac[:-1], mac_indices=[1])
        self._held("arp", "unsupported_bytes", arp=self.arp + b"\x1b[1m\n", arp_indices=[1])
        self._held("mac", "unsupported_bytes", mac=self.mac + b"x\ry\n", mac_indices=[1])
        self._held("arp", "unsupported_header", arp=b"edge# history\n" + self.arp)
        self._held("mac", "unsupported_header", mac=self.mac.replace(b"Moves Last Move", b"Age"))
        self._held("mac", "invalid_indices", mac_indices=[True])
        self._held("mac", "invalid_indices", mac_indices=[3])
        self._held("arp", "index_limit", arp_indices=[1] * 257)
        with patch("relaymap.eos_endpoint_audit._MAX_ROWS", 7):
            self._held("mac", "line_count_limit", mac=self.mac + b"\n", mac_indices=[1])
        with patch("relaymap.eos_endpoint_audit._MAX_BODY", len(self.mac)):
            self._held("mac", "response_limit", mac=self.mac + b"\n", mac_indices=[1])
        self._held("arp", "invalid_rows", arp_rows={"ip_address": "192.0.2.71"})

    def test_paged_rows_are_checked_past_first_witness_and_remain_byte_bound(self):
        rows = list(repeat(self.mac_rows[0], PAGE_ROWS + 1))
        body = _mac(*repeat(_D1, PAGE_ROWS + 1))
        bundle = {"results": [{"dataset": "mac", "status": "ok", "rows": rows}]}
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        compact(root, 0, bundle, create=True)
        pages = bundle["results"][0]["rows"]
        self.assertIsInstance(pages, PagedRows)
        original = deepcopy(pages.manifest())
        result = self._call(mac=body, mac_rows=pages, mac_indices=(PAGE_ROWS + 1, 1))
        self.assertEqual(result["status"], "qualified")
        self.assertEqual([x["line_number"] for x in result["mac"]["witnesses"]], [5, PAGE_ROWS + 5])
        self.assertEqual(original, pages.manifest())
        altered = _mac(*repeat(_D1, PAGE_ROWS), _D2)
        self._held("mac", "row_mismatch", "mismatch", mac=altered, mac_rows=pages, mac_indices=[1])

        def corrupted():
            yield self.mac_rows[0]
            raise ValueError("table page digest mismatch")

        for bad in (self.mac + b"after footer\n", self.mac):
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                self._call(mac=bad, mac_rows=corrupted(), mac_indices=[1])

    def test_no_files_sockets_subprocess_or_native_parser_in_pure_reconciliation(self):
        with (patch("socket.socket", side_effect=AssertionError("socket")),
              patch("subprocess.Popen", side_effect=AssertionError("process")),
              patch("builtins.open", side_effect=AssertionError("file")),
              patch("relaymap.catalog.parse", side_effect=AssertionError("native parser"))):
            result = self._call(arp_indices=[1], mac_indices=[1])
        self.assertEqual(result["status"], "qualified")


if __name__ == "__main__":
    unittest.main()
