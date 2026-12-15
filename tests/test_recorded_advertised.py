"""Synthetic saved table and earlier same-device receipts. No live requests."""

import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from relaymap import recorded_advertised as reader
from relaymap import recorded_bgp_summary, recorded_vrf
from relaymap.archive_reader import MAX_EVENTS, MAX_LINE, encoded, sha
from relaymap.catalog import parse, profile_commands
from tests.test_recorded_bgp_summary import PREFIX, body, detail, peer, prior

# Only the unfiltered Cisco forms are present in this fixture. Simulate
# the exact archived ending with a digest of inert test padding.
BASE = "show ip bgp neighbors 192.0.2.1 advertised-routes"
NAMED = "show ip bgp vpnv4 vrf BLUE neighbors 192.0.2.1 advertised-routes"
PADDING = " " * 8
HEAD = [
    "BGP table version is 42, local router ID is 192.0.2.254",
    "Status codes: s suppressed, d damped, h history, * valid, > best, i - internal, ",
    "              r RIB-failure, S Stale, m multipath, b backup-path, f RT-Filter, ",
    "              x best-external, a additional-path, c RIB-compressed, ",
    "Origin codes: i - IGP, e - EGP, ? - incomplete",
    "RPKI validation codes: V valid, I invalid, N Not found",
    "",
    "     Network          Next Hop            Metric LocPrf Weight Path",
]
RD = "Route Distinguisher: 64512:9 (default for vrf BLUE)"
ZERO = b"\nTotal number of prefixes 0 \n"


def route(
    prefix="203.0.113.0/24",
    hop="0.0.0.0",
    status="*>",
    metric="0",
    pref="",
    weight="32768",
    path="i",
):
    return (
        f" {status:<3} {prefix:<16} {hop:<15} {metric:>10} {pref:>6} {weight:>6} {path}"
    )


def display(*routes, named=False):
    header = HEAD + ([RD] if named else [])
    return (
        "\n".join(
            [*header, *routes, "", f"Total number of prefixes {len(routes)} ", ""]
        )
    ).encode("ascii")


def evidence(scope=""):
    """Parse the synthetic summary and check it against the peer detail."""
    row = detail(scope=scope)
    detail_receipt = prior(row)
    raw = body(peer(value="3"), top=["For address family: " + row["af"], *PREFIX[1:]])
    rows = recorded_bgp_summary.parse(raw)
    recorded_bgp_summary.confirm_detail(raw, rows, 8, detail_receipt)
    inventory = ()
    if scope:
        root = Path(__file__).resolve().parents[1] / "examples/routing/responses/edge"
        panel = (
            (root / "vrfs.txt")
            .read_bytes()
            .replace(b"default RD <not set>", b"default RD 64512:9", 1)
        )
        inventory = (prior(*parse("cisco_ios", "vrfs", panel), event=4),)
    return {
        "selection": reader.Selection("192.0.2.1", scope),
        "event": 12,
        "prior": detail_receipt,
        "inventory": inventory,
        "prior_summary": prior(*rows, event=8),
    }


class Advertised(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )
        self.base = evidence()
        self.named = evidence("BLUE")

    def held(self, raw, context=None, **override):
        args = {**(self.base if context is None else context), **override}
        rows, proof, reason = reader.qualify(body=raw, **args)
        self.assertIsNone(rows)
        self.assertEqual(proof, {})
        self.assertRegex(reason, r"^[a-z_]{1,60}$")
        return reason

    def test_exact_recorded_names_and_no_live_registration(self):
        self.assertNotIn(reader.DATASET, profile_commands("cisco_ios"))
        for name in (BASE, NAMED):
            self.assertIsNone(reader.identify("cisco@ios", name + PADDING))
        with patch.object(recorded_vrf, "_SUFFIX", sha(PADDING.encode())):
            for name, context in ((BASE, self.base), (NAMED, self.named)):
                observed = name + PADDING
                selected = reader.identify("cisco@ios", observed)
                self.assertEqual(selected, context["selection"])
                self.assertEqual(selected.dataset, reader.DATASET)
                self.assertNotIn("192.0.2.", repr(selected))
                self.assertNotIn("BLUE", repr(selected))
                self.assertIsNone(reader.identify("cisco@nx-os", observed))
                self.assertIsNone(reader.identify("cisco@ios-xr", observed))
                self.assertEqual(
                    reader.identify("cisco@ios-xe", observed),
                    selected if name == BASE else None,
                )
                for candidate in (
                    None,
                    observed.encode(),
                    name,
                    observed[:-1],
                    observed + " ",
                    observed.upper(),
                    observed + "\n",
                    " " + observed,
                    observed * 2,
                    observed.replace("advertised-routes", "received-routes"),
                    observed.replace("neighbors", "neighbor"),
                    observed.replace("192.0.2.1", "192.0.2.01"),
                    observed.replace("192.0.2.1", "999.0.0.1"),
                    observed.replace("192.0.2.1", "0.0.0.0"),
                    observed.replace("192.0.2.1", "224.0.0.1"),
                    observed.replace("192.0.2.1", "127.0.0.1"),
                    observed.replace("192.0.2.1", "2001:db8::1"),
                    observed.replace(" ", "\t", 1),
                ):
                    self.assertIsNone(reader.identify("cisco@ios", candidate))
            for scope in ("", "*", "all", "DEFAULT", "BLUE RED", "BLUE/RED", "A" * 33):
                self.assertIsNone(
                    reader.identify("cisco@ios", NAMED.replace("BLUE", scope) + PADDING)
                )

    def test_preserve_cells_without_inventing_a_scope_or_zero(self):
        raw = display(route())
        rows, proof, hold = reader.qualify(body=raw, **self.base)
        self.assertIsNone(hold)
        self.assertEqual(
            rows,
            [
                {
                    "neighbor": "192.0.2.1",
                    "address_family": "IPv4 Unicast",
                    "bgp_table_version": "42",
                    "local_router_id": "192.0.2.254",
                    "route_distinguisher": "",
                    "default_vrf": "",
                    "status_codes": "*>",
                    "prefix": "203.0.113.0/24",
                    "next_hop": "0.0.0.0",
                    "metric": "0",
                    "localprf": "",
                    "weight": "32768",
                    "path": "",
                    "origin_codes": "i",
                }
            ],
        )
        self.assertEqual(tuple(rows[0]), reader.COLUMNS)
        self.assertEqual(proof["printed_prefixes"], 1)
        self.assertEqual(proof["detail_row"], 1)
        self.assertEqual(proof["summary_event"], 8)
        self.assertFalse(proof["named_scope"])
        self.assertNotIn("inventory_event", proof)
        self.assertNotIn(b"192.0.2.", encoded(proof))
        for ending in (b"\r\n", b"\r\r\n"):
            self.assertEqual(
                reader.qualify(body=raw.replace(b"\n", ending), **self.base),
                (rows, proof, None),
            )

    def test_named_display_binds_scope_and_preserves_peer_equal_hop(self):
        raw = display(
            route("198.51.100.0/24", "192.0.2.1", "*>i", "1", "100", "0", "64497 ?"),
            route(),
            named=True,
        )
        rows, proof, hold = reader.qualify(body=raw, **self.named)
        self.assertIsNone(hold)
        self.assertEqual([r["next_hop"] for r in rows], ["192.0.2.1", "0.0.0.0"])
        self.assertEqual(
            tuple(rows[0].values()),
            (
                "192.0.2.1",
                "VPNv4 Unicast",
                "42",
                "192.0.2.254",
                "64512:9",
                "BLUE",
                "*>i",
                "198.51.100.0/24",
                "192.0.2.1",
                "1",
                "100",
                "0",
                "64497",
                "?",
            ),
        )
        self.assertEqual(
            proof,
            {
                "basis": "earlier_bgp_detail",
                "detail_event": 7,
                "detail_rows_sha256": self.named["prior"]["rows_sha256"],
                "detail_row": 1,
                "detail_rows": 1,
                "named_scope": True,
                "summary_event": 8,
                "summary_rows_sha256": self.named["prior_summary"]["rows_sha256"],
                "inventory_event": 4,
                "inventory_row": 1,
                "inventory_sha256": self.named["inventory"][0]["rows_sha256"],
                "rd_confirmed": True,
                "printed_prefixes": 2,
            },
        )
        for token in (b"192.0.2.", b"198.51.", b"BLUE", b"64512:9"):
            self.assertNotIn(token, encoded(proof))

    def test_standalone_zero_requires_all_identity_witnesses(self):
        rows, proof, reason = reader.qualify(body=ZERO, **self.named)
        self.assertIsNone(reason)
        self.assertEqual(rows, [])
        self.assertEqual(proof["printed_prefixes"], 0)
        self.assertFalse(proof["rd_confirmed"])
        self.assertEqual(self.named["prior_summary"]["rows"][0]["state"], "3")
        self.assertEqual(
            reader.qualify(body=ZERO + b"\n", **self.named), ([], proof, None)
        )
        for raw in (
            b"",
            b"\n",
            ZERO[1:],
            ZERO[:-1],
            ZERO.rstrip() + b"\n",
            ZERO.replace(b"0", b"00"),
            ZERO.replace(b"0", b"1"),
            ZERO * 2,
            display(named=True),
            ZERO + b"extra\n",
        ):
            self.held(raw, self.named)
        for key, value in (("prior", None), ("prior_summary", None), ("inventory", ())):
            self.held(ZERO, self.named, **{key: value})
        for state in ("Idle", "Active"):
            self.held(ZERO, self.named, prior=prior(detail(scope="BLUE", state=state)))
        (entry,) = self.named["prior_summary"]["rows"]
        for conflicting_id in ("192.0.2.1", "198.51.100.3"):
            bad = prior({**entry, "route_identifier": conflicting_id}, event=8)
            self.held(ZERO, self.named, prior_summary=bad)

    def test_detail_shape_digest_identity_and_order(self):
        raw = display(route())
        for value in (None, True, 7, 8, -1, MAX_EVENTS + 1):
            self.held(raw, event=value)
        for selected in (
            None,
            "BLUE",
            reader.Selection("0.0.0.0", ""),
            reader.Selection("192.0.2.1", "all"),
        ):
            self.held(raw, selection=selected)
        for receipt in (
            None,
            {},
            prior(),
            prior(detail(), event=0),
            prior(detail(), event=True),
            prior(detail(), event=12),
            prior(detail(), event=13),
            prior(detail(), detail()),
            prior(detail("192.0.2.2")),
            prior(detail(scope="BLUE")),
            prior(detail(state="Idle")),
            prior({**detail(), "sessions": "0"}),
            prior({**detail(), "neighbor": "invalid sensitive text"}),
            prior({**detail(), "extra": "BLUE"}),
            prior({"neighbor": "192.0.2.1"}),
            {**self.base["prior"], "rows_sha256": "0" * 64},
            {**self.base["prior"], "duplicate": 1},
        ):
            self.held(raw, prior=receipt)
        self.held(raw, prior=prior(detail(), detail("192.0.2.2")))

    def test_summary_must_match_origin_process_peer_and_table_version(self):
        raw = display(route())
        receipt = self.base["prior_summary"]
        (entry,) = receipt["rows"]
        for invalid in (
            None,
            {},
            {**receipt, "event": 9},
            {**receipt, "event": True},
            {**receipt, "rows_sha256": "0" * 64},
            prior(entry, entry, event=8),
            prior(entry, {**entry, "neighbor": "192.0.2.2"}, event=8),
        ):
            self.held(raw, prior_summary=invalid)
        for changes in (
            {"route_identifier": "192.0.2.2"},
            {"neighbor": "192.0.2.2"},
            {"address_family": "VPNv4 Unicast"},
            {"as": "64497"},
            {"state": "Active"},
            {"state": "3 extra"},
            {"version": "6"},
            {"bgp_table_version": "41", "routing_table_version": "41"},
            {"routing_table_version": "41"},
            {"local_as": "0"},
            {"unrecognized": "BLUE"},
        ):
            self.held(raw, prior_summary=prior({**entry, **changes}, event=8))
        self.held(raw.replace(b"192.0.2.254", b"192.0.2.1"))
        self.held(raw.replace(b"192.0.2.254", b"198.51.100.3"))
        self.held(raw.replace(b"version is 42", b"version is 41"))

    def test_named_vrf_witness_and_distinguisher_agreement(self):
        raw = display(route(), named=True)
        self.held(raw)
        self.held(display(route()), self.named)
        self.held(raw.replace(b"BLUE", b"blue"), self.named)
        self.held(raw.replace(b"64512:9", b"64512:10"), self.named)
        self.held(raw.replace(RD.encode(), (RD + "\n" + RD).encode()), self.named)
        self.held(raw, self.named, prior=prior(detail(scope="blue")))
        (receipt,) = self.named["inventory"]
        record = receipt["rows"][0]
        for bad in (
            (),
            None,
            [receipt],
            (receipt, receipt),
            ({**receipt, "rows_sha256": "0" * 64},),
            (prior(record, record, event=4),),
            (prior({**record, "vrf": "blue"}, event=4),),
            (prior(record, {**record, "vrf": "blue"}, event=4),),
            *((prior(record, event=n),) for n in (True, 0, 7, 8, 9, 11, 12, 13)),
        ):
            self.held(raw, self.named, inventory=bad)
        for invalid in (
            "",
            "<not set>",
            "0:1",
            "65536:9",
            "1:4294967296",
            "1:00",
            "1:1:1",
        ):
            bad = (prior({**record, "rd": invalid}, event=4),)
            self.held(ZERO, self.named, inventory=bad)
            self.held(raw, self.named, inventory=bad)

    def test_reject_partial_reordered_or_count_inconsistent_tables(self):
        raw = display(route())
        for pos in range(len(raw)):
            self.held(raw[:pos])
        lines = raw.splitlines(keepends=True)
        for pos in range(len(lines)):
            self.held(b"".join(lines[:pos] + lines[pos + 1 :]))
            self.held(b"".join(lines[:pos] + [lines[pos]] + lines[pos:]))
        self.held(display(route(), route()))
        self.held(raw.replace(b"prefixes 1 ", b"prefixes 2 "))
        self.held(raw.replace(b"prefixes 1 ", b"prefixes 0 "))
        self.held(raw.replace(b"prefixes 1 ", b"prefixes 1"))
        self.held(raw.replace(b"Weight Path", b"Path Weight"))
        self.held(raw.replace(b"Origin codes", b"Unsupported"))
        # Keep one of twelve rows and clip the last digit and delimiter.
        many = display(*(route(f"198.51.100.{i}/32") for i in range(12)))
        self.assertEqual(len(reader.qualify(body=many, **self.base)[0]), 12)
        truncated = many.splitlines(keepends=True)
        self.held(b"".join(truncated[:9] + truncated[-2:]).replace(b"12 \n", b"1\n"))

    def test_grid_failures_never_return_a_partial_table(self):
        for line in (
            route("203.0.113.1/24"),
            route("203.0.113.0"),
            route("203.0.113.0/33"),
            route("0.0.0.0/00"),
            route("224.0.0.0/24"),
            route("999.0.0.0/8"),
            route(hop="127.0.0.1"),
            route(hop="300.0.0.1"),
            route(hop="224.0.0.1"),
            route(weight="65536"),
            route(weight="001"),
            route(metric=""),
            route(metric="4294967296"),
            route(pref="100"),
            route(status="*>i"),
            route(status="r>i"),
            route(path="0 ?"),
            route(path="4294967295 ?"),
            route(path="64497 64498 ?"),
            route(path="i extra"),
            route(path=""),
            route(path="{64497} i"),
            route() + " ",
            route()[1:],
            route().replace(" 0 ", "0  "),
        ):
            self.held(display(route("198.51.100.0/24"), line))

    def test_unsafe_frames_and_diagnostics_preserve_fixed_reasons(self):
        raw = display(route())
        for bad, expected in (
            (b"% Invalid input\n", "command_rejected"),
            (raw + b"--More--", "pager"),
            (raw.replace(b"\n", b"\r\r\r\n", 1), "unsupported_control"),
            (raw + b"\x00", "unsupported_control"),
            (raw + b"\xff", "unsupported_control"),
            (raw + b"\t", "unsupported_control"),
            (b"x" * (MAX_LINE + 1), "response_limit"),
            (b"x" * 4097 + b"\n", "response_limit"),
            (b"\n" * 65537 + raw, "response_limit"),
        ):
            self.assertEqual(self.held(bad, prior=None), expected)
        damaged = deepcopy(self.named)
        damaged["inventory"][0]["rows"][0]["rd"] = "sensitive replacement"
        self.held(ZERO, damaged)
