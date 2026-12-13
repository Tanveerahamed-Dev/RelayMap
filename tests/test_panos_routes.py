"""Check discovery and both route projections without opening a socket."""

import gzip
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import pages
from relaymap.catalog import parse
from relaymap.engine import Files, run, verify
from relaymap.inventory import inventory
from relaymap.paths import route_candidates

# Simulated documentation addresses. Field order, spacing and route flags follow
# https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000PNOTCA4
# and the pinned parser fixture linked from docs/discovery.md.
PROFILE = "paloalto_panos"
HEADER = (
    "flags: A:active, ?:loose, C:connect, H:host, S:static, ~:internal, R:rip, O:ospf, B:bgp,",
    "VIRTUAL ROUTER: default (id 1)",
    "  ==========",
    f"{'destination':44}{'nexthop':40}{'metric':7}{'flags':11}{'age':6}{'interface':19}next-AS",
)
OBSERVATIONS = (
    ("0.0.0.0/0", "192.0.2.1", "10", "A S", "ethernet1/3"),
    ("192.0.2.0/24", "192.0.2.7", "0", "A C", "ethernet1/3"),
    ("192.0.2.7/32", "0.0.0.0", "0", "A H", ""),
    ("198.51.100.0/24", "198.51.100.7", "0", "A C", "tunnel.100"),
    ("198.51.100.7/32", "0.0.0.0", "0", "A H", ""),
)


def sample(*, padded=False, total=5):
    lines = list(HEADER)
    for prefix, hop, metric, flags, port in OBSERVATIONS:
        body = f"{prefix:44}{hop:40}{metric:7}{flags:17}{port:30}"
        lines.append(body if padded else body.rstrip())
    if total is not None:
        lines.append(f"total routes shown: {total}")
    return "\r\n".join(lines).encode()


def planned():
    source = {
        "name": "edge",
        "platform": PROFILE,
        "host": "203.0.113.1",
        "datasets": ["routes"],
    }
    conditional = [
        {
            "name": name,
            "platform": PROFILE,
            "host": address,
            "datasets": ["routes"],
            "seed": False,
            "via": ["route_next_hop"],
        }
        for name, address in (
            ("ethernet", "192.0.2.7"),
            ("tunnel", "198.51.100.7"),
            ("gateway", "192.0.2.1"),
        )
    ]
    return inventory({"devices": [source, *conditional]})


class PanRoutes(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("network")))
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def collect(self, source):
        calls = []

        class Observe(Files):
            def collect(self, device, limit, stop):
                calls.append(device.name)
                yield from super().collect(device, limit, stop)

        edge = self.base / "input" / "edge"
        edge.mkdir(parents=True)
        (edge / "routes.txt").write_bytes(source)
        out = self.base / "run"
        snap = run(planned(), Observe(edge.parent), out, workers=1)
        self.assertEqual(snap, verify(out))
        self.assertEqual((out / "raw" / "0-routes.bin").read_bytes(), source)
        return snap, calls

    def test_connected_addresses_cannot_start_a_device(self):
        body = sample(padded=True)
        snap, calls = self.collect(body)
        self.assertEqual(calls, ["edge", "gateway"])
        self.assertEqual([d["depth"] for d in snap["devices"]], [0, None, None, 1])
        self.assertEqual([d["eligible_rows"] for d in snap["discovery"]], [0, 0, 0, 1])
        (proof,) = snap["discovery"][-1]["evidence"]
        self.assertEqual((proof["dataset"], proof["row"]), ("routes", 1))
        self.assertEqual(proof["sha256"], hashlib.sha256(body).hexdigest())

    def check_paths(self, snapshot):
        for ip, expected, index in (
            ("192.0.2.18", "connected_route", 2),
            ("192.0.2.7", "local_route", 3),
            ("198.51.100.9", "connected_route", 4),
            ("198.51.100.7", "local_route", 5),
            ("203.0.113.42", "next_hop_unobserved", 1),
        ):
            with self.subTest(ip=ip):
                (branch,) = route_candidates(snapshot, "edge", ip)["branches"]
                self.assertEqual(branch["stop"], expected)
                (step,) = branch["steps"]
                self.assertEqual(step["row"], index)
                self.assertEqual(step["via"], "192.0.2.1" if index == 1 else None)
                self.assertEqual(step["owners"], [])

    def test_native_cells_and_inline_route_index_remain_separate(self):
        snap, _ = self.collect(sample(padded=True))
        self.check_paths(snap)
        rows = snap["devices"][0]["results"][0]["rows"]
        self.assertEqual([r["nexthop_ip"] for r in rows], [x[1] for x in OBSERVATIONS])
        self.assertEqual([r["nexthop_if"] for r in rows], [x[4] for x in OBSERVATIONS])
        html = (self.base / "run" / "report.html").read_text("utf8")
        obj = html.split('<script id="snapshot" type="application/json">')[1].split(
            "</script>"
        )[0]
        table = json.loads(obj)["runs"][0]["devices"][0]["results"][0]
        self.check_index(table["route_index"])

    def check_index(self, entries):
        self.assertEqual([r[0] for r in entries], [1, 2, 3, 4, 5])
        self.assertEqual([r[4] for r in entries], [x[1] for x in OBSERVATIONS])
        self.assertEqual(
            [r[7] for r in entries],
            [None, "connected_route", "local_route", "connected_route", "local_route"],
        )

    def test_paged_projection_preserves_terminal_flags(self):
        with patch.object(pages, "INLINE_ROWS", 1):
            snap, _ = self.collect(sample(padded=True))
            (block,) = (self.base / "run" / "tables").glob("*.json.gz")
            self.check_index(
                json.loads(gzip.decompress(block.read_bytes()))["route_index"]
            )
            self.check_paths(snap)

    def test_trimmed_cells_require_matching_rows_and_replay_exact_original_bytes(self):
        body = sample()
        self.assertNotEqual(body, sample(padded=True))
        self.assertEqual(
            parse(PROFILE, "routes", body),
            parse(PROFILE, "routes", sample(padded=True)),
        )
        snap, calls = self.collect(body)
        self.assertEqual(calls, ["edge", "gateway"])
        self.check_paths(snap)

    def test_inconsistent_totals_leave_all_targets_unobserved(self):
        snap, calls = self.collect(sample(padded=True, total=98))
        self.assertEqual(calls, ["edge"])
        result = snap["devices"][0]["results"][0]
        self.assertEqual((result["error"], result["rows"]), ("incomplete_output", []))
        self.assertEqual([r["round"] for r in snap["discovery"]], [1, None, None, None])

    def test_trimmed_incomplete_inputs_are_not_repaired(self):
        for body in (
            sample(total=None),
            sample(total=98),
            sample().replace(b"tunnel.100", b""),
            sample().replace(b"ethernet1/3", b"ethernet1/3 ethernet1/3", 1),
            sample(padded=True) + b"\r\n" + sample().splitlines()[5],
            sample(padded=True) + b"\r\n" + sample().splitlines()[-1],
            sample(padded=True).replace(b"/32", b"/24"),
            sample(padded=True).replace(b"A C", b"  C"),
            sample().replace(b"VIRTUAL ROUTER: default (id 1)\r\n", b""),
            sample().replace(b"  next-AS", b" next-AS"),
        ):
            with (
                self.subTest(digest=hashlib.sha256(body).hexdigest()),
                self.assertRaises(ValueError),
            ):
                parse(PROFILE, "routes", body)

    def test_a_single_trimmed_interface_cannot_be_silently_lost(self):
        # Without the final spaces, the template alone can return a row with
        # an empty interface even though the original text still has a port.
        lines = sample().splitlines()
        record = b"\r\n".join(lines[:6])
        with self.assertRaisesRegex(ValueError, "^incomplete_output$"):
            parse(PROFILE, "routes", record)
        counted = record + b"\r\ntotal routes shown: 2"
        rows = parse(PROFILE, "routes", counted)
        self.assertEqual([row["nexthop_if"] for row in rows], ["ethernet1/3"] * 2)
        self.assertEqual([row["flags"] for row in rows], ["A S", "A C"])
