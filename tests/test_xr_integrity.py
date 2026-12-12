"""XR role preservation and refusal tests independent of the baseline corpus run."""

import json
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import history
from relaymap.analysis import lookup
from relaymap.catalog import parse
from relaymap.engine import Files, digest, encode, recover, run, verify
from relaymap.facts import inventory_facts
from relaymap.jobs import inspect_result
from relaymap.pages import PagedRows
from relaymap.xr import observations
from tests.test_xr import (
    BLUE,
    DEST,
    FLEET,
    HUB,
    PROFILE,
    RED,
    SOURCE,
    result,
    text,
)


class NativeChecks(unittest.TestCase):
    def test_cross_vrf_backup_heading_and_native_error_tokens_are_distinct(self):
        raw = text(RED)
        for key, body in (
            (RED, text(BLUE)),
            ("routes", raw),
            (RED, raw.replace(b"VRF: red", b"VRF: RED")),
            (RED, raw.replace(b"VRF: red", b"VRF: red\nVRF: red")),
            (RED, raw.replace(b"(!) - FRR Backup path", b"")),
            (RED, raw.replace(b"192.0.2.2,", b"192.0.2.2 (nexthop in vrf default),")),
            (RED, raw + text(BLUE)),
            (RED, raw + b"% Invalid input detected\n"),
            (RED, raw.replace(b"203.0.113.0/24", b"203.0.113.1/24")),
            (RED, raw.replace(b"[110/0]", b"[110/0] garbage")),
            (RED, raw.replace(b"0.0.0.0/0 [1/0]", b"0.0.0.0/0 [1/]")),
        ):
            with self.subTest(key=key, bytes=len(body)), self.assertRaises(ValueError):
                parse(PROFILE, key, body)

    def test_ospf_refuses_ambiguous_sections_and_changed_totals(self):
        key = "ospf_vrf_neighbors"
        raw = text(key)
        for malformed in (
            raw.replace(b"Total neighbor count: 2", b"Total neighbor count: 1", 1),
            raw.replace(b", VRF green", b", VRF red"),
            raw.replace(b", VRF green", b""),
            raw.replace(b"Neighbor is up for 5w0d", b""),
            raw.replace(b"192.0.2.2 ", b"999.0.2.2 ", 1),
            raw.replace(b"Total neighbor count: 2", b"unexpected syntax", 1),
            raw + raw,
        ):
            self.assertNotEqual(malformed, raw)
            with self.assertRaises(ValueError):
                parse(PROFILE, key, malformed)
        with self.assertRaises(ValueError):
            parse(PROFILE, "ospf", raw)
        name = "ospf_vrf_interfaces"
        data = text(name)
        changed = data.replace(b"Interfaces for OSPF 1,", b"Interfaces for OSPF 2,", 1)
        with self.assertRaisesRegex(ValueError, "routing_scope_mismatch"):
            parse(PROFILE, name, changed)

    def test_bgp_holds_duplicate_identifiers_misaligned_rows_and_wrong_group_names(
        self,
    ):
        key = "bgp_vrf_summary"
        body = text(key)
        for value in (
            body.replace(b"192.0.2.8 ", b"192.0.2.14 "),
            body.replace(b"BGP VRF red,", b"BGP VRF blue,"),
            body.replace(b"192.0.2.8 ", b"999.0.2.8 "),
            body.replace(b"192.0.2.8 ", b"missing-address "),
            body.replace(b"VRF: blue", b"VRF: red"),
            body.replace(b"Spk", b""),
            body + body,
        ):
            self.assertNotEqual(value, body)
            with self.assertRaises(ValueError):
                parse(PROFILE, key, value)


class Integrity(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out = self.root / "original"

    def test_replayed_table_markers_cannot_be_dropped_added_or_retyped(self):
        run(FLEET, Files(SOURCE), self.out)
        original = self.out / "journal/0.json"
        receipt = json.loads(original.read_bytes())
        self.assertEqual(result({"devices": [receipt]})["backup_rows"], [2])
        for i, val in enumerate(([], [True], [2.0], [1], [3], [2, 2])):
            with self.subTest(marker=val):
                clone = shutil.copytree(self.out, self.root / str(i))
                obj = json.loads(original.read_bytes())
                result({"devices": [obj]})["backup_rows"] = val
                (clone / "journal/0.json").write_bytes(encode(obj))
                with self.assertRaises(ValueError):
                    verify(clone)
        snap = self.out / "snapshot.json"
        capture = json.loads(snap.read_bytes())
        result(capture)["backup_rows"] = []
        snap.write_bytes(encode(capture))
        (self.out / "snapshot.sha256").write_text(digest(encode(capture)) + "\n")
        with self.assertRaisesRegex(ValueError, "differs"):
            verify(self.out)

    def test_interrupted_device_set_can_recover_the_verified_route_decision(self):
        stop = threading.Event()
        with self.assertRaises(InterruptedError):
            run(
                FLEET,
                Files(SOURCE),
                self.out,
                workers=1,
                stop=stop,
                progress=lambda *_: stop.set(),
            )
        self.assertFalse((self.out / "snapshot.sha256").exists())
        replay = recover(self.out, self.root / "copy")
        self.assertEqual(verify(self.root / "copy"), replay)
        self.assertEqual(result(replay)["backup_rows"], [2])
        self.assertEqual(observations(replay)["routes"][1]["transaction"], "recovery")
        self.assertTrue(observations(replay)["incomplete"])

    def test_forced_paging_preserves_global_positions_and_history(self):
        with (
            patch("relaymap.pages.INLINE_ROWS", 1),
            patch("relaymap.pages.PAGE_ROWS", 1),
        ):
            source = run(FLEET, Files(SOURCE), self.out)
            current = verify(self.out)
            self.assertEqual(current, source)
            self.assertIsInstance(result(current)["rows"], PagedRows)
            self.assertEqual(lookup(current, HUB, DEST, "red")["backup_rows"], [2])
            self.assertEqual(
                lookup(current, HUB, DEST, "red")["rows"][0]["next_hop"], "192.0.2.2"
            )
            self.assertEqual(
                inspect_result(self.out, HUB, RED, offset=1, limit=1)["rows"][0][
                    "next_hop"
                ],
                "192.0.2.8",
            )
            book = history.build(self.out, self.root / "history")
            self.assertEqual(
                book, history.verify_history(self.root / "history", source=self.out)
            )
            self.assertEqual(history._table(result(current))["backup_rows"], 1)

    def test_vrf_and_peer_capability_cannot_be_backdated(self):
        run(FLEET, Files(SOURCE), self.out)
        plan = self.out / "plan.json"
        saved = json.loads(plan.read_bytes())
        saved["versions"]["relaymap"] = "0.23.0"
        plan.write_bytes(encode(saved))
        with self.assertRaisesRegex(ValueError, "compatible collector"):
            verify(self.out)

    def test_real_zero_prefix_count_and_unknown_state_are_not_conflated(self):
        clone = shutil.copytree(SOURCE, self.root / "clone")
        path = clone / HUB / "bgp_vrf_summary.txt"
        body = path.read_bytes()
        edited = body.replace(b"         19\n", b"          0\n")
        self.assertNotEqual(body, edited)
        path.write_bytes(edited)
        value = run(FLEET, Files(clone), self.out)
        self.assertEqual(verify(self.out), value)
        peer = next(
            p for p in inventory_facts(value)["peers"] if p["peer"] == "192.0.2.14"
        )
        self.assertEqual((peer["prefixes"], peer["state"]), ("0", None))
        self.assertEqual(value["discovery"][3]["round"], 2)

    def test_reordered_and_retained_observations_never_count_as_new_evidence(self):
        original = run(FLEET, Files(SOURCE), self.out)
        follow = run(
            FLEET, Files(SOURCE), self.root / "next", refresh=self.out, selected=[HUB]
        )
        self.assertEqual(verify(self.root / "next"), follow)
        self.assertEqual(result(original)["backup_rows"], result(follow)["backup_rows"])
        brief = observations(follow)
        self.assertTrue(brief["incomplete"])
        self.assertEqual(
            {r["transaction"] for r in brief["routes"] if r["device"] != HUB},
            {"retained"},
        )
