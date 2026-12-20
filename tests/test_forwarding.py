"""The ordinary routing table and controller views cannot stand in for a FIB."""

import copy
import json
import shutil
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import (
    collection_scope,
    forwarding,
    history,
    operation_sources,
    source_plan,
)
from relaymap import forwarding_tables as fw
from relaymap.analysis import compare
from relaymap.catalog import COMMANDS, DEFAULT_DATASETS, parse, template_files
from relaymap.changes import changes
from relaymap.checks import columns
from relaymap.engine import Files, _validate_plan, digest, encode, recover, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.jobs import inspect_result
from relaymap.pages import PagedRows
from relaymap.workspace import build_forwarding_demo
from tests.test_collection_scope import drop
from tests.test_scheduling import cli

HERE = Path(__file__).resolve().parents[1] / "examples" / "forwarding"
INPUT = HERE / "responses"
CONFIG = HERE / "inventory.json"
NEXUS, EDGE, BRANCH = DEVICES = inventory(read_json(CONFIG))
TARGET = "198.51.100.5"
DIFFERENT = "203.0.113.85"
DISCARD = "198.51.100.221"


def raw(device, key):
    return (INPUT / device.name / (key + ".txt")).read_bytes()


def change(device, key, a, b):
    original = raw(device, key)
    if not original.count(a):
        raise AssertionError(a)
    return original.replace(a, b, 1)


def page_data():
    lines = raw(NEXUS, fw.FIB).decode().splitlines()[:5]
    for i in range(1200):
        target = f"198.{18 + i // 1000}.{i % 1000 // 250}.{i % 250 + 1}"
        lines.append(
            ("*" if i in (3, 511, 1023, 1199) else "")
            + target
            + "/32   192.0.2.2    Vlan20"
        )
    return ("\n".join(lines) + "\n").encode()


class Shapes(unittest.TestCase):
    def test_headers_literals_defaults_and_fixed_selector(self):
        for d, k, literal, n, t in (
            (EDGE, fw.FIB, "show ip cef", 4, "show_ip_cef"),
            (EDGE, fw.DETAIL, "show ip cef detail", 4, "show_ip_cef_detail"),
            (
                NEXUS,
                fw.FIB,
                "show forwarding ipv4 route",
                4,
                "show_forwarding_ipv4_route",
            ),
            (
                NEXUS,
                fw.ADJ,
                "show forwarding adjacency",
                7,
                "show_forwarding_adjacency",
            ),
        ):
            p = d.platform
            self.assertEqual(COMMANDS[p][k], literal)
            self.assertNotIn(k, DEFAULT_DATASETS[p])
            self.assertEqual(template_files(p, k), (p + "_" + t + ".textfsm",))
            self.assertEqual(len(columns(p, k)), n)
            data = raw(d, k)
            rows = parse(p, k, data)
            self.assertEqual(tuple(rows[0]), columns(p, k))
            self.assertEqual(parse(p, k, data.replace(b"\n", b"\r\n")), rows)
            self.assertEqual(
                fw.proof(p, k, data, True),
                fw.proof(p, k, data.replace(b"\n", b"\r\n"), True),
            )
            for other in COMMANDS[p]:
                if k != other:
                    with self.assertRaises(ValueError):
                        parse(p, other, data)
        self.assertEqual(
            parse(fw.NX, fw.FIB, raw(NEXUS, fw.FIB))[1]["nexthop"],
            ["192.0.2.2", "192.0.2.3"],
        )
        self.assertEqual(
            parse(fw.NX, fw.FIB, raw(NEXUS, fw.FIB))[1]["interface"],
            ["Vlan20", "Vlan30"],
        )

    def test_cross_platform_shifted_slots_extra_cells_and_abbreviations(self):
        for d, k, x, y in (
            (NEXUS, fw.FIB, b"default/base", b"other/base"),
            (NEXUS, fw.FIB, b"198.51.100.0/24", b"198.51.100.4/24"),
            (NEXUS, fw.FIB, b"203.0.113.0/24", b"198.51.100.0/24"),
            (NEXUS, fw.FIB, b"Vlan20", b""),
            (NEXUS, fw.FIB, b"Vlan30", b"Vlan30 extra"),
            (NEXUS, fw.ADJ, b"slot  2", b"slot  1"),
            (NEXUS, fw.ADJ, b"Vlan10", b"Vlan10 extra"),
            (NEXUS, fw.ADJ, b"0200.0000.1001", b"bad"),
            (NEXUS, fw.ADJ, b"192.0.2.2", b"192.0.2.300"),
            (EDGE, fw.DETAIL, b"4/0", b"3/0"),
            (EDGE, fw.DETAIL, b"4 prefixes", b"9 prefixes"),
            (EDGE, fw.DETAIL, b"VRF Default", b"VRF BLUE"),
            (EDGE, fw.DETAIL, b"flags [default route]", b"flags []"),
            (EDGE, fw.DETAIL, b"nexthop 192.0.2.1", b"nexthop 192.0.2.550"),
            (EDGE, fw.FIB, b"drop", b"missing"),
            (EDGE, fw.FIB, b"Next Hop", b"Interface"),
        ):
            with self.subTest(key=k, field=x), self.assertRaises(ValueError):
                parse(d.platform, k, change(d, k, x, y))
        with self.assertRaisesRegex(ValueError, "incomplete_output"):
            parse(fw.NX, fw.ADJ, raw(NEXUS, fw.ADJ) + b"\nslot  3\n=======\n")
        with self.assertRaises(ValueError):
            parse(fw.IOS, fw.FIB, raw(NEXUS, fw.FIB))
        with self.assertRaises(ValueError):
            parse(fw.NX, fw.FIB, raw(EDGE, fw.FIB))

    def test_counts_independent_of_snapshot_status(self):
        current = raw(BRANCH, fw.DETAIL)
        self.assertEqual(
            fw.proof(fw.IOS, fw.DETAIL, current, False),
            {"scope": "VRF Default", "prefix_lines": 3, "declared": 4},
        )
        for body in (current, raw(EDGE, fw.DETAIL) * 2):
            with self.assertRaisesRegex(ValueError, "incomplete_output"):
                parse(fw.IOS, fw.DETAIL, body)
        empty = b"%IPv4 CEF not running"
        with self.assertRaisesRegex(ValueError, "command_rejected"):
            parse(fw.IOS, fw.FIB, empty)
        with self.assertRaises(ValueError):
            parse(fw.IOS, fw.DETAIL, empty)

    def test_source_plan_and_filter_do_not_add_reads_or_dynamic_suffixes(self):
        data = read_json(CONFIG)
        for k in ("fib.BLUE", "cef_detail.RED", "forwarding_adjacency.10"):
            with self.assertRaises(ValueError):
                inventory({"devices": [{**data["devices"][0], "datasets": [k]}]})
        review = source_plan.read_plan(CONFIG)
        records = operation_sources.entries(operation_sources.catalog())
        source_plan.check(review, records)
        for profile, table in fw.COMMANDS.items():
            for key, cmd in table.items():
                rec = records[source_plan.entry_id("fixed", profile, key)]
                self.assertEqual(rec["command"], cmd)
                self.assertTrue(rec["index_full_match"])
                self.assertEqual(bool(rec["matrix"]), key == fw.DETAIL)
        for d in (NEXUS, EDGE):
            for key in fw.COMMANDS[d.platform]:
                scoped = collection_scope.prepare([d], drop([key]))
                self.assertEqual(
                    scoped[0].commands,
                    {k: v for k, v in d.commands.items() if k != key},
                )
                self.assertEqual(
                    collection_scope.verify_document(scoped.receipt()), scoped
                )


class Evidence(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        self.out = self.root / "result"

    def trial(self, name, files, devices=(NEXUS,)):
        path = self.root / name
        shutil.copytree(INPUT, path)
        for (device, key), body in files.items():
            target = path / device / (key + ".txt")
            target.write_bytes(body)
        dest = self.root / ("output-" + name)
        snap = run(list(devices), Files(path), dest)
        self.assertEqual(encode(verify(dest)), encode(snap))
        return snap

    def test_cli_keeps_continuation_forwarding_evidence_in_review(self):
        class StopSecond(Files):
            def collect(self, device, limit, stop):
                if device.name == EDGE.name:
                    raise InterruptedError("fixture stopped before the second device")
                yield from super().collect(device, limit, stop)

        cut, recovered, continued, fresh = (
            self.root / name for name in ("cut", "recovered", "continued", "fresh")
        )
        devices = [NEXUS, EDGE]
        with self.assertRaises(InterruptedError):
            run(devices, StopSecond(INPUT), cut, workers=1)
        recover(cut, recovered)
        run(devices, Files(INPUT), continued, resume=recovered)
        run(devices, Files(INPUT), fresh)
        snapshot = verify(continued)
        self.assertEqual(set(snapshot["continuation"]["retained"]), {"0"})

        def pin(folder):
            return digest((folder / "snapshot.json").read_bytes())

        def lookup(folder, device):
            return cli("forwarding", "lookup", folder, device.name, TARGET,
                       "--table", fw.FIB, "--expected", pin(folder))

        report = (continued / "report.html").read_bytes()
        fresh_code, current = lookup(fresh, NEXUS)
        self.assertEqual((fresh_code, current["basis"]), (0, "current"))
        _, assigned = lookup(continued, EDGE)
        self.assertEqual(assigned["basis"], "current")
        self.assertNotIn("earlier_or_recovered", assigned["review"])
        recovered_code, earlier = lookup(recovered, NEXUS)
        self.assertEqual((recovered_code, earlier["basis"]), (2, "recovery"))
        continued_code, carried = lookup(continued, NEXUS)
        self.assertEqual((continued_code, carried["basis"]), (2, "continued"))
        self.assertIn("earlier_or_recovered", carried["review"])
        for field in ("routing", "forwarding", "adjacency", "comparison"):
            self.assertEqual(carried[field], earlier[field], field)

        code, coverage = cli("forwarding", "coverage", continued, "--expected", pin(continued))
        self.assertEqual(code, 2)
        self.assertTrue(coverage["incomplete"])
        self.assertEqual({row["basis"] for row in coverage["coverage"] if row["device"] == NEXUS.name},
                         {"continued"})
        self.assertEqual({row["basis"] for row in coverage["coverage"] if row["device"] == EDGE.name},
                         {"current"})
        self.assertEqual({row["basis"] for row in forwarding.summary(snapshot)["coverage"]},
                         {"current"})
        replay_code, _ = cli("replay", continued, "--expected", pin(continued))
        self.assertEqual(replay_code, 0)
        self.assertEqual((continued / "report.html").read_bytes(), report)

    def test_two_way_observations_have_row_level_evidence_and_no_activation(self):
        snap = build_forwarding_demo(self.out)
        info = forwarding.summary(snap)
        self.assertTrue(info["incomplete"])
        self.assertEqual((info["accepted"], info["requested"]), (4, 5))
        self.assertEqual(info["coverage"][-1]["declared"], 4)
        self.assertEqual(info["coverage"][-1]["prefix_lines"], 3)
        self.assertIsNone(info["coverage"][-1]["rows"])
        self.assertEqual(info["coverage"][0]["starred_rows"], 1)
        paths = forwarding.lookup(snap, NEXUS.name, TARGET)
        self.assertEqual((paths["comparison"], paths["review"]), (forwarding.MATCH, []))
        self.assertEqual([r["row"] for r in paths["forwarding"]["paths"]], [2, 2])
        self.assertEqual([r["row"] for r in paths["routing"]["paths"]], [2, 3])
        self.assertEqual(paths["adjacency"]["scope"], "unlabelled")
        obs = paths["adjacency"]["observations"]
        self.assertEqual([r["hop"] for r in obs], ["192.0.2.2", "192.0.2.3"])
        self.assertEqual([r["row"] for item in obs for r in item["rows"]], [2, 6, 3, 7])
        self.assertTrue(all(r["state"] == "observed" for r in obs))
        self.assertFalse(snap["links"])
        for key, part in (
            ("routes", "routing"),
            (fw.FIB, "forwarding"),
            (fw.ADJ, "adjacency"),
        ):
            self.assertEqual(paths[part]["sha256"], digest(raw(NEXUS, key)))
        self.assertEqual(
            [s["device"] for s in info["coverage"]],
            [NEXUS.name, NEXUS.name, EDGE.name, EDGE.name, BRANCH.name],
        )

    def test_null_marked_and_next_hop_differences_do_not_claim_delivery(self):
        data = build_forwarding_demo(self.out)
        selected = forwarding.lookup(data, NEXUS.name, DISCARD)
        self.assertEqual(selected["routing"]["prefix"], "198.51.100.0/24")
        self.assertEqual(selected["forwarding"]["prefix"], "198.51.100.128/25")
        self.assertEqual(selected["forwarding"]["paths"][0]["action"], "drop")
        self.assertEqual(selected["review"], ["different_prefixes", "null_interface"])
        self.assertFalse(selected["adjacency"]["observations"])
        actual = forwarding.lookup(data, NEXUS.name, DIFFERENT)
        self.assertEqual(actual["comparison"], "different_next_hops")
        self.assertTrue(actual["forwarding"]["paths"][0]["marked"])
        self.assertEqual(
            actual["review"],
            ["different_next_hops", "marked_prefix", "adjacency_needs_review"],
        )
        self.assertEqual(
            actual["adjacency"]["observations"][0]["state"], "different_rewrites"
        )
        record = inspect_result(self.out, NEXUS.name, fw.FIB, offset=2, limit=2)
        self.assertEqual(record["forwarding_proof"]["marked_rows"], [4])
        self.assertNotIn("starred", record["forwarding_proof"])

    def test_no_implicit_join_to_named_vrf_and_no_table_substitution(self):
        data = build_forwarding_demo(self.out)
        failed = forwarding.lookup(data, BRANCH.name, DIFFERENT)
        self.assertEqual(failed["comparison"], "insufficient_evidence")
        self.assertEqual(failed["forwarding"]["error"], "incomplete_output")
        self.assertFalse(failed["forwarding"]["paths"])
        for selection in (None, fw.ADJ, "routes"):
            with self.assertRaises(ValueError):
                forwarding.lookup(data, EDGE.name, TARGET, selection)
        for address in (
            0,
            True,
            None,
            "example",
            "2001:db8::1",
            "192.0.2.1/24",
            "01.02.03.004",
        ):
            with self.assertRaises(ValueError):
                forwarding.lookup(data, NEXUS.name, address)
        for key in (fw.DETAIL, fw.FIB):
            out = forwarding.lookup(data, EDGE.name, TARGET, key)
            self.assertEqual(
                out["review"], ["interface_unknown", "routing_context_unverified"]
            )
        named = copy.deepcopy(data)
        for row in named["devices"][0]["results"][0]["rows"]:
            row["vrf"] = "BLUE"
        out = forwarding.lookup(named, NEXUS.name, TARGET)
        self.assertEqual(out["routing"]["state"], "scope_unavailable")
        self.assertIsNone(out["routing"]["scope"])
        self.assertEqual(out["comparison"], "insufficient_evidence")
        data["devices"][0]["results"][0]["rows"][1]["nexthop_vrf"] = "RED"
        self.assertEqual(
            forwarding.lookup(data, NEXUS.name, TARGET)["comparison"],
            "unresolved_route",
        )

    def test_marker_changes_are_by_prefix_not_position(self):
        original = self.trial("original", {})
        unchanged = raw(NEXUS, fw.FIB)
        altered = self.trial(
            "altered", {(NEXUS.name, fw.FIB): unchanged.replace(b"*", b"")}
        )
        result = changes(original, altered)
        self.assertEqual(result["summary"], {"unchanged": 2, "rows_changed": 1})
        (delta,) = compare(original, altered)["changed"]
        self.assertEqual(delta["added"], [])
        self.assertEqual(delta["removed"], [])
        self.assertEqual(
            delta["forwarding_markers"]["before"],
            {"count": 1, "sample": [{"prefix": "203.0.113.0/24", "row": 4}]},
        )

        def historical(s):
            return history.summarize(s, "local")["devices"][0]["tables"][1][
                "rows_sha256"
            ]

        self.assertNotEqual(historical(original), historical(altered))
        moved_body = unchanged.replace(b"*", b"").replace(
            b"198.51.100.0/24", b"*198.51.100.0/24"
        )
        moved = self.trial("moved", {(NEXUS.name, fw.FIB): moved_body})
        (moved_record,) = compare(original, moved)["changed"]
        self.assertEqual(
            moved_record["forwarding_markers"]["before"],
            {"count": 1, "sample": [{"prefix": "203.0.113.0/24", "row": 4}]},
        )
        self.assertEqual(
            moved_record["forwarding_markers"]["after"],
            {"count": 1, "sample": [{"prefix": "198.51.100.0/24", "row": 2}]},
        )
        self.assertNotEqual(historical(original), historical(moved))
        body = unchanged.splitlines(keepends=True)
        reordered = b"".join([*body[:5], body[-1], *body[5:-1]])
        other = self.trial("reordered", {(NEXUS.name, fw.FIB): reordered})
        self.assertEqual(historical(other), historical(original))
        self.assertFalse(compare(original, other)["changed"])
        self.assertEqual(changes(original, other)["summary"], {"unchanged": 3})
        self.assertEqual(
            inspect_result(self.root / "output-reordered", NEXUS.name, fw.FIB)[
                "forwarding_proof"
            ]["marked_rows"],
            [1],
        )

    def test_wrong_evidence_tampering_and_previously_unknown_version(self):
        original = build_forwarding_demo(self.out)
        plan = read_json(self.out / "plan.json")
        plan["versions"]["relaymap"] = "0.31.0"
        with self.assertRaisesRegex(ValueError, "compatible collector"):
            _validate_plan(plan)
        for number, table, key, value in (
            (0, 1, "starred", "AA=="),
            (0, 2, "slots", 1),
            (1, 2, "scope", ""),
            (2, 0, "declared", 3),
            (2, 0, "prefix_lines", False),
        ):
            with self.subTest(row=key):
                file = self.out / "journal" / (str(number) + ".json")
                content = file.read_bytes()
                entry = json.loads(content)
                entry["results"][table]["forwarding_proof"][key] = value
                file.write_bytes(encode(entry))
                try:
                    with self.assertRaisesRegex(ValueError, "forwarding proof"):
                        verify(self.out)
                finally:
                    file.write_bytes(content)
        self.assertEqual(verify(self.out), original)
        changed = self.out / "raw" / "0-fib.bin"
        changed.write_bytes(changed.read_bytes().replace(b"*", b""))
        with self.assertRaisesRegex(ValueError, "digest"):
            verify(self.out)

    def test_paged_lookup_matches_exact_ordinal_and_digest(self):
        data = self.trial(
            "large",
            {(NEXUS.name, fw.FIB): page_data()},
            [replace(NEXUS, datasets=(fw.FIB,))],
        )
        folder = self.root / "output-large"
        table = data["devices"][0]["results"][0]
        self.assertIsInstance(table["rows"], PagedRows)
        self.assertEqual(len(table["rows"]), 1200)
        self.assertEqual(list(forwarding.marked(table)), [4, 512, 1024, 1200])
        self.assertEqual(
            inspect_result(folder, NEXUS.name, fw.FIB, offset=1023, limit=2)[
                "forwarding_proof"
            ]["marked_rows"],
            [1024],
        )
        for target, number, marker in (
            ("198.18.0.4", 4, True),
            ("198.18.2.12", 512, True),
            ("198.19.0.24", 1024, True),
            ("198.19.0.25", 1025, False),
            ("198.19.0.200", 1200, True),
        ):
            selected = forwarding.lookup(data, NEXUS.name, target)
            (path,) = selected["forwarding"]["paths"]
            self.assertEqual((path["row"], path["marked"]), (number, marker))
            self.assertEqual(selected["comparison"], "insufficient_evidence")
            self.assertEqual(selected["forwarding"]["sha256"], digest(page_data()))
        pages = sorted((folder / "tables").glob("*.gz"))
        self.assertEqual(len(pages), 2)
        pages[-1].write_bytes(pages[-1].read_bytes()[:-4])
        with self.assertRaises(ValueError):
            verify(folder)

    def test_duplicate_slots_or_competing_rewrites_cannot_be_compressed_to_one(self):
        original = raw(NEXUS, fw.ADJ)
        broken = original.splitlines(keepends=True)
        row = next(v for v in broken if v.startswith(b"192.0.2.2"))
        doubled = original.replace(row, row + row, 1)
        snap = self.trial("duplicate", {(NEXUS.name, fw.ADJ): doubled})
        result = forwarding.lookup(snap, NEXUS.name, TARGET)
        self.assertEqual(result["comparison"], "same_observations")
        self.assertEqual(result["review"], ["adjacency_needs_review"])
        self.assertEqual(
            result["adjacency"]["observations"][0]["state"], "duplicate_slot"
        )
        self.assertEqual(len(result["adjacency"]["observations"][0]["rows"]), 3)
        mismatch = original.replace(b"Vlan20", b"Vlan30")
        other = self.trial("port", {(NEXUS.name, fw.ADJ): mismatch})
        bad = forwarding.lookup(other, NEXUS.name, TARGET)
        self.assertEqual(bad["adjacency"]["observations"][0]["state"], "unobserved")
        self.assertFalse(bad["adjacency"]["observations"][0]["rows"])

    def test_limits_never_publish_a_prefix_or_adjacency_subset(self):
        data = build_forwarding_demo(self.out)
        with patch.object(forwarding, "LIMIT", 1):
            selected = forwarding.lookup(data, NEXUS.name, TARGET)
            self.assertEqual(selected["forwarding"]["state"], "candidate_limit")
            self.assertEqual(selected["forwarding"]["candidates"], 2)
            self.assertFalse(selected["routing"]["paths"])
            self.assertFalse(selected["forwarding"]["paths"])
            more_specific = forwarding.lookup(data, NEXUS.name, DISCARD)
            self.assertEqual(more_specific["forwarding"]["paths"][0]["action"], "drop")
        with patch.object(forwarding, "LIMIT", 2):
            selected = forwarding.lookup(data, NEXUS.name, TARGET)
            self.assertIn("adjacency_candidate_limit", selected["review"])
            self.assertEqual(selected["adjacency"]["observations"], [])

    def test_filtered_routes_and_lost_table_cannot_be_backfilled(self):
        selected = collection_scope.prepare([NEXUS], drop(["routes"]))
        result = run(selected, Files(INPUT), self.out)
        details = forwarding.lookup(result, NEXUS.name, TARGET)
        self.assertEqual(details["routing"]["status"], "not_selected")
        self.assertEqual(details["comparison"], "insufficient_evidence")
        self.assertEqual(len(details["forwarding"]["paths"]), 2)
        lost = self.trial("lost", {(NEXUS.name, fw.FIB): b""})
        before = self.trial("base", {})
        self.assertEqual(
            changes(before, lost)["summary"], {"coverage_lost": 1, "unchanged": 2}
        )
        changed = forwarding.lookup(lost, NEXUS.name, TARGET)
        self.assertEqual(changed["forwarding"]["error"], "empty_output")
        self.assertFalse(changed["forwarding"]["paths"])

    def test_restored_and_retained_data_are_never_current(self):
        stop = threading.Event()
        with self.assertRaises(InterruptedError):
            run(
                DEVICES,
                Files(INPUT),
                self.out,
                workers=1,
                stop=stop,
                progress=lambda *_: stop.set(),
            )
        recovered = recover(self.out, self.root / "salvage")
        self.assertEqual(recovered, verify(self.root / "salvage"))
        evidence = forwarding.lookup(recovered, NEXUS.name, TARGET)
        self.assertEqual(evidence["basis"], "recovery")
        self.assertIn("earlier_or_recovered", evidence["review"])
        base = self.root / "full"
        prior = build_forwarding_demo(base)
        live = run(
            DEVICES,
            Files(INPUT),
            self.root / "partial",
            refresh=base,
            expected=digest(encode(prior)),
            selected=[EDGE.name],
        )
        self.assertEqual(verify(self.root / "partial"), live)
        self.assertEqual(
            forwarding.lookup(live, NEXUS.name, TARGET)["basis"], "retained"
        )
        self.assertEqual(
            forwarding.lookup(live, EDGE.name, TARGET, fw.FIB)["basis"], "current"
        )

    def test_cli_coverage_is_distinct_from_the_selected_lookup(self):
        rc, record = cli("forwarding", "demo", "--out", self.out)
        self.assertEqual(
            (rc, record["requested"], record["parsed"], record["rows"]), (2, 7, 6, 27)
        )
        rc, coverage = cli(
            "forwarding", "coverage", self.out, "--expected", record["sha256"]
        )
        self.assertEqual((rc, coverage["accepted"], coverage["requested"]), (2, 4, 5))
        for device, ip, table, code, decision in (
            (NEXUS, TARGET, fw.FIB, 0, "same_observations"),
            (NEXUS, DISCARD, fw.FIB, 2, "different_prefixes"),
            (NEXUS, DIFFERENT, fw.FIB, 2, "different_next_hops"),
            (EDGE, TARGET, fw.FIB, 2, "interface_unknown"),
            (BRANCH, DISCARD, fw.DETAIL, 2, "insufficient_evidence"),
        ):
            status, values = cli(
                "forwarding",
                "lookup",
                self.out,
                device.name,
                ip,
                "--table",
                table,
                "--expected",
                record["sha256"],
            )
            self.assertEqual((status, values["comparison"]), (code, decision))
        self.assertEqual(cli("forwarding", "lookup", self.out, EDGE.name, TARGET)[0], 1)
        self.assertEqual(
            cli("forwarding", "coverage", self.out, "--expected", "0" * 64)[0], 1
        )
        self.assertEqual(
            cli("forwarding", "lookup", self.out, NEXUS.name, "example")[0], 1
        )
