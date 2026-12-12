"""Evidence-bound routing: a profile, approved local key and prior inventory must agree."""

import gc
import io
import json
import queue
import shutil
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop
from relaymap.analysis import compare, lookup
from relaymap.catalog import parse
from relaymap.changes import changes
from relaymap.checks import columns, evaluate
from relaymap.cli import main
from relaymap.editor import edit_inventory, read_inventory, save_inventory
from relaymap.engine import Files, digest, encode, recover, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.jobs import inspect_result, job_status
from relaymap.pages import PagedRows
from relaymap.paths import route_candidates
from relaymap.scopes import MAX_SCOPES, name_of, route_command
from relaymap.vendor_api import request_body
from relaymap.workspace import build_routing_demo, build_workspace
from tests.test_scope_wire import ACTIVE, ASSETS, HOLD, PLATFORMS, raw


def results(snapshot, index=0):
    return {r["dataset"]: r for r in snapshot["devices"][index]["results"]}


class RoutingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.dest = self.base / "run"
        self.source = self.base / "responses"
        shutil.copytree(ASSETS / "responses", self.source)
        self.devices = read_inventory(ASSETS / "inventory.json")
        self.edge, self.blue, self.red, self.branch = self.devices
        self.enterContext(
            patch(
                "socket.socket",
                side_effect=AssertionError("file tests must stay offline"),
            )
        )

    def execute(self, device_list=None, folder=None):
        path = folder or self.dest
        snap = run(device_list or self.devices, Files(self.source), path)
        self.assertEqual(snap, verify(path, expected=digest(encode(snap))))
        return snap

    def cli(self, *args, status=0):
        with (
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors,
        ):
            self.assertEqual(main([str(a) for a in args]), status, errors.getvalue())
        return json.loads(output.getvalue())

    def test_bad_selector_input_is_never_interpolated(self):
        def declared(keys, profile="cisco_ios"):
            return inventory(
                {
                    "devices": [
                        {
                            "name": "d",
                            "platform": profile,
                            "host": "192.0.2.1",
                            "datasets": keys,
                        }
                    ]
                }
            )

        for token in (
            "",
            "a",
            "AL",
            "all",
            "ALL",
            "default",
            "global",
            "null",
            "*",
            "-",
            "../escape",
            "name.",
            "BLUE RED",
            "Blue\r",
            "Blue\n",
            "Blue\u0000",
            "Blue|RED",
            "Blue;",
            "Blue+",
            "Blue/1",
            "Blue:",
            "Blue\\RED",
            "%00",
            "BLUE&",
            "BLUE?",
            "BLUE\u202e",
            "３",
            "B" * 33,
        ):
            key = "routes." + token
            with self.subTest(token=token):
                with self.assertRaises(ValueError):
                    declared(["vrfs", key])
                with self.assertRaises(ValueError):
                    route_command("cisco_ios", key)
                with self.assertRaises(ValueError):
                    request_body("nxapi", key)
                with self.assertRaises(ValueError):
                    inventory(
                        {
                            "devices": [
                                self.edge.record(),
                                {
                                    **self.blue.record(),
                                    "via": ["route_next_hop." + token],
                                },
                            ]
                        }
                    )
        for names in [
            [ACTIVE],
            [ACTIVE, "vrfs"],
            ["vrfs", ACTIVE, "routes.blue"],
            ["vrfs", *(f"routes.r{n}" for n in range(MAX_SCOPES + 1))],
        ]:
            with self.assertRaises(ValueError):
                declared(names)
        for profile in (
            "auto",
            "juniper_junos",
            "aruba_aoscx",
            "huawei_vrp",
        ):
            with self.assertRaises(ValueError):
                declared(["version", "vrfs", ACTIVE], profile)
        # XR has a different documented spelling. Retain the order,
        # namespace and argument guards even when a named selection is valid.
        self.assertEqual(declared(["version", "vrfs", ACTIVE], "cisco_xr")[0].commands[ACTIVE],
                         "show route vrf BLUE")
        for keys in ([ACTIVE], [ACTIVE, "vrfs"], ["vrfs","routes.all"],
                     ["vrfs","routes.default"], ["vrfs","routes.BLUE extra"],
                     ["vrfs","routes.BLUE","routes.blue"]):
            with self.assertRaises(ValueError):
                declared(keys,"cisco_xr")
        self.assertEqual(name_of("routes.VRF_1-2"), "VRF_1-2")
        self.assertEqual(
            len(
                declared(["vrfs", *(f"routes.r{n}" for n in range(MAX_SCOPES))])[
                    0
                ].datasets
            ),
            33,
        )

    def test_preview_binds_exact_conditional_commands_without_default_expansion(self):
        config = ASSETS / "inventory.json"
        plan = self.cli("plan", config)
        self.assertEqual(
            plan[0]["requires_observed_vrf"],
            {ACTIVE: "BLUE", HOLD: "AMBER", "routes.RED": "RED"},
        )
        self.assertEqual(plan[0]["commands"][ACTIVE], "show ip route vrf BLUE")
        self.assertEqual(plan[1]["commands"]["vrfs"], "show vrf")
        self.assertEqual(plan[1]["via"], ["route_next_hop.BLUE"])
        self.assertEqual(columns("cisco_ios", ACTIVE), columns("cisco_ios", "routes"))
        for platform in PLATFORMS:
            device = inventory(
                {"devices": [{"name": "d", "host": "192.0.2.1", "platform": platform}]}
            )[0]
            self.assertFalse(any(name_of(k) for k in device.datasets))
        with self.assertRaisesRegex(ValueError, "named routing tables"):
            run([self.edge], Files(self.source, toolkit=True), self.dest)
        self.assertFalse(self.dest.exists())

    def test_different_gateways_for_same_prefix_and_missing_scope_never_falls_back(
        self,
    ):
        snap = self.execute()
        observed = results(snap)
        self.assertEqual(snap["devices"][0]["status"], "partial")
        self.assertEqual(observed[HOLD]["status"], "skipped")
        self.assertIsNone(observed[HOLD]["captured"])
        self.assertEqual(observed[HOLD]["error"], "vrf_not_observed")
        ip = "198.51.100.55"
        other = lookup(snap, "edge", ip)
        self.assertEqual(
            (other["reason"], other["choices"]),
            ("select_vrf", ["AMBER", "BLUE", "RED"]),
        )
        for vrf, reason in (
            ("AMBER", "vrf_not_observed"),
            ("BLUE1", "vrf_not_captured"),
            ("blue", "vrf_not_captured"),
        ):
            self.assertEqual(lookup(snap, "edge", ip, vrf)["reason"], reason)
        for name, expected_ip, target in (
            ("BLUE", "192.0.2.2", "blue-gw"),
            ("RED", "192.0.2.3", "red-gw"),
        ):
            answer = lookup(snap, "edge", ip, name)
            self.assertEqual(
                (answer["dataset"], answer["prefix_length"]), ("routes." + name, 24)
            )
            self.assertEqual(answer["rows"][0]["nexthop_ip"], expected_ip)
            (branch,) = route_candidates(snap, "edge", ip, name)["branches"]
            self.assertEqual(branch["device"], target)
            self.assertEqual(branch["stop"], "connected_route")
            self.assertEqual([s["vrf"] for s in branch["steps"]], [name, name])
            for step in branch["steps"]:
                self.assertEqual(step["dataset"], "routes." + name)
                evidence = inspect_result(self.dest, step["device"], step["dataset"])
                self.assertEqual(evidence["sha256"], step["sha256"])
                self.assertEqual(evidence["routing_scope"]["name"], name)
                self.assertIsNone(evidence["routing_scope"]["reason"])
        self.assertEqual(
            evaluate(snap, read_json(ASSETS / "checks.json"))["summary"],
            {"pass": 2, "unknown": 1},
        )

    def test_reused_next_hop_requires_unique_known_owner_in_the_selected_scope(self):
        file = self.source / "red-gw" / "ip_interfaces.txt"
        # Same address appears on two devices. Only one is in the requested VRF.
        repeated = file.read_bytes().replace(b"192.0.2.3", b"192.0.2.2")
        file.write_bytes(repeated)
        known = self.execute()
        (trace,) = route_candidates(known, "edge", "198.51.100.55", "BLUE")["branches"]
        self.assertEqual(
            (trace["device"], trace["stop"]), ("blue-gw", "connected_route")
        )
        first = trace["steps"][0]
        self.assertEqual([r["device"] for r in first["owners"]], ["blue-gw"])
        self.assertEqual(
            [r["device"] for r in first["owners_in_other_scopes"]], ["red-gw"]
        )
        file.write_bytes(repeated.replace(b'"RED"', b'"BLUE"'))
        duplicate = self.execute(folder=self.base / "ambiguous")
        (trace,) = route_candidates(duplicate, "edge", "198.51.100.55", "BLUE")[
            "branches"
        ]
        self.assertEqual(trace["stop"], "ambiguous_owner")
        self.assertEqual(len(trace["steps"][0]["owners"]), 2)
        duplicate["devices"][2]["results"][1]["rows"][0]["vrf"] = ""
        (trace,) = route_candidates(duplicate, "edge", "198.51.100.55", "BLUE")[
            "branches"
        ]
        self.assertEqual(trace["stop"], "ambiguous_owner")

    def test_named_routes_cannot_activate_any_other_scope_or_the_generic_rule(self):
        for i, rules in enumerate(
            (("route_next_hop.RED",), ("route_next_hop",), ("route_next_hop.blue",), ())
        ):
            snap = self.execute(
                [self.edge, replace(self.blue, via=rules)], self.base / str(i)
            )
            self.assertEqual(snap["discovery"][1]["reason"], "not_observed")
            self.assertIsNone(snap["devices"][1]["depth"])
        good = self.execute([self.edge, self.blue])
        self.assertEqual(good["discovery"][1]["round"], 2)
        links = good["discovery"][1]["evidence"]
        self.assertEqual(len(links), 2)
        for link in links:
            self.assertEqual(
                (link["dataset"], link["field"], link["via"]),
                (ACTIVE, "nexthop_ip", "route_next_hop.BLUE"),
            )
            self.assertEqual(link["sha256"], results(good)[ACTIVE]["sha256"])

    def test_named_cross_vrf_next_hop_stops_trace_and_cannot_start_another_device(self):
        # Scoped static row adapted from the pinned NX-OS VRF sample.
        path = self.source / "blue-gw" / "routes.BLUE.txt"
        heading = path.read_bytes().split(b"198.51.100.0/24")[0]
        suffix = (
            b"0.0.0.0/0, ubest/mbest: 1/0\n"
            b"    *via 192.0.2.3%management, [1/0], 6d02h, static\n"
        )
        path.write_bytes(heading + suffix)
        devices = [
            replace(self.blue, seed=True, via=()),
            replace(self.red, via=("route_next_hop.BLUE",)),
        ]
        snap = self.execute(devices)
        self.assertEqual(results(snap)[ACTIVE]["rows"][0]["nexthop_vrf"], "management")
        self.assertIsNone(snap["devices"][1]["depth"])
        (trace,) = route_candidates(snap, "blue-gw", "198.51.100.55", "BLUE")[
            "branches"
        ]
        self.assertEqual(trace["stop"], "cross_vrf_unresolved")
        path.write_bytes(heading + suffix.replace(b"%management", b""))
        verified = self.execute(devices, self.base / "same-scope")
        self.assertEqual(verified["devices"][1]["depth"], 1)

    def test_unobserved_does_not_open_an_existing_file_and_later_approved_work_continues(
        self,
    ):
        class Spy(Files):
            def collect(self, device, limit, stop):
                if HOLD in device.datasets:
                    raise AssertionError("excluded file was opened")
                yield from super().collect(device, limit, stop)

        (self.source / "edge" / (HOLD + ".txt")).write_bytes(raw("cisco_ios", ACTIVE))
        snap = run([self.edge], Spy(self.source), self.dest)
        self.assertEqual(snap, verify(self.dest))
        self.assertEqual(results(snap)[HOLD]["error"], "vrf_not_observed")
        self.assertEqual(results(snap)["routes.RED"]["status"], "ok")
        self.assertFalse((self.dest / "raw" / "0-routes.AMBER.bin").exists())

    def test_mismatch_incomplete_and_wrong_platform_headers_are_never_substituted(self):
        for platform in PLATFORMS:
            data = raw(platform, ACTIVE)
            multi = data + b"\n" + data.replace(b"BLUE", b"RED")
            for body in (
                data.replace(b"BLUE", b"Blue"),
                multi,
                data + b"\n" + data,
                data.split(b"\n", 1)[1],
                data + b'\nIP Route Table for VRF "OTHER"\n',
            ):
                with self.subTest(platform=platform), self.assertRaises(ValueError):
                    parse(platform, ACTIVE, body)
        file = self.source / "edge" / "routes.BLUE.txt"
        file.write_bytes(raw("cisco_ios", "routes.RED"))
        snap = self.execute()
        self.assertEqual(results(snap)[ACTIVE]["error"], "routing_scope_mismatch")
        self.assertEqual(results(snap)[ACTIVE]["rows"], [])
        self.assertIsNone(snap["devices"][1]["depth"])
        self.assertEqual(snap["devices"][2]["depth"], 1)

    def test_named_and_plain_captures_are_not_unioned(self):
        file = self.source / "edge" / "routes.txt"
        file.write_bytes(raw("cisco_ios", ACTIVE))
        spec = replace(self.edge, datasets=("vrfs", "routes", ACTIVE))
        snap = self.execute([spec])
        for requested in ("BLUE", None):
            self.assertEqual(
                lookup(snap, "edge", "198.51.100.55", requested)["reason"],
                "overlapping_route_tables",
            )
        file.write_bytes(raw("cisco_ios", ACTIVE).split(b"\n", 1)[1])
        snap = self.execute([spec], self.base / "unnamed")
        result = lookup(snap, "edge", "198.51.100.55")
        self.assertEqual(result["choices"], ["@unnamed", "BLUE"])
        self.assertEqual(
            lookup(snap, "edge", "198.51.100.55", "@unnamed")["dataset"], "routes"
        )
        self.assertEqual(
            lookup(snap, "edge", "198.51.100.55", "BLUE")["dataset"], ACTIVE
        )

    def test_checkpoints_replay_condition_before_restarting_an_unfinished_device(self):
        class Interrupted(Files):
            def collect(self, device, limit, stop):
                if device.datasets == ("routes.RED",):
                    raise InterruptedError
                yield from super().collect(device, limit, stop)

        with self.assertRaises(InterruptedError):
            run([self.edge], Interrupted(self.source), self.dest)
        state = job_status(self.dest)
        self.assertEqual(state["state"], "unsealed")
        recovered = self.base / "recovered"
        partial = recover(self.dest, recovered)
        self.assertEqual(partial, verify(recovered))
        self.assertEqual(results(partial)[HOLD]["error"], "vrf_not_observed")
        self.assertEqual(results(partial)["routes.RED"]["error"], "interrupted")
        continued = self.base / "continued"
        snap = run(
            [self.edge],
            Files(self.source),
            continued,
            resume=recovered,
            expected=digest(encode(partial)),
        )
        self.assertEqual(snap, verify(continued))
        self.assertEqual(results(snap)["routes.RED"]["status"], "ok")
        self.assertEqual(snap["continuation"]["retained"], {})

    def test_recovery_recomputes_dependencies_even_if_journal_and_capture_digests_are_changed(
        self,
    ):
        self.execute([self.edge])
        pending = self.base / "unsealed"
        shutil.copytree(
            self.dest,
            pending,
            ignore=shutil.ignore_patterns("snapshot.*", "report.html"),
        )
        vrfs = pending / "raw" / "0-vrfs.bin"
        vrfs.write_bytes(vrfs.read_bytes().replace(b"BLUE", b"GREEN"))
        entry = pending / "journal" / "0.json"
        record = read_json(entry)
        record["results"][0]["sha256"] = digest(vrfs.read_bytes())
        entry.write_bytes(encode(record))
        with self.assertRaisesRegex(ValueError, "invalid processing evidence"):
            recover(pending, self.base / "wrong-size")
        self.assertFalse((self.base / "wrong-size").exists())
        # The replacement also changed the recorded input size. Even after
        # aligning that measurement, the original scope gate must still reject it.
        record["results"][0]["processing"]["body_bytes"] = vrfs.stat().st_size
        entry.write_bytes(encode(record))
        with self.assertRaisesRegex(ValueError, "lacks observed scope"):
            recover(pending, self.base / "forged")
        self.assertFalse((self.base / "forged" / "snapshot.sha256").exists())
        record["results"][1]["command"] = "show ip route vrf RED"
        entry.write_bytes(encode(record))
        with self.assertRaisesRegex(ValueError, "command does not match"):
            recover(pending, self.base / "substitution")

    def test_gaps_do_not_create_route_deletions_across_snapshots(self):
        before = self.execute()
        after_path = self.base / "after"
        vrfs = self.source / "edge" / "vrfs.txt"
        vrfs.write_bytes(vrfs.read_bytes().replace(b"RED", b"GREEN"))
        after = self.execute(folder=after_path)
        delta = changes(before, after)
        affected = next(
            r
            for r in delta["datasets"]
            if r["device"] == "edge" and r["dataset"] == "routes.RED"
        )
        self.assertEqual(affected["kind"], "coverage_lost")
        self.assertNotIn("removed", affected)
        self.assertFalse(
            any(r["dataset"] == "routes.RED" for r in compare(before, after)["changed"])
        )
        view = build_workspace(
            after_path,
            self.base / "view",
            before=self.dest,
            rules=ASSETS / "checks.json",
        )
        self.assertTrue(view["incomplete"])
        self.assertEqual(view["checks"], {"pass": 1, "unknown": 2})

    def test_verified_pages_preserve_global_row_and_scope(self):
        original = raw("cisco_ios", ACTIVE)
        extra = original.splitlines()[-1] + b"\n"
        (self.source / "edge" / "routes.BLUE.txt").write_bytes(original + extra * 1030)
        snap = self.execute([self.edge])
        table = results(snap)[ACTIVE]["rows"]
        self.assertIsInstance(table, PagedRows)
        self.assertEqual(len(table), 1032)
        self.assertEqual(table[1024]["vrf"], "BLUE")
        self.assertEqual(
            len(lookup(snap, "edge", "198.51.100.55", "BLUE")["rows"]), 1031
        )
        result = inspect_result(self.dest, "edge", ACTIVE, offset=1023, limit=3)
        self.assertEqual(result["rows"], table[1023:1026])
        self.assertEqual(result["routing_scope"]["row"], 1)
        parts = list((self.dest / "tables").glob("0-routes.BLUE-*.json.gz"))
        self.assertEqual(len(parts), 2)
        parts[0].write_bytes(b"bad")
        with self.assertRaises((ValueError, OSError)):
            verify(self.dest)

    def test_cli_and_desktop_use_the_same_assets_and_check_evidence(self):
        demo = self.cli("routing-demo", "--out", self.dest, status=2)
        self.assertEqual(
            (demo["devices"], demo["requested"], demo["parsed"], demo["rows"]),
            (4, 13, 12, 22),
        )
        row = self.cli("inspect", self.dest, "edge", ACTIVE)
        self.assertEqual(row["routing_scope"]["name"], "BLUE")
        value = self.cli("route", self.dest, "edge", "198.51.100.55", "--vrf", "RED")
        self.assertEqual(value["rows"][0]["nexthop_ip"], "192.0.2.3")
        queue_ = queue.Queue()
        desktop.worker(
            queue_,
            threading.Event(),
            request=(desktop.ROUTING_DEMO, "", "", str(self.base)),
        )
        events = list(queue_.queue)
        self.assertEqual(events[-1][0], "verified")
        self.assertEqual(events[-1][1][1:], (12, 13))
        snap = build_routing_demo(self.base / "built")
        self.assertEqual(snap["discovery"], verify(self.dest)["discovery"])

    def test_csv_and_json_roundtrip(self):
        path = self.base / "scope.csv"
        path.write_text(
            "name,host,platform,datasets,seed,via\n"
            "edge,192.0.2.1,cisco_ios,vrfs|routes.BLUE,true,\n"
            "blue-gw,192.0.2.2,cisco_nxos,vrfs|routes.BLUE,false,route_next_hop.BLUE\n"
        )
        devices = read_inventory(path)
        self.assertEqual(devices[0].datasets, ("vrfs", ACTIVE))
        self.assertEqual(devices[1].via, ("route_next_hop.BLUE",))
        self.assertEqual(
            read_inventory(
                save_inventory([d.record() for d in devices], self.base / "saved.json")
            ),
            devices,
        )

    @unittest.skipUnless(desktop.tk, "Tk unavailable")
    def test_hidden_editor_adds_prerequisite_and_preserves_pending_names(self):
        root = desktop.tk.Tk()
        root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        path = self.base / "interactive.json"

        def all_controls(win):
            for child in win.winfo_children():
                yield child
                yield from all_controls(child)

        def hidden(win):
            win.withdraw()
            nodes = list(all_controls(win))
            inputs = [w for w in nodes if w.winfo_class() == "TEntry"]
            inputs[0].insert(0, "sim")
            inputs[1].insert(0, "192.0.2.80")
            inputs[3].insert(0, "BLUE, RED")
            next(
                w
                for w in nodes
                if w.winfo_class() == "Button"
                and w.cget("text") == "Save new inventory"
            ).invoke()

        with (
            patch.object(root, "wait_window", side_effect=hidden),
            patch("tkinter.filedialog.asksaveasfilename", return_value=str(path)),
        ):
            self.assertEqual(edit_inventory(root), path)
        (device,) = read_inventory(path)
        self.assertTrue(
            device.datasets.index("vrfs")
            < device.datasets.index(ACTIVE)
            < device.datasets.index("routes.RED")
        )
