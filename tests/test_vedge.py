"""Viptela command provenance, alternative displays and conservative record joins."""

import copy
import gc
import queue
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop, vedge
from relaymap.catalog import COMMANDS, DEFAULT_DATASETS, parse
from relaymap.checks import columns, evaluate
from relaymap.collection_scope import prepare
from relaymap.editor import edit_inventory, read_inventory
from relaymap.endpoint import locate
from relaymap.engine import SSH, Files, digest, encode, recover, run, verify
from relaymap.facts import inventory_facts
from relaymap.inventory import DETECTABLE, PAGING, Device, inventory, read_json
from relaymap.paths import route_candidates
from relaymap.vedge_tables import PROFILE
from relaymap.workspace import build_vedge_demo
from tests.test_scheduling import cli
from tests.test_transport import LOCAL, LocalShell

ROOT = Path(__file__).resolve().parents[1] / "examples" / "vedge"
FILES = ROOT / "responses"
FLEET = read_inventory(ROOT / "inventory.json")
BRANCH, INDEXED, NEIGHBOR, OTHER = [d.name for d in FLEET]
CONTROL = "control_connections"
OMP = "omp_peers"


def body(name, key):
    return (FILES / name / (key + ".txt")).read_bytes()


def source(snap, name, key):
    d = next(d for d in snap["devices"] if d["name"] == name)
    return next(r for r in d["results"] if r["dataset"] == key)


def view(snap, name, table):
    return vedge.observations(snap, name)[table]


class DisplayBinding(unittest.TestCase):
    def test_explicit_profile_only(self):
        self.assertEqual(tuple(COMMANDS[PROFILE]), DEFAULT_DATASETS[PROFILE])
        self.assertEqual(len(COMMANDS[PROFILE]), 4)
        self.assertNotIn(PROFILE, DETECTABLE)
        self.assertNotIn(PROFILE, PAGING)
        for update in [
            {"transport": "nxapi"},
            {"transport": "eapi"},
            {"confirm_platform": True},
            {"disable_paging": True},
            {"datasets": ["version"]},
            {"datasets": ["routes"]},
            {"platform": "auto", "datasets": [OMP]},
            {"platform": "auto", "branches": {PROFILE: []}},
        ]:
            with self.assertRaises(ValueError):
                inventory(
                    {
                        "devices": [
                            {
                                "name": "sim",
                                "host": "192.0.2.66",
                                "platform": PROFILE,
                                **update,
                            }
                        ]
                    }
                )

    def test_header_switches_never_shift_optional_fields(self):
        for k in COMMANDS[PROFILE]:
            for name in (BRANCH, INDEXED):
                items = parse(PROFILE, k, body(name, k))
                for r in items:
                    self.assertTrue(set(r) <= set(columns(PROFILE, k)))
                    if k == CONTROL:
                        self.assertEqual("LOCAL COLOR" in r, name == BRANCH)
                        self.assertEqual("remote_color" in r, name == INDEXED)
                        self.assertEqual("organization" in r, name == INDEXED)
                        self.assertEqual("index" in r, name == INDEXED)
                        self.assertEqual("PROXY" in r, name == BRANCH)
                        self.assertEqual("CONTROLLER GROUP ID" in r, name == BRANCH)
                    if k == OMP:
                        self.assertEqual("overlay_id" in r, name == INDEXED)
                    if k == "interfaces":
                        self.assertEqual("tracker_status" in r, name == INDEXED)
        first = parse(PROFILE, CONTROL, body(BRANCH, CONTROL))[0]
        self.assertEqual(
            [first[k] for k in ("LOCAL COLOR", "PROXY", "CONTROLLER GROUP ID")],
            ["mpls", "No", "0"],
        )

    def test_corrupted_tables_are_never_guessed_or_truncated(self):
        for name in (BRANCH, INDEXED):
            for key in COMMANDS[PROFILE]:
                before = body(name, key)
                rows = before.rstrip().splitlines()
                wrong = b"\n".join(rows[:-1] + [rows[-1].rsplit(maxsplit=1)[0]])
                for bad in (
                    before + before,
                    before + b"continuation\n",
                    wrong,
                    before + b"--More--",
                ):
                    with (
                        self.subTest(profile=name, table=key, data=bad[-12:]),
                        self.assertRaises(ValueError),
                    ):
                        parse(PROFILE, key, bad)
                for alt in COMMANDS[PROFILE]:
                    if alt != key:
                        with self.assertRaises(ValueError):
                            parse(PROFILE, alt, before)
        for table, old, new in [
            (CONTROL, b"23556", b"65536"),
            (CONTROL, b"203.0.113.100", b"203.0.113.888"),
            (CONTROL, b"LOCAL COLOR", b"REMOTE COLOR"),
            (OMP, b"14/11/7", b"14/11"),
            (OMP, b"14/11/7", b"-/11/7"),
            ("arp", b"198.51.100.55", b"garbage"),
            ("arp", b"02:00:00:10:00:55", b"invalid"),
            ("interfaces", b"192.0.2.1/24", b"192.0.2.1/42"),
        ]:
            original = body(BRANCH, table)
            bad = original.replace(old, new, 1)
            self.assertNotEqual(bad, original)
            with self.assertRaises(ValueError):
                parse(PROFILE, table, bad)

    def test_vpn_observation_selector_is_canonical_and_local(self):
        for tag in ("0", "512", "65535"):
            d = replace(FLEET[2], via=("arp_vpn." + tag,))
            selected = inventory({"devices": [FLEET[0].record(), d.record()]})
            self.assertEqual(selected[1].via, d.via)
            self.assertEqual(selected[1].commands, FLEET[2].commands)
        for tag in (
            "",
            "01",
            "-1",
            "65536",
            "1 2",
            "10,20",
            "1/24",
            "10.0",
            "all",
            "\u0662",
            "1\n",
        ):
            d = replace(FLEET[2], via=("arp_vpn." + tag,))
            with self.assertRaises(ValueError):
                inventory({"devices": [FLEET[0].record(), d.record()]})
        with self.assertRaises(ValueError):
            inventory(
                {
                    "devices": [
                        FLEET[0].record(),
                        replace(
                            FLEET[2], via=tuple("arp_vpn." + str(i) for i in range(33))
                        ).record(),
                    ]
                }
            )


class OverlayObservations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.enterClassContext(
            patch("socket.socket", side_effect=AssertionError("offline"))
        )
        cls.folder = cls.root / "demo"
        cls.sample = build_vedge_demo(cls.folder)
        cls.sha = digest(encode(cls.sample))

    def setUp(self):
        self.data = copy.deepcopy(self.sample)
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_verified_demo_and_all_coordinates(self):
        dataset = verify(self.folder, expected=self.sha)
        data = vedge.observations(dataset)
        self.assertEqual(
            data["counts"],
            {"interfaces": 6, "arp": 6, CONTROL: 7, OMP: 5, "coverage": 8, "review": 3},
        )
        self.assertEqual(
            data["reasons"], {"identity_conflict": 2, "no_matching_control": 1}
        )
        for table in COMMANDS[PROFILE]:
            for row in data[table]:
                original = source(dataset, row["device"], table)
                self.assertEqual(
                    (row["native"], row["sha256"]),
                    (original["rows"][row["row"] - 1], original["sha256"]),
                )
                for ref in row["related"]:
                    self.assertEqual(ref["device"], row["device"])
                    related = source(dataset, ref["device"], ref["dataset"])
                    self.assertEqual(related["sha256"], ref["sha256"])
                    self.assertIn(ref["row"], range(1, len(related["rows"]) + 1))
        first, second = data[OMP][:2]
        self.assertEqual(
            (first["relation"], first["related_count"]), ("parallel_records", 2)
        )
        self.assertEqual(second["relation"], "matched")
        self.assertEqual(data[OMP][-2]["relation"], "identity_conflict")
        self.assertEqual(data[OMP][-1]["relation"], "no_matching_control")
        self.assertEqual(data[CONTROL][3]["relation"], "control_only")

    def test_overlay_and_absent_fields_are_not_inferred_in_checks(self):
        criteria = {
            "checks": [
                {
                    "name": "Overlay",
                    "platform": PROFILE,
                    "dataset": OMP,
                    "column": "overlay_id",
                    "test": "equals",
                    "expect": "1",
                }
            ]
        }
        checks = evaluate(self.sample, criteria)
        self.assertEqual(checks["summary"], {"unknown": 1, "pass": 1})
        self.assertEqual(checks["evaluations"][0]["reason"], "noncomparable_values")
        color = {
            "checks": [
                {
                    "name": "Local",
                    "platform": PROFILE,
                    "dataset": CONTROL,
                    "column": "LOCAL COLOR",
                    "test": "one_of",
                    "expect": ["mpls", "lte"],
                }
            ]
        }
        self.assertEqual(
            evaluate(self.sample, color)["summary"], {"pass": 1, "unknown": 1}
        )

    def test_ambiguities_and_unusable_ids_stay_out_of_confirmed_counts(self):
        controls = source(self.data, BRANCH, CONTROL)["rows"]
        controls.append(copy.deepcopy(controls[0]))
        self.assertEqual(
            view(self.data, BRANCH, OMP)[0]["relation"], "duplicate_control"
        )
        controls.pop()
        peers = source(self.data, BRANCH, OMP)["rows"]
        peers.append(copy.deepcopy(peers[0]))
        self.assertEqual(
            view(self.data, BRANCH, CONTROL)[0]["relation"], "multiple_peer_records"
        )
        peers.pop()
        for key in ("type", "site_id", "domain_id"):
            original = controls[0][key]
            controls[0][key] = "other"
            self.assertEqual(
                view(self.data, BRANCH, OMP)[0]["relation"], "identity_conflict"
            )
            controls[0][key] = original
        for invalid in ("0.0.0.0", "224.0.0.1", "255.255.255.255", "127.0.0.1"):
            peers[0]["peer"] = invalid
            controls[0]["system_ip"] = invalid
            row = view(self.data, BRANCH, OMP)[0]
            self.assertEqual(
                (row["relation"], row["related_count"]), ("unreported_system_ip", 0)
            )

    def test_device_and_vpn_boundaries_prevent_arp_merges(self):
        entries = locate(self.sample, "198.51.100.55")["arp"]
        self.assertEqual(
            [(r["vpn"], r["interface"]) for r in entries],
            [("10", "ge0/1"), ("20", "ge0/2")],
        )
        self.assertNotEqual(entries[0]["mac"], entries[1]["mac"])
        all_ports = inventory_facts(self.sample)["addresses"]
        self.assertEqual(
            {r["vpn"] for r in all_ports if r["address"] == "198.51.100.1"},
            {"10", "20"},
        )
        for value in ("10", "20"):
            selection = vedge.observations(self.sample, BRANCH, value)
            self.assertEqual(len(selection["interfaces"]), 1)
            self.assertFalse(selection[OMP])
            self.assertEqual(selection["arp"][0]["vpn_count"], 2)
            self.assertEqual(selection["arp"][0]["relation"], "matched")
        source(self.data, BRANCH, "arp")["rows"][0]["name"] = "ge0/2"
        self.assertEqual(
            view(self.data, BRANCH, "arp")[0]["relation"], "no_matching_interface"
        )

    def test_scope_mismatch_and_plain_arp_do_not_activate_a_peer(self):
        self.assertEqual([d["depth"] for d in self.sample["devices"]], [0, 0, 1, None])
        decision = self.sample["discovery"][2]
        self.assertEqual(
            [(r["via"], r["row"]) for r in decision["evidence"]], [("arp_vpn.10", 1)]
        )
        self.assertEqual(self.sample["discovery"][3]["reason"], "not_observed")
        for n, via in enumerate(
            [("arp",), ("arp_vpn.512",), ("arp_vpn.30",), ("arp_vpn.20",)]
        ):
            target = self.base / f"case-{n}"
            result = run([FLEET[0], replace(FLEET[2], via=via)], Files(FILES), target)
            self.assertEqual(verify(target), result)
            if n < 3:
                self.assertIsNone(result["devices"][1]["depth"])
                self.assertFalse((target / "raw" / "1-version.bin").exists())
            else:
                item = result["discovery"][1]["evidence"][0]
                self.assertEqual((item["via"], item["row"]), ("arp_vpn.20", 2))

    def test_addresses_in_a_vpn_are_not_global_rib_owners(self):
        # The named route points at 192.0.2.2, an observed address in VPN 0.
        other = ROOT.parent / "routing"
        first = replace(
            read_inventory(other / "inventory.json")[0],
            datasets=("vrfs", "routes.BLUE"),
        )
        snap = run([first], Files(other / "responses"), self.base / "routing")
        snap["devices"].append(self.sample["devices"][1])
        (branch,) = route_candidates(snap, first.name, "198.51.100.55", "BLUE")[
            "branches"
        ]
        self.assertEqual(branch["stop"], "next_hop_unobserved")
        self.assertFalse(branch["steps"][0]["owners"])

    def test_bounded_html_and_full_cli(self):
        with patch.object(vedge, "MAX_EMBEDDED_ROWS", 2):
            reduced = vedge.preview(self.data)
        self.assertEqual(reduced["limited"], 24)
        self.assertEqual(len(reduced["coverage"]), 8)
        self.assertEqual(sum(r["count"] for r in reduced["coverage"]), 24)
        self.assertEqual(reduced[CONTROL], [])
        self.assertEqual(len(vedge.observations(self.data)[CONTROL]), 7)
        connections = source(self.data, BRANCH, CONTROL)["rows"]
        for i in range(20):
            connections.append({**connections[0], "public_port": str(50000 + i)})
        peer = view(self.data, BRANCH, OMP)[0]
        self.assertEqual(
            (len(peer["related"]), peer["related_count"]), (vedge.MAX_REFS, 22)
        )

    def test_local_cli_review_and_filtered_rows(self):
        code, stats = cli("vedge-demo", "--out", self.base / "another")
        self.assertEqual(
            (
                code,
                stats["devices"],
                stats["parsed"],
                stats["requested"],
                stats["rows"],
            ),
            (2, 4, 9, 10, 25),
        )
        call = ("vedge", self.folder, "--expected", self.sha)
        self.assertEqual(cli(*call)[0], 2)
        self.assertEqual(cli(*call, "--device", BRANCH)[0], 0)
        code, filtered = cli(*call, "--device", BRANCH, "--vpn", "20", "--table", "arp")
        self.assertEqual((code, len(filtered["arp"])), (0, 2))
        self.assertNotIn(CONTROL, filtered)
        self.assertEqual(cli(*call, "--vpn", 10, "--table", CONTROL), (1, None))
        self.assertEqual(cli(*call, "--vpn", "010"), (1, None))
        self.assertEqual(cli(*call, "--device", OTHER), (1, None))
        self.assertEqual(cli("vedge", self.folder, "--expected", "0" * 64), (1, None))
        fields = cli("fields", PROFILE, CONTROL)
        self.assertEqual(
            (fields[0], fields[1][-3:]),
            (0, ["LOCAL COLOR", "PROXY", "CONTROLLER GROUP ID"]),
        )

    def test_refresh_replay_and_reference_digest(self):
        child = self.base / "follow"
        data = run(
            FLEET,
            Files(FILES),
            child,
            refresh=self.folder,
            expected=self.sha,
            selected=(BRANCH,),
        )
        self.assertEqual(verify(child), data)
        self.assertTrue(all(row["earlier"] for row in view(data, INDEXED, CONTROL)))
        self.assertFalse(any(row["earlier"] for row in view(data, BRANCH, "arp")))
        self.assertEqual(
            vedge.observations(data, INDEXED)["reasons"]["earlier_transaction"], 4
        )
        (child / "raw" / "0-interfaces.bin").write_bytes(body(INDEXED, "interfaces"))
        with self.assertRaises(ValueError):
            verify(child)

    def test_interrupted_partial_controller_rows_cannot_create_a_match(self):
        class Cut(Files):
            def collect(self, d, limit, stop):
                for key, response in super().collect(d, limit, stop):
                    if key == OMP:
                        raise InterruptedError
                    yield key, response

        broken = self.base / "broken"
        with self.assertRaises(InterruptedError):
            run(FLEET[:1], Cut(FILES), broken)
        partial = self.base / "salvage"
        recovered = recover(broken, partial)
        self.assertEqual(recovered, verify(partial))
        records = vedge.observations(recovered)
        self.assertFalse(records[OMP])
        self.assertTrue(all(r["relation"] == "no_peer_table" for r in records[CONTROL]))
        self.assertTrue(all(r["earlier"] for r in records[CONTROL]))

    def test_vpn_dataset_filters_affect_eligibility_before_file_access(self):
        reduced = prepare(
            FLEET,
            {
                "rules": [
                    {
                        "name": "No neighbor table",
                        "platforms": [PROFILE],
                        "omit": ["arp"],
                    }
                ]
            },
        )
        folder = self.base / "filtered"
        selected = run(reduced, Files(FILES), folder)
        self.assertEqual(selected, verify(folder))
        self.assertTrue(all(d["depth"] is None for d in selected["devices"][2:]))
        self.assertFalse(list((folder / "raw").glob("*-arp.bin")))
        self.assertEqual(vedge.observations(selected)["reasons"]["not_requested"], 2)

    def test_old_recording_cannot_claim_new_profile(self):
        snap = run(FLEET, Files(FILES), self.base / "old")
        plan = read_json(self.base / "old" / "plan.json")
        plan["versions"]["relaymap"] = "0.15.0"
        (self.base / "old" / "plan.json").write_bytes(encode(plan))
        self.assertIn(PROFILE, [d["platform"] for d in snap["devices"]])
        with self.assertRaisesRegex(ValueError, "vEdge"):
            verify(self.base / "old")

    def test_simulated_desktop_worker_does_not_request_credentials(self):
        events = queue.Queue()
        desktop.worker(
            events,
            threading.Event(),
            request=(desktop.VEDGE_DEMO, False, "", self.base),
        )
        event, (folder, parsed, requested) = list(events.queue)[-1]
        self.assertEqual((event, parsed, requested), ("verified", 9, 10))
        self.assertEqual(
            vedge.observations(verify(folder))["counts"]["control_connections"], 7
        )


class Wire(unittest.TestCase):
    def test_viptela_shell_with_real_command_order_for_both_layouts(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("tests.test_transport.PROMPT", b"vEdge# "),
        ):
            root = Path(tmp)
            for name in (BRANCH, INDEXED):
                answers = {c: body(name, k) for k, c in COMMANDS[PROFILE].items()}
                with LocalShell(answers) as server:
                    pins = root / "known-hosts"
                    server.write_pins(pins)
                    target = Device(
                        "example", LOCAL, PROFILE, tuple(COMMANDS[PROFILE]), server.port
                    )
                    snap = run(
                        [target],
                        SSH(server.username, server.password, pins, 6),
                        root / name,
                    )
                    self.assertEqual(server.commands, list(answers))
                    self.assertEqual(server.auth_attempts, ["password"])
                self.assertEqual(verify(root / name), snap)
                for result in snap["devices"][0]["results"]:
                    self.assertEqual(result["delivery"], "sent")
                    self.assertEqual(
                        result["rows"],
                        parse(
                            PROFILE, result["dataset"], body(name, result["dataset"])
                        ),
                    )


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class Gui(unittest.TestCase):
    def setUp(self):
        self.root = desktop.tk.Tk()
        self.root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(self.root.destroy)
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))

    def test_vedge_launcher_is_offline_and_separate_from_other_route_demo(self):
        app = desktop.Desktop(self.root)
        app.select(desktop.ROUTING_DEMO)
        app.account_toggle.invoke()
        app.vedge_toggle.invoke()
        self.assertFalse(app.account_toggle.grid_info())
        with patch.object(app, "launch") as launch:
            app.start()
            self.assertEqual(
                launch.call_args.kwargs["request"][:2], (desktop.VEDGE_DEMO, False)
            )
        app.finish("complete")
        self.assertEqual(app.action.cget("text"), "Run vEdge demo")
        app.vedge_toggle.invoke()
        self.assertTrue(app.account_toggle.grid_info())

    def test_editor_retains_vpn_scoped_eligibility(self):
        def walk(win):
            for w in win.winfo_children():
                yield w
                yield from walk(w)

        with tempfile.TemporaryDirectory() as tmp:
            entry = Path(tmp) / "review.json"

            def drive(win):
                win.withdraw()
                rows = list(walk(win))
                table = next(w for w in rows if w.winfo_class() == "Treeview")
                table.selection_set("2")
                table.event_generate("<<TreeviewSelect>>")
                win.update()
                label = next(
                    w
                    for w in rows
                    if w.winfo_class() == "Label" and w.cget("text") == "vEdge ARP VPNs"
                )
                field = label.master.grid_slaves(
                    row=int(label.grid_info()["row"]), column=1
                )[0]
                self.assertEqual(field.get(), "10")
                field.insert("end", ", 20")
                next(
                    w
                    for w in rows
                    if w.winfo_class() == "Button"
                    and w.cget("text") == "Save new inventory"
                ).invoke()

            with (
                patch.object(self.root, "wait_window", side_effect=drive),
                patch("tkinter.filedialog.asksaveasfilename", return_value=str(entry)),
            ):
                self.assertEqual(
                    edit_inventory(self.root, ROOT / "inventory.json"), entry
                )
            saved = read_inventory(entry)
            self.assertEqual(saved[2].via, ("arp_vpn.10", "arp_vpn.20"))
            self.assertEqual(saved[3].via, ("arp_vpn.10",))


if __name__ == "__main__":
    unittest.main()
