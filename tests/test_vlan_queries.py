"""Verify selection, capture, evidence, reporting and control-plane decisions offline."""

import copy
import gc
import json
import queue
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop, tree_scopes
from relaymap.catalog import (
    COMMANDS,
    DEFAULT_DATASETS,
    command_for,
    parse,
    template_files,
)
from relaymap.checks import columns
from relaymap.editor import edit_inventory, read_inventory, save_inventory
from relaymap.engine import Files, digest, encode, recover, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.jobs import inspect_result, preview
from relaymap.switching import Switching
from relaymap.workspace import build_switching_demo, build_workspace
from tests.test_scheduling import cli
from tests.test_vlan_wire import ABSENT, FIRST, NX, ROOT, SECOND, raw

IOS = "cisco_ios"
CONFIG = ROOT / "inventory.json"
FLEET = read_inventory(CONFIG)
FILES = ROOT / "responses"
CORE, LEAF = [d.name for d in FLEET]


def details(snap, name, key):
    box = next(item for item in snap["devices"] if item["name"] == name)
    return next(item for item in box["results"] if item["dataset"] == key)


def plan(p, keys):
    return inventory(
        {
            "devices": [
                {
                    "name": "example",
                    "host": "192.0.2.7",
                    "platform": p,
                    "datasets": keys,
                }
            ]
        }
    )


class VlanSelectionInputs(unittest.TestCase):
    def test_canonical_literals_and_upper_bound(self):
        # Reviewed grammar in both guides, plus the literal DevNet example.
        for p, end in [(IOS, 4094), (NX, 3967)]:
            for value in (1, 10, 20, end):
                key = "stp." + str(value)
                d = plan(p, ["vlans", key])[0]
                self.assertEqual(
                    d.commands[key], "show spanning-tree vlan " + str(value)
                )
                self.assertEqual(d.preview()["requires_active_vlan"], {key: str(value)})
                self.assertEqual(template_files(p, key), template_files(IOS, "stp"))
                self.assertEqual(columns(p, key), columns(IOS, "stp"))
            with self.assertRaises(ValueError):
                plan(p, ["vlans", "stp." + str(end + 1)])
        self.assertEqual(sum(map(len, COMMANDS.values())), 204)
        self.assertFalse(
            any(tree_scopes.selections(keys) for keys in DEFAULT_DATASETS.values())
        )

    def test_no_unlisted_values_or_implicit_expansion(self):
        for p in [IOS, NX]:
            for value in (
                "",
                "0",
                "0001",
                "1.0",
                "1-20",
                "1,2",
                " 10",
                "10 ",
                "10\n",
                "10?",
                "10/1",
                "all",
                "*",
                "10.20",
                "-1",
                "12345",
                "\u0661",
                "+2",
                "1_1",
                "9x",
                "10\t",
            ):
                with (
                    self.subTest(platform=p, value=value),
                    self.assertRaises(ValueError),
                ):
                    plan(p, ["vlans", "stp." + value])
                with self.assertRaises(ValueError):
                    command_for(p, "stp." + value)
        for p, keys in [
            (IOS, [FIRST]),
            (NX, [FIRST, "vlans"]),
            (IOS, ["stp", "vlans", FIRST]),
            (NX, ["vlans", FIRST, FIRST]),
            ("cisco_s300", ["vlans", FIRST]),
            ("arista_eos", ["vlans", FIRST]),
            ("auto", ["version", "vlans", FIRST]),
            (NX, ["vlans"] + ["stp." + str(i) for i in range(1, 34)]),
        ]:
            with self.assertRaises(ValueError, msg=repr(keys)):
                plan(p, keys)
        with self.assertRaises(ValueError):
            inventory(
                {
                    "devices": [
                        {
                            "name": "test",
                            "host": "192.0.2.50",
                            "platform": "auto",
                            "branches": {NX: ["vlans", FIRST]},
                        }
                    ]
                }
            )

    def test_fails_closed_on_wrong_scope_mode_or_partial_table(self):
        for p in (IOS, NX):
            body = raw(p, FIRST)
            self.assertEqual(len(parse(p, FIRST, body)), 2)
            for wrong in [
                raw(p, SECOND),
                body + body,
                body + raw(p, SECOND),
                body.replace(b"VLAN0010", b"VLAN0010 partial"),
                body.replace(b"enabled protocol", b"protocol"),
                body.replace(b"Priority", b"?"),
                body + b"\nunknown row\n",
            ]:
                with self.assertRaises(ValueError):
                    parse(p, FIRST, wrong)
        with self.assertRaisesRegex(ValueError, "^unknown_tree_protocol$"):
            parse(NX, FIRST, raw(NX, FIRST).replace(b"rstp", b"ieee"))

    def test_gate_uses_only_the_observed_active_rows(self):
        bodies = [
            raw(NX, "vlans").replace(b"10   Design", b"10    Design"),
            raw(NX, "vlans") + b"\n  10 duplicate\n",
            raw(NX, "vlans").replace(b"Status", b" Status"),
            raw(NX, "vlans").replace(b" active ", b" activeX "),
            b"unknown",
        ]
        for body in bodies:
            gate = tree_scopes.QueryGate(NX, (FIRST, SECOND))
            gate.observe(command_for(NX, "vlans"), body)
            self.assertFalse(gate.admit(command_for(NX, FIRST)))
            self.assertFalse(gate.admit(command_for(NX, SECOND)))
        gate = tree_scopes.QueryGate(IOS, (FIRST, SECOND, "stp.1002"))
        gate.observe(command_for(IOS, "vlans"), raw(IOS, "vlans"))
        self.assertFalse(gate.admit(command_for(IOS, "stp.1002")))
        self.assertTrue(gate.admit(command_for(IOS, SECOND)))
        self.assertFalse(gate.admit(command_for(IOS, SECOND)))
        gate.close()
        self.assertFalse(gate.admit(command_for(IOS, FIRST)))

    def test_nexus_display_checks_catch_values_the_native_parser_can_ignore(self):
        body = raw(NX, "switchports")
        tree_scopes.validate_nexus_ports(body, parse(NX, "switchports", body))
        for bad in [
            body.replace(
                b"Operational Mode: trunk",
                b"Operational Mode: access\n  Operational Mode: trunk",
                1,
            ),
            body.replace(b"Allowed: 1,10,20", b"Allowed: 1,10,20 extra", 1),
            body.replace(b"Allowed: 1,10,20", b"Allowed: 1,10,20\n  30", 1),
            body.replace(
                b"Voice VLAN: none",
                b"Voice VLAN: none\n  Switchport Isolated : Enabled",
                1,
            ),
        ]:
            # The original table remains inspectable in old, unscoped snapshots.
            rows = parse(NX, "switchports", bad)
            with self.assertRaises(ValueError):
                tree_scopes.validate_nexus_ports(bad, rows)

    def test_sources_and_receipts_stay_local_on_preflight(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            cfg = folder / "inventory.csv"
            cfg.write_text(
                "name,host,platform,datasets\nsample,192.0.2.8,cisco_nxos,vlans|stp.10|stp.20\n",
                encoding="utf8",
            )
            fleet = read_inventory(cfg)
            self.assertEqual(fleet[0].datasets, ("vlans", FIRST, SECOND))
            self.assertEqual(
                read_inventory(
                    save_inventory([fleet[0].record()], folder / "review.json")
                ),
                fleet,
            )
            with patch("socket.socket", side_effect=AssertionError("no contacts")):
                information = desktop.preview(
                    desktop.prepare(desktop.RAW, CONFIG, FILES, folder)
                )
                self.assertIn("Only if VLAN 1002 is active", information)
                self.assertIn("Only if VLAN 30 is active", information)
                for d in FLEET:
                    for selection, literal in d.commands.items():
                        self.assertIn(literal, information, selection)


class VlanCollectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.enterClassContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        cls.parent = cls.base / "parent"
        cls.original = build_switching_demo(cls.parent, per_vlan=True)
        cls.sha = digest(encode(cls.original))

    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_reads_only_four_of_six_vlan_files_and_preserves_source_ordinals(self):
        visited = []

        class Observe(Files):
            def collect(self, device, limit, stop):
                self_items = tuple((device.name, key) for key in device.datasets)
                if len(self_items) != 1:
                    raise AssertionError("not one file at a time")
                visited.extend(self_items)
                yield from super().collect(device, limit, stop)

        run_dir = self.folder / "file-reads"
        snap = run(FLEET, Observe(FILES), run_dir, workers=1)
        self.assertEqual(snap, verify(run_dir))
        self.assertEqual(
            visited,
            [
                (d.name, key)
                for d in FLEET
                for key in d.datasets
                if key not in (ABSENT, "stp.1002")
            ],
        )
        model = Switching(snap)
        self.assertEqual(
            [q["dataset"] for q in model.queries],
            [FIRST, "stp.1002", SECOND, FIRST, ABSENT, SECOND],
        )
        skipped = [q for q in model.queries if q["phase"] == "dependency"]
        self.assertEqual(
            [(q["basis"]["row"], q["basis"]["state"]) for q in skipped],
            [(4, "act/unsup"), (None, None)],
        )
        for query in model.queries:
            basis = query["basis"]
            self.assertEqual(
                basis["sha256"], details(snap, query["device"], "vlans")["sha256"]
            )
            observation = inspect_result(run_dir, query["device"], query["dataset"])
            self.assertEqual(observation["vlan_selection"], basis)
            if query in skipped:
                self.assertIsNone(query["captured"])
                self.assertIsNone(query["sha256"])
                self.assertEqual(query["delivery"], "not_sent")
            else:
                self.assertEqual(query["count"], 2)

    def test_each_vlan_uses_the_correct_physical_pair_and_distinct_evidence(self):
        model = Switching(self.original)
        for number, hop in ((10, 1), (20, 2)):
            view = model.view(number, CORE, LEAF)
            self.assertEqual(view["path"]["links"], [hop])
            self.assertEqual(view["counts"], {"supported": 1, "blocked": 1})
            for item in view["ports"]:
                record = next(
                    ref for ref in item["evidence"] if ref["dataset"].startswith("stp.")
                )
                self.assertEqual(record["dataset"], f"stp.{number}")
                response = details(self.original, item["device"], record["dataset"])
                self.assertEqual(record["sha256"], response["sha256"])
                self.assertEqual(
                    item["stp"], response["rows"][record["row"] - 1]["status"]
                )
                self.assertEqual(item["root_id"], item["header"]["address"])
        for other in (1, 30, 1002):
            self.assertFalse(model.view(other, CORE, LEAF)["path"]["links"])

    def test_root_port_number_and_cost_are_independently_checked(self):
        for key, value in (
            ("root_port", "Ethernet1/2"),
            ("root_cost", "8"),
            ("port_id", "178"),
        ):
            changed = copy.deepcopy(self.original)
            changed["tree_headers"][LEAF]["observed"][0][key] = value
            view = Switching(changed).view(10, CORE, LEAF)
            self.assertFalse(view["path"]["links"])
            self.assertIn("root_detail_disagreement", view["links"][0]["reasons"])
        short = raw(NX, FIRST).replace(b"Cost        4\n", b"")
        with self.assertRaisesRegex(ValueError, "unconfirmed_tree_layout"):
            parse(NX, FIRST, short)

    def test_restrict_virtual_topology_without_turning_it_into_a_false_conflict(self):
        changed = copy.deepcopy(self.original)
        records = details(changed, LEAF, FIRST)["rows"]
        records[-1].update(type="(vPC) P2p", role="Root", status="FWD")
        model = Switching(changed)
        view = model.view(10, CORE, LEAF)
        self.assertEqual(view["counts"], {"unknown": 2})
        self.assertFalse(view["path"]["links"])
        self.assertTrue(
            all("virtual_topology_unresolved" in e["reasons"] for e in view["links"])
        )
        self.assertEqual(model.view(20, CORE, LEAF)["path"]["links"], [2])

    def test_changed_list_ignores_an_available_but_unapproved_file(self):
        base = self.folder / "test"
        shutil.copytree(FILES, base)
        listing = base / CORE / "vlans.txt"
        rows = listing.read_bytes().splitlines()
        listing.write_bytes(
            b"\n".join(s for s in rows if not s.startswith(b"10 ")) + b"\n"
        )
        self.assertTrue((base / CORE / "stp.10.txt").exists())
        dest = self.folder / "actual"
        snap = run(FLEET, Files(base), dest)
        self.assertEqual(verify(dest), snap)
        self.assertEqual(details(snap, CORE, FIRST)["error"], "vlan_not_observed")
        self.assertFalse((dest / "raw" / "0-stp.10.bin").exists())
        self.assertFalse(Switching(snap).view(10, CORE, LEAF)["path"]["links"])
        self.assertEqual(Switching(snap).view(20, CORE, LEAF)["path"]["links"], [2])

    def test_tampering_with_a_condition_or_data_fails_even_with_new_local_checksums(
        self,
    ):
        for kind in ("skip", "header", "response", "plan"):
            folder = self.folder / kind
            shutil.copytree(self.parent, folder)
            fake = read_json(folder / "snapshot.json")
            if kind == "skip":
                journal = read_json(folder / "journal" / "0.json")
                journal["results"][-2]["error"] = "vlan_not_observed"
                (folder / "journal" / "0.json").write_bytes(encode(journal))
                details(fake, CORE, "stp.1002")["error"] = "vlan_not_observed"
            elif kind == "header":
                fake["tree_headers"][CORE]["observed"][0]["address"] = "0200.00ee.0002"
            elif kind == "response":
                (folder / "raw" / "0-stp.10.bin").write_bytes(raw(IOS, SECOND))
            else:
                old = read_json(folder / "plan.json")
                old["versions"]["relaymap"] = "0.13.0"
                (folder / "plan.json").write_bytes(encode(old))
            (folder / "snapshot.json").write_bytes(encode(fake))
            (folder / "snapshot.sha256").write_text(
                digest(encode(fake)) + "\n", "ascii"
            )
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                verify(folder, check_report=False)

    def test_cli_receipts_use_exact_requested_filters_and_nonzero_gap_codes(self):
        code, info = cli("switching-demo", "--per-vlan", "--out", self.folder / "demo")
        self.assertEqual(
            (code, info["requested"], info["parsed"], info["rows"]), (2, 16, 14, 31)
        )
        base = ("vlan-queries", self.parent, "--expected", self.sha)
        code, data = cli(*base)
        self.assertEqual(
            (code, data["selected"], data["parsed"], data["withheld"]), (2, 6, 4, 2)
        )
        self.assertEqual(cli(*base, "--vlan", "10")[0], 0)
        self.assertEqual(cli(*base, "--device", LEAF, "--vlan", "30")[0], 2)
        self.assertEqual(cli(*base, "--vlan", "777")[0], 2)
        self.assertEqual(cli(*base, "--vlan", "0"), (1, None))
        self.assertEqual(cli(*base, "--device", "none"), (1, None))
        self.assertEqual(
            cli("vlan-queries", self.parent, "--expected", "0" * 64), (1, None)
        )

    def test_refresh_does_not_join_slots_from_different_origins(self):
        target = self.folder / "refresh"
        data = run(
            FLEET,
            Files(FILES),
            target,
            refresh=self.parent,
            expected=self.sha,
            selected=(CORE,),
        )
        self.assertEqual(verify(target), data)
        model = Switching(data)
        self.assertEqual(sum(q["earlier"] for q in model.queries), 3)
        self.assertEqual(model.view(10, CORE, LEAF)["path"]["devices"], [])
        self.assertEqual(
            cli("vlan-queries", target, "--device", LEAF, "--vlan", 10)[0], 2
        )
        self.assertEqual(
            cli("vlan-queries", target, "--device", CORE, "--vlan", 10)[0], 0
        )
        generated = build_workspace(target, self.folder / "compare", before=self.parent)
        self.assertIn("report_sha256", generated)

    def test_partial_run_recovers_without_contact_then_repeats_only_interrupted_device(
        self,
    ):
        class Cut(Files):
            def collect(self, device, limit, stop):
                if device.name == LEAF and device.datasets == (SECOND,):
                    raise InterruptedError
                yield from super().collect(device, limit, stop)

        stopped = self.folder / "stopped"
        with self.assertRaises(InterruptedError):
            run(FLEET, Cut(FILES), stopped)
        copy_dir = self.folder / "copy"
        recovered = recover(stopped, copy_dir)
        self.assertEqual(verify(copy_dir), recovered)
        self.assertEqual(details(recovered, LEAF, ABSENT)["phase"], "dependency")
        self.assertEqual(details(recovered, LEAF, SECOND)["phase"], "skipped")
        self.assertTrue(all(q["earlier"] for q in Switching(recovered).queries))
        resumed = self.folder / "resumed"
        continued = run(
            FLEET,
            Files(FILES),
            resumed,
            resume=copy_dir,
            expected=digest(encode(recovered)),
        )
        self.assertEqual(verify(resumed), continued)
        self.assertEqual(details(continued, LEAF, SECOND)["status"], "ok")
        self.assertEqual(Switching(continued).view(20, CORE, LEAF)["earlier"], [CORE])

    def test_indexed_toolkit_cannot_read_per_vlan_selections(self):
        dest = self.folder / "invalid"
        with self.assertRaisesRegex(ValueError, "per-VLAN selections"):
            run(FLEET, Files(FILES, True), dest)
        self.assertFalse(dest.exists())

    def test_original_demo_has_no_conditional_commands(self):
        place = self.folder / "all"
        base = build_switching_demo(place)
        self.assertEqual(Switching(base).queries, [])
        self.assertEqual(cli("vlan-queries", place)[0], 2)
        self.assertNotIn("queryPage", (place / "report.html").read_text("utf8"))
        plan_result = preview(FLEET)
        self.assertIn("requires_active_vlan", json.dumps(plan_result))

    def test_local_worker_delivers_a_verified_partial_result(self):
        events = queue.Queue()
        desktop.worker(
            events,
            threading.Event(),
            request=(desktop.SWITCHING_DEMO, "scoped", "", self.folder),
        )
        kind, (where, parsed, asked) = list(events.queue)[-1]
        self.assertEqual((kind, parsed, asked), ("verified", 14, 16))
        self.assertEqual(len(Switching(verify(where)).queries), 6)


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class VlanDesktop(unittest.TestCase):
    def setUp(self):
        self.root = desktop.tk.Tk()
        self.root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(self.root.destroy)
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))

    def test_select_query_example_and_return_to_default(self):
        app = desktop.Desktop(self.root)
        app.values["out"].set(str(self.base))
        app.switching_toggle.invoke()
        app.query_toggle.invoke()
        self.assertFalse(app.switching_example.get())
        self.assertEqual(app.action.cget("text"), "Run query demo")
        with patch.object(app, "launch") as launch:
            app.start()
            self.assertEqual(
                launch.call_args.kwargs["request"][:2],
                (desktop.SWITCHING_DEMO, "scoped"),
            )
        self.assertEqual(app.query_toggle.cget("state"), "disabled")
        app.finish("done")
        app.query_toggle.invoke()
        self.assertEqual(app.action.cget("text"), "Run demo")
        app.select(desktop.LIVE)
        self.assertFalse(app.query_toggle.grid_info())

    def test_editor_adds_prerequisite_but_preserves_selected_ids(self):
        def children(win):
            for item in win.winfo_children():
                yield item
                yield from children(item)

        target = self.base / "activation.json"

        def use(win):
            win.withdraw()
            controls = list(children(win))
            fields = [w for w in controls if w.winfo_class() == "TEntry"]
            fields[0].insert(0, "lab")
            fields[1].insert(0, "192.0.2.7")
            label = next(
                w
                for w in controls
                if w.winfo_class() == "Label" and w.cget("text") == "STP VLAN IDs"
            )
            box = label.master.grid_slaves(row=int(label.grid_info()["row"]), column=1)[
                0
            ]
            box.insert(0, "20, 10")
            next(
                w
                for w in controls
                if w.winfo_class() == "Button"
                and w.cget("text") == "Save new inventory"
            ).invoke()

        with (
            patch.object(self.root, "wait_window", side_effect=use),
            patch("tkinter.filedialog.asksaveasfilename", return_value=str(target)),
        ):
            self.assertEqual(edit_inventory(self.root), target)
        (device,) = read_inventory(target)
        self.assertEqual(device.datasets[-2:], (SECOND, FIRST))
        self.assertEqual(device.datasets.count("vlans"), 1)
        self.assertLess(device.datasets.index("vlans"), device.datasets.index(SECOND))


if __name__ == "__main__":
    unittest.main()
