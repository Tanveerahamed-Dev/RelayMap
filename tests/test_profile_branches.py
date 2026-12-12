"""Conditional device plans, exact ordering, admission and recovery."""

import copy
import csv
import gc
import json
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop
from relaymap.branch_dialog import choose
from relaymap.decisions import decisions
from relaymap.editor import InventoryBook, read_inventory, save_inventory
from relaymap.engine import SSH, Files, digest, encode, recover, run, verify
from relaymap.identification import VERSION_PROFILES
from relaymap.inventory import (
    DETECTABLE,
    SHARED,
    identify,
    inventory,
    read_json,
    version_command,
)
from relaymap.jobs import job_status, preview
from relaymap.scheduling import summary
from relaymap.transport import SSHSession, TransportError
from relaymap.workspace import build_identification_demo
from tests.test_scheduling import cli
from tests.test_transport import LOCAL, LocalShell

DEMO = Path(__file__).resolve().parents[1] / "examples" / "identification"
CONFIG = DEMO / "inventory.json"
FILES = DEMO / "responses"
FLEET = read_inventory(CONFIG)
PROBE = version_command()
ACTIVE = "cisco_nxos"


class ConditionalFiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.parent = Path(folder.name) / "parent"
        with patch("socket.socket", side_effect=AssertionError("offline")):
            cls.data = build_identification_demo(cls.parent)

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )

    def test_default_scope_is_unchanged_and_every_possible_request_is_visible(self):
        (device,) = inventory(
            {"devices": [{"name": "example", "host": "192.0.2.14", "platform": "auto"}]}
        )
        self.assertEqual(device.candidates, DETECTABLE)
        self.assertEqual(device.datasets, SHARED)
        self.assertNotIn("branches", device.record())
        self.assertEqual(len(device.preview()["after_identification"]), 4)
        for dev, reviewed in zip(FLEET, preview(FLEET), strict=True):
            self.assertEqual(reviewed["commands"], {"version": PROBE})
            self.assertEqual(
                set(reviewed["after_identification"]), set(VERSION_PROFILES)
            )
            self.assertEqual(dev.datasets, ("version",))
            for p, keys in dev.branches:
                self.assertEqual(list(reviewed["after_identification"][p]), list(keys))
        self.assertEqual(len(VERSION_PROFILES), 8)
        self.assertEqual(inventory({"devices": [d.record() for d in FLEET]}), FLEET)

    def test_inventory_rejects_malformed_profiles_commands_and_unplanned_datasets(self):
        original = FLEET[0].record()
        for value in [
            [],
            None,
            {},
            {"other": []},
            {"arista_eos": None},
            {"fortinet": []},
            {ACTIVE: ["version"]},
            {ACTIVE: ["inventory", "inventory"]},
            {ACTIVE: [PROBE]},
            {ACTIVE: ["routes.BLUE"]},
            {ACTIVE: ["system"]},
            {ACTIVE: [False]},
        ]:
            with self.subTest(branches=value), self.assertRaises(ValueError):
                inventory({"devices": [{**original, "branches": value}]})
        for values in (
            {"datasets": ["version", "inventory"]},
            {"platform": ACTIVE},
            {"disable_paging": True},
            {"confirm_platform": True},
            {"transport": "nxapi"},
        ):
            with self.subTest(values=values), self.assertRaises(ValueError):
                inventory({"devices": [{**original, **values}]})
        with self.assertRaises(ValueError):
            identify(b"", [ACTIVE, ACTIVE])
        with self.assertRaises(ValueError):
            run(FLEET, Files(FILES, True), self.root / "disallowed")
        self.assertFalse((self.root / "disallowed").exists())

    def test_actual_reads_match_only_the_selected_branch(self):
        access = []

        class Observe(Files):
            def collect(self, device, limit, stop):
                self_keys = device.datasets
                if len(self_keys) != 1:
                    raise AssertionError(self_keys)
                access.append((device.name, self_keys[0]))
                yield from super().collect(device, limit, stop)

        expected = []
        for d in self.data["devices"]:
            expected.extend((d["name"], r["dataset"]) for r in d["results"])
        out = self.root / "capture"
        snap = run(FLEET, Observe(FILES), out, workers=1)
        self.assertEqual(verify(out), snap)
        self.assertEqual(expected, access)
        self.assertEqual(len(access), 23)
        self.assertEqual([k for d, k in access if d == "mixed-01"], ["version"])
        self.assertEqual(
            [k for d, k in access if d == "core-01"],
            ["version", "interfaces", "ports", "lldp"],
        )
        self.assertEqual(
            [k for d, k in access if d == "edge-west"], ["version", "system", "lldp"]
        )
        self.assertEqual(
            [r["requested"] for r in job_status(out)["devices"]],
            [4, 3, 3, 3, 3, 2, 2, 2, 1],
        )
        decision = decisions(snap)[-1]
        self.assertEqual(decision["state"], "withheld")
        self.assertEqual(decision["outcomes"][ACTIVE], "parsed")
        self.assertIsNone(decision["selected"])
        self.assertFalse(decision["followups"])
        self.assertEqual(
            decision["sections"]["headings"],
            [{"profile": ACTIVE, "line": 2}, {"profile": "arista_eos", "line": 11}],
        )

    def test_version_only_and_unapproved_match(self):
        chosen = replace(FLEET[0], branches=((ACTIVE, ()),))
        snap = run([chosen], Files(FILES), self.root / "only")
        self.assertEqual(decisions(snap)[0]["selected"], ACTIVE)
        self.assertEqual(snap["devices"][0]["datasets"], ["version"])
        self.assertEqual(snap, verify(self.root / "only"))
        wrong = replace(FLEET[0], branches=(("arista_eos", ("hostname",)),))
        snap = run([wrong], Files(FILES), self.root / "other")
        self.assertEqual(decisions(snap)[0]["reason"], "unknown_platform")
        self.assertEqual(snap["devices"][0]["datasets"], ["version"])
        self.assertEqual(snap, verify(self.root / "other"))

    def test_only_eligible_branch_evidence_activates_reviewed_devices(self):
        devices = [FLEET[0], *[replace(d, seed=False) for d in FLEET[1:5]]]
        data = run(
            devices, Files(FILES), self.root / "conditional", limits={"per_account": 2}
        )
        self.assertEqual(verify(self.root / "conditional"), data)
        self.assertEqual([d["depth"] for d in data["devices"]], [0, 1, 1, 1, None])
        self.assertEqual(summary(data)["processed"], 4)
        self.assertEqual(decisions(data)[-1]["state"], "no_response")
        self.assertEqual(decisions(data)[-1]["delivery"], "not_sent")
        # The source file still exists, but denying the LLDP branch leaves it unread.
        devices[0] = replace(devices[0], branches=((ACTIVE, ("interfaces",)),))
        denied = run(
            devices, Files(FILES), self.root / "no-follow", limits={"per_account": 2}
        )
        self.assertEqual(summary(denied)["processed"], 1)
        self.assertEqual(
            [d["depth"] for d in denied["devices"]], [0, None, None, None, None]
        )
        self.assertFalse((self.root / "no-follow" / "raw" / "0-lldp.bin").exists())
        self.assertEqual(verify(self.root / "no-follow"), denied)

    def test_refresh_and_recovery_keep_authority(self):
        renewed = self.root / "refresh"
        child = run(
            FLEET,
            Files(FILES),
            renewed,
            refresh=self.parent,
            expected=digest(encode(self.data)),
            selected=("core-01",),
        )
        self.assertEqual(verify(renewed), child)
        self.assertEqual(sum(d["basis"] == "retained" for d in decisions(child)), 8)
        changed = [replace(FLEET[0], branches=((ACTIVE, ("ports",)),)), *FLEET[1:]]
        with self.assertRaises(ValueError):
            run(
                changed,
                Files(FILES),
                self.root / "bad",
                refresh=self.parent,
                selected=("core-01",),
            )

        class Cut(Files):
            def collect(self, device, limit, stop):
                if device.datasets == ("ports",):
                    raise InterruptedError
                yield from super().collect(device, limit, stop)

        out = self.root / "cut"
        with self.assertRaises(InterruptedError):
            run(FLEET[:1], Cut(FILES), out, limits={"per_account": 1})
        info = job_status(out)["devices"][0]
        self.assertEqual((info["requested"], info["parsed"]), (4, 2))
        salvage = self.root / "salvage"
        recovered = recover(out, salvage)
        self.assertEqual(recovered, verify(salvage))
        self.assertEqual(decisions(recovered)[0]["selected"], ACTIVE)
        self.assertEqual(
            [r["status"] for r in recovered["devices"][0]["results"]],
            ["ok", "ok", "skipped", "skipped"],
        )
        with self.assertRaises(ValueError):
            run(changed[:1], Files(FILES), self.root / "drift", resume=salvage)
        child = run(
            FLEET[:1],
            Files(FILES),
            self.root / "continued",
            resume=salvage,
            expected=digest(encode(recovered)),
        )
        self.assertEqual(summary(child)["processed"], 1)
        self.assertEqual(child["devices"][0]["status"], "complete")
        self.assertEqual(child, verify(self.root / "continued"))

    def test_altered_envelope_or_decision_fails_replay(self):
        out = self.root / "sealed"
        run(FLEET[:1], Files(FILES), out)
        journal = out / "journal" / "0.json"
        original = read_json(journal)
        for bad in ("profile", "outcome", "line", "order", "extra", "command"):
            entry = copy.deepcopy(original)
            receipt = entry["results"][0]["identification"]
            if bad == "profile":
                entry["platform"] = "arista_eos"
            elif bad == "outcome":
                receipt["outcomes"][ACTIVE] = "unknown_platform"
            elif bad == "line":
                receipt["sections"]["headings"][0]["line"] = 2.0
            elif bad == "order":
                entry["results"][1], entry["results"][2] = (
                    entry["results"][2],
                    entry["results"][1],
                )
            elif bad == "extra":
                entry["branches"]["arista_eos"].append("ports")
            else:
                entry["results"][1]["command"] = PROBE
            journal.write_bytes(encode(entry))
            with self.subTest(case=bad), self.assertRaises(ValueError):
                verify(out)
        journal.write_bytes(encode(original))
        self.assertEqual(verify(out)["devices"][0]["platform"], ACTIVE)

    def test_cli_includes_candidate_reason_and_checksum(self):
        code, data = cli("identification", self.parent)
        self.assertEqual(code, 2)
        self.assertEqual(data["counts"], {"selected": 8, "withheld": 1})
        code, one = cli(
            "identification",
            self.parent,
            "--device",
            "metro-01",
            "--expected",
            digest(encode(self.data)),
        )
        self.assertEqual(code, 0)
        self.assertEqual(one["devices"][0]["selected"], "cisco_xr")
        self.assertEqual(
            cli("identification", self.parent, "--expected", "0" * 64), (1, None)
        )
        raw = FILES / "metro-01" / "version.txt"
        self.assertEqual(cli("identify", raw), (1, None))
        self.assertEqual(
            cli("identify", raw, "--candidate", "cisco_xr"),
            (0, {"matched_profile": "cisco_xr"}),
        )
        code, target = cli(
            "identify",
            raw,
            "--candidate",
            "cisco_xr",
            "--candidate",
            "cisco_asa",
            "--explain",
        )
        self.assertEqual(code, 0)
        self.assertEqual(target["sha256"], digest(raw.read_bytes()))
        self.assertEqual(set(target["outcomes"]), {"cisco_xr", "cisco_asa"})
        status, info = cli("identification-demo", "--out", self.root / "demo")
        self.assertEqual((status, info["parsed"], info["requested"]), (2, 22, 23))

    def test_auto_plan_does_not_accept_branch_keys_for_a_known_profile(self):
        base = FLEET[5]
        xr = replace(
            base,
            platform="cisco_xr",
            confirm_platform=True,
            branches=(),
            datasets=("version", "interfaces"),
        )
        snap = run([xr], Files(FILES), self.root / "xr")
        self.assertEqual(decisions(snap)[0]["state"], "confirmed")
        self.assertEqual(verify(self.root / "xr"), snap)
        self.assertEqual(set(decisions(snap)[0]["permitted"]), {"cisco_xr"})
        declared = replace(xr, platform="cisco_ios")
        bad = run([declared], Files(FILES), self.root / "wrong")
        self.assertEqual(decisions(bad)[0]["state"], "withheld")
        self.assertEqual(bad["devices"][0]["results"][1]["delivery"], "not_sent")
        self.assertEqual(verify(self.root / "wrong"), bad)

    def test_inventory_editors_round_trip_and_duplicate_json_keys_fail(self):
        book = InventoryBook()
        book.apply(FLEET[0].record())
        config = save_inventory(book.rows, self.root / "devices.json")
        self.assertEqual(read_inventory(config), FLEET[:1])
        target = self.root / "branch.csv"
        with target.open("w", encoding="utf8", newline="") as writer:
            csv.writer(writer).writerows(
                [
                    ["name", "host", "platform", "branches"],
                    [
                        "core-01",
                        "192.0.2.1",
                        "auto",
                        json.dumps(FLEET[0].record()["branches"]),
                    ],
                ]
            )
        self.assertEqual(read_inventory(target), FLEET[:1])
        with target.open("w", encoding="utf8", newline="") as writer:
            csv.writer(writer).writerows(
                [
                    ["name", "host", "platform", "branches"],
                    ["core-01", "192.0.2.1", "auto", '{"cisco_ios":[],"cisco_ios":[]}'],
                ]
            )
        with self.assertRaises(ValueError):
            read_inventory(target)


class ConditionalWire(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pins = self.root / "pins"

    def test_real_channel_cannot_run_a_second_choice_or_out_of_order_commands(self):
        dev = FLEET[0]
        branch = dev.preview()["after_identification"][ACTIVE]
        for n, case in enumerate(
            ("early", "other", "later", "wrong-family", "repeated")
        ):
            replies = {
                PROBE: (FILES / dev.name / "version.txt").read_bytes(),
                branch["interfaces"]: (
                    FILES / dev.name / "interfaces.txt"
                ).read_bytes(),
            }
            with self.subTest(case=case), LocalShell(replies) as server:
                server.write_pins(self.pins)
                with SSHSession(
                    LOCAL,
                    server.port,
                    server.username,
                    server.password,
                    self.pins,
                    5,
                    65536,
                    routing_profile="auto",
                    branches=dev.branches,
                ) as ssh:
                    expected = []
                    if case != "early":
                        ssh.run(PROBE)
                        expected.append(PROBE)
                        if case not in {"wrong-family"}:
                            ssh.bind_profile(ACTIVE)
                        if case == "repeated":
                            ssh.run(branch["interfaces"])
                            expected.append(branch["interfaces"])
                    with self.assertRaisesRegex(TransportError, "^invalid_command$"):
                        if case == "wrong-family":
                            ssh.bind_profile("arista_eos")
                        elif case == "other":
                            ssh.run(
                                dev.preview()["after_identification"]["arista_eos"][
                                    "hostname"
                                ]
                            )
                        elif case == "later":
                            ssh.run(branch["ports"])
                        else:
                            ssh.run(branch["interfaces"])
                self.assertEqual(server.commands, expected)
                self.assertEqual(server.auth_attempts, ["password"])

    def test_mixed_or_excluded_never_dispatches_a_followup(self):
        for d, reason in (
            (FLEET[-1], "ambiguous_platform"),
            (
                replace(FLEET[0], branches=(("cisco_xr", ("inventory",)),)),
                "unknown_platform",
            ),
        ):
            with LocalShell(
                {PROBE: (FILES / d.name / "version.txt").read_bytes()}
            ) as server:
                server.write_pins(self.pins)
                dev = replace(d, host=LOCAL, port=server.port)
                out = self.root / d.name
                snap = run(
                    [dev], SSH(server.username, server.password, self.pins, 6), out
                )
                self.assertEqual(server.commands, [PROBE])
                self.assertEqual(server.auth_attempts, ["password"])
            self.assertEqual(decisions(snap)[0]["reason"], reason)
            self.assertFalse(decisions(snap)[0]["followups"])
            self.assertEqual(verify(out), snap)

    def test_interrupted_ssh_branch_keeps_only_a_verified_prefix(self):
        item = FLEET[0]
        planned = item.preview()["after_identification"][ACTIVE]
        replies = {
            PROBE: (FILES / item.name / "version.txt").read_bytes(),
            planned["interfaces"]: (FILES / item.name / "interfaces.txt").read_bytes(),
        }
        original = SSHSession.run

        def cut(session, command):
            if command == planned["ports"]:
                raise InterruptedError
            return original(session, command)

        with LocalShell(replies) as server:
            server.write_pins(self.pins)
            device = replace(item, host=LOCAL, port=server.port)
            with (
                patch.object(SSHSession, "run", cut),
                self.assertRaises(InterruptedError),
            ):
                run(
                    [device],
                    SSH(server.username, server.password, self.pins, 7),
                    self.root / "cut",
                )
        self.assertEqual(server.commands, [PROBE, planned["interfaces"]])
        data = recover(self.root / "cut", self.root / "salvaged")
        self.assertEqual(data, verify(self.root / "salvaged"))
        choice = decisions(data)[0]
        self.assertEqual(choice["selected"], ACTIVE)
        self.assertEqual(
            [x["delivery"] for x in choice["followups"]],
            ["sent", "uncertain", "not_sent"],
        )


@unittest.skipIf(desktop.tk is None, "Tk unavailable")
class BranchEditor(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = desktop.tk.Tk()
        self.root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(self.root.destroy)
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )

    def widgets(self, parent):
        for child in parent.winfo_children():
            yield child
            yield from self.widgets(child)

    def test_choose_and_preserve_exact_order(self):
        current = {ACTIVE: ["ports", "interfaces"]}

        def operate(win):
            win.withdraw()
            win.update_idletasks()
            controls = list(self.widgets(win))
            checks = [w for w in controls if w.winfo_class() == "TCheckbutton"]
            lists = [w for w in controls if w.winfo_class() == "Listbox"]
            self.assertEqual(len(checks), 8)
            self.assertEqual(lists[1].curselection(), (0, 1))
            index = VERSION_PROFILES.index("cisco_s300")
            checks[index].invoke()
            lists[index].selection_set(0)
            next(
                w
                for w in controls
                if w.winfo_class() == "TButton" and w.cget("text") == "Apply branches"
            ).invoke()

        with patch.object(self.root, "wait_window", side_effect=operate):
            picked = choose(self.root, current)
        self.assertEqual(
            picked, {ACTIVE: ["ports", "interfaces"], "cisco_s300": ["system"]}
        )
        self.assertEqual(current, {ACTIVE: ["ports", "interfaces"]})

    def test_example_variants_are_exclusive_and_do_not_request_credentials(self):
        app = desktop.Desktop(self.root)
        app.values["out"].set(str(self.folder))
        app.wireless_toggle.invoke()
        app.profile_toggle.invoke()
        self.assertFalse(app.wireless_example.get())
        self.assertTrue(app.profile_example.get())
        with patch.object(app, "launch") as launch:
            app.start()
            self.assertEqual(
                launch.call_args.kwargs["request"][0], desktop.IDENTIFICATION_DEMO
            )
        app.finish("Test")
        app.select(desktop.LIVE)
        self.assertFalse(app.profile_toggle.grid_info())
        self.assertEqual(app.action.cget("text"), "Review plan")

    def test_desktop_worker_demo_and_editor_round_trip(self):
        import queue

        events = queue.Queue()
        desktop.worker(
            events,
            threading.Event(),
            request=(desktop.IDENTIFICATION_DEMO, True, "", self.folder),
        )
        event, (out, parsed, requested) = list(events.queue)[-1]
        self.assertEqual((event, parsed, requested), ("verified", 22, 23))
        self.assertEqual(len(decisions(verify(out))), 9)
        destination = self.folder / "custom.json"

        def operate(win):
            win.withdraw()
            nodes = list(self.widgets(win))
            form = [w for w in nodes if w.winfo_class() == "TEntry"]
            form[0].insert(0, "new-branch")
            form[1].insert(0, "192.0.2.185")
            platform = next(
                w
                for w in nodes
                if w.winfo_class() == "TCombobox" and "auto" in w.cget("values")
            )
            platform.set("auto")
            platform.event_generate("<<ComboboxSelected>>")
            win.update()
            options = next(
                w
                for w in nodes
                if w.winfo_class() == "TButton" and w.cget("text") == "Profiles…"
            )
            self.assertTrue(options.winfo_manager())
            options.invoke()
            win.update()
            next(
                w
                for w in nodes
                if w.winfo_class() == "Button"
                and w.cget("text") == "Save new inventory"
            ).invoke()

        with (
            patch.object(self.root, "wait_window", side_effect=operate),
            patch(
                "relaymap.branch_dialog.choose",
                return_value={ACTIVE: ["ports", "interfaces"]},
            ),
            patch(
                "tkinter.filedialog.asksaveasfilename", return_value=str(destination)
            ),
        ):
            self.assertEqual(desktop.edit_inventory(self.root), destination)
        (device,) = read_inventory(destination)
        self.assertEqual(device.branches, ((ACTIVE, ("ports", "interfaces")),))
        self.assertEqual(device.datasets, ("version",))


if __name__ == "__main__":
    unittest.main()
