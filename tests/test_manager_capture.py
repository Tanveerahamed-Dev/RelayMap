"""Manager plans, exact rows, local files, reference integrity and full prefix recovery."""

import copy
import gc
import queue
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop, history, manager_desktop
from relaymap import manager_contract as mc
from relaymap.analysis import compare
from relaymap.changes import changes
from relaymap.checks import columns, evaluate
from relaymap.connections import connections
from relaymap.engine import digest, encode, recover, verify
from relaymap.facts import inventory_facts
from relaymap.inventory import read_json
from relaymap.jobs import inspect_result, job_status
from relaymap.manager_analysis import observations
from relaymap.manager_capture import collect
from relaymap.manager_input import Responses
from relaymap.workspace import build_manager_demo, build_workspace
from tests.manager_samples import (
    DATA,
    DRAFT,
    PLAN,
    SAMPLE,
    SYSTEMS,
    make_inputs,
    responses,
)
from tests.test_scheduling import cli

CENTER, WEST, EAST = SYSTEMS


class ManagerContract(unittest.TestCase):
    def test_target_authority_and_inventory_only(self):
        self.assertEqual(mc.parse_scope(DRAFT.record()), DRAFT)
        self.assertEqual(mc.proposal(DRAFT)["max_requests"], 13)
        all_visible = mc.parse_scope({**DRAFT.record(), "tables": [], "system_ips": []})
        self.assertEqual(mc.proposal(all_visible)["max_requests"], 1)
        self.assertEqual(mc.path(all_visible, "devices"), "/dataservice/device")
        for args in [
            ("devices", WEST),
            ("interfaces", None),
            ("interfaces", "192.0.2.100"),
            ("control_connections_history", CENTER),
            ("lldp_neighbors", CENTER),
        ]:
            with self.assertRaises(mc.ContractError):
                mc.path(DRAFT, *args)
        for delta in [
            {"manager": "https://example.invalid"},
            {"manager": "example.invalid"},
            {"manager": "0.0.0.0"},
            {"manager": "fe80::2%8"},
            {"port": True},
            {"port": 0},
            {"port": 65536},
            {"password": "unexpected"},
            {"tables": ["interfaces", "interfaces"]},
            {"tables": ["control_connections_history"]},
            {"tables": ["/dataservice/device"]},
            {"tables": None},
            {"headers": {}},
            {"system_ips": []},
            {"system_ips": None},
            {"system_ips": [CENTER, CENTER]},
            {"system_ips": ["192.0.2.1?x"]},
            {"system_ips": ["::1"]},
            {"system_ips": ["0.0.0.0"]},
            {"system_ips": ["224.0.0.1"]},
            {"system_ips": ["192.0.2.1/24"]},
        ]:
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                mc.parse_scope({**DRAFT.record(), **delta})
        with self.assertRaisesRegex(ValueError, "simulation_address"):
            mc.live_host(DRAFT)

    def test_controller_inventory_needs_consistent_identities(self):
        source = SAMPLE["devices"]
        for key in ("deviceId", "system-ip", "host-name", "device-type", "uuid"):
            modified = copy.deepcopy(source)
            del modified[0][key]
            with self.assertRaises(mc.ContractError):
                mc.project("devices", modified)
        with self.assertRaises(mc.ContractError):
            mc.project("devices", [*source, source[0]])
        for key, value in (
            ("deviceId", "192.0.2.99"),
            ("uuid", source[1]["uuid"]),
            ("system-ip", "unavailable"),
            ("site-id", 1),
        ):
            with self.assertRaises(mc.ContractError):
                mc.project("devices", [{**source[0], key: value}, *source[1:]])
        self.assertNotIn(
            "unbound", mc.project("devices", [{**source[0], "unbound": "text"}])[0]
        )

    def test_wire_names_must_match_header_properties_without_ambiguous_aliases(self):
        row = SAMPLE["interfaces"][CENTER][0]
        fields = [{"property": p} for p in row]

        def envelope(entries):
            return {"data": [row], "header": {"fields": entries}}

        self.assertEqual(mc.payload(envelope(fields), "interfaces"), [row])
        for values in [
            fields[1:],
            [*fields, fields[0]],
            [*fields, {"property": "vpn_id"}],
            ["bad"],
            None,
        ]:
            with self.assertRaises(mc.ContractError):
                mc.payload(envelope(values), "interfaces")
        with self.assertRaises(mc.ContractError):
            mc.payload({"data": [], "unexpected": "unsupported"}, "devices")
        with self.assertRaises(mc.ContractError):
            mc.payload({"data": {}}, "devices")
        for bad in [
            b'{"data":[],"data":[]}',
            b'{"n":NaN}',
            b'{"n":1e400}',
            b"[]",
            b"<html>",
            b"{}",
            b"",
        ]:
            if bad == b"{}":
                with self.assertRaises(mc.ContractError):
                    mc.payload(mc.decode(bad), "devices")
            else:
                with self.assertRaises(mc.ContractError):
                    mc.decode(bad)
        for name in (
            "token",
            "password",
            "authorization",
            "secret",
            "cookie",
            "api-key",
        ):
            with self.assertRaisesRegex(mc.ContractError, "sensitive"):
                mc.decode(encode({"data": [{name: "synthetic"}]}))

    def test_source_groups_never_accept_unbound_devices_or_negative_ports(self):
        for mutation in (
            "mixed",
            "owner",
            "field",
            "type",
            "negative",
            "outside",
            "shape",
        ):
            sample = copy.deepcopy(SAMPLE)
            group = sample["bfd_sessions"][CENTER]
            if mutation == "mixed":
                group.append(sample["bfd_sessions"][WEST][0])
            if mutation == "owner":
                group[0]["vdevice-host-name"] = "other"
            if mutation == "field":
                del group[0]["local-color"]
            if mutation == "type":
                group[0]["src-port"] = False
            if mutation == "negative":
                group[0]["src-port"] = -5
            if mutation == "outside":
                sample["interfaces"]["192.0.2.99"] = []
            if mutation == "shape":
                sample["interfaces"] = []
            with self.subTest(kind=mutation), self.assertRaises(mc.ContractError):
                mc.export_tables(sample)
        for key in mc.PROPERTIES:
            self.assertEqual(columns(mc.PROFILE, key), tuple(mc.PROPERTIES[key]))
        self.assertEqual(sum(map(len, mc.PROPERTIES.values())), 92)


class ManagerFiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.enterClassContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        cls.example = cls.base / "export"
        cls.demo = build_manager_demo(cls.example)
        cls.source = make_inputs(cls.base / "inputs")
        cls.capture = cls.base / "saved"
        cls.data = collect(DRAFT, Responses(cls.source), cls.capture)
        cls.anchor = digest(encode(cls.demo))

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_export_retains_one_file_and_no_direct_login_claim(self):
        self.assertEqual(verify(self.example, expected=self.anchor), self.demo)
        self.assertEqual(job_status(self.example)["receipts"], 1)
        self.assertEqual(
            (self.example / "responses" / "1.json").read_bytes(), DATA.read_bytes()
        )
        self.assertEqual(
            (
                connections(self.demo)["attempted"],
                connections(self.demo)["authenticated"],
            ),
            (0, 0),
        )
        self.assertFalse(self.demo["links"])
        self.assertTrue(self.demo["manager"]["incomplete"])
        self.assertEqual(
            {r["error"] for d in self.demo["devices"] for r in d["results"]},
            {None, "empty_export_or_failure"},
        )
        facts = inventory_facts(self.demo)
        self.assertEqual(
            [r["reported_names"][0] for r in facts["devices"]],
            ["central", "ridge", "harbor", "control"],
        )
        self.assertTrue(all(r["login_ip"] is None for r in facts["devices"]))
        self.assertEqual(len(facts["interfaces"]), 10)
        self.assertTrue(all("vpn" in r for r in facts["addresses"]))
        self.assertTrue(all(r["vrf"] is None for r in facts["interfaces"]))
        self.assertEqual(
            inspect_result(self.example, CENTER, "bfd_sessions")["total"], 3
        )
        with self.assertRaisesRegex(ValueError, "separate responses"):
            inspect_result(
                self.example, CENTER, "bfd_sessions", raw_out=self.root / "no"
            )
        self.assertFalse((self.root / "no").exists())

    def test_bfd_and_wan_evidence_all_have_original_source_coordinates(self):
        view = observations(self.demo)
        self.assertEqual(
            (view["total_rows"], view["reciprocal_pairs"], view["mirrored_pairs"]),
            (37, 3, 2),
        )
        self.assertEqual(
            view["reasons"],
            {
                "empty_export_or_failure": 2,
                "transport_endpoints_different": 2,
                "one_direction": 1,
                "peer_site_difference": 1,
            },
        )
        self.assertEqual(
            sum(x["match"] == "both_families" for x in view["wan_interfaces"]), 1
        )
        self.assertTrue(
            all(v["historical"] for v in view["control_connections_history"])
        )
        for key in mc.PROPERTIES:
            for row in view[key]:
                ref = row["evidence"]
                self.assertEqual(ref["receipt"], 1)
                self.assertEqual(ref["sha256"], digest(DATA.read_bytes()))
                rows = (
                    SAMPLE["devices"]
                    if key == "devices"
                    else SAMPLE[key][row["device"]]
                )
                self.assertEqual(rows[ref["source_row"] - 1], row["native"])
                for kind in ("opposite", "transports", "peer_devices", "ports"):
                    for linked in row.get(kind, {}).get("references", []):
                        self.assertEqual(linked["sha256"], ref["sha256"])
                        dataset = linked["dataset"]
                        src = (
                            SAMPLE["devices"]
                            if dataset == "devices"
                            else SAMPLE[dataset][linked["device"]]
                        )
                        self.assertLessEqual(linked["source_row"], len(src))

    def test_duplicates_are_ambiguous_and_missing_fields_cannot_be_filled_from_history(
        self,
    ):
        sample = copy.deepcopy(self.demo)
        device = sample["devices"][0]
        table = {r["dataset"]: r for r in device["results"]}
        for key in ("bfd_sessions", "wan_interfaces"):
            r = table[key]
            r["rows"].append(copy.deepcopy(r["rows"][0]))
            r["source_rows"].append(1)
        report = observations(sample)
        self.assertEqual(report["reciprocal_pairs"], 2)
        self.assertEqual(report["mirrored_pairs"], 1)
        self.assertGreater(report["reasons"]["ambiguous_direction"], 1)
        self.assertGreater(report["reasons"]["multiple_local_transports"], 1)
        table["control_connections"]["rows"] = []
        self.assertFalse(
            any(
                x["device"] == CENTER
                for x in observations(sample)["control_connections"]
            )
        )
        self.assertTrue(
            any(
                x["device"] == CENTER
                for x in observations(sample)["control_connections_history"]
            )
        )

    def test_receipts_and_conditionals_verify_without_network(self):
        verified = verify(self.capture)
        self.assertEqual(verified, self.data)
        self.assertEqual(len(verified["manager"]["receipts"]), 13)
        self.assertEqual(len(verified["devices"]), 3)
        expected = responses()
        for entry in verified["manager"]["receipts"]:
            path = self.capture / "responses" / f"{entry['ordinal']}.json"
            self.assertEqual(path.read_bytes(), expected[entry["path"]])
            self.assertEqual(digest(path.read_bytes()), entry["response_sha256"])
        rule = {
            "checks": [
                {
                    "name": "BFD observations",
                    "platform": mc.PROFILE,
                    "dataset": "bfd_sessions",
                    "column": "state",
                    "test": "equals",
                    "expect": "up",
                }
            ]
        }
        self.assertEqual(evaluate(self.data, rule)["summary"], {"pass": 3})
        self.assertEqual(
            evaluate(self.demo, rule)["summary"], {"pass": 3, "unknown": 1}
        )
        self.assertEqual(
            observations(verified)["counts"]["control_connections_history"], 0
        )

    def test_complete_plan_review_and_demo_from_cli(self):
        rc, review = cli("manager", "plan", PLAN)
        self.assertEqual((rc, review["max_requests"]), (0, 13))
        output = self.root / "local"
        call = ("manager", "files", PLAN, self.source, "--out", output, "--plan-sha256")
        self.assertEqual(cli(*call, "0" * 64), (1, None))
        self.assertFalse(output.exists())
        rc, result = cli(*call, review["plan_sha256"])
        self.assertEqual(
            (rc, result["parsed"], result["requested"], result["receipts"]),
            (0, 15, 15, 13),
        )
        self.assertEqual(cli("manager", "demo", "--out", self.root / "demo")[0], 2)
        self.assertEqual(
            cli("manager", "import-export", DATA, "--out", self.root / "copy")[0], 2
        )
        rc, book = cli(
            "manager",
            "evidence",
            self.example,
            "--table",
            "bfd_sessions",
            "--expected",
            self.anchor,
        )
        self.assertEqual((rc, len(book["bfd_sessions"])), (2, 7))
        self.assertNotIn("interfaces", book)
        self.assertEqual(
            cli("manager", "evidence", self.example, "--expected", "0" * 64), (1, None)
        )
        self.assertEqual(cli("manager", "evidence", self.root / "absent"), (1, None))

    def interrupt(self, n):
        root = self.root / f"partial-{n}"
        stop = threading.Event()

        def cut(number, _table, _code):
            if number == n:
                stop.set()

        with self.assertRaises(InterruptedError):
            collect(DRAFT, Responses(self.source), root, stop=stop, progress=cut)
        return root

    def test_every_committed_prefix_recovers_and_replays_without_input_access(self):
        for n in range(1, 14):
            with self.subTest(count=n):
                source = self.interrupt(n)
                self.assertEqual(job_status(source)["committed_requests"], n)
                restored = self.root / f"restored-{n}"
                with patch.object(
                    Responses, "read", side_effect=AssertionError("no input replay")
                ):
                    result = recover(source, restored)
                    self.assertEqual(verify(restored), result)
                self.assertEqual(
                    (
                        result["request_count"],
                        result["source"],
                        result["original_source"],
                    ),
                    (n, "recovery", "manager_files"),
                )
                self.assertTrue(result["manager"]["incomplete"])
                self.assertEqual(len(result["manager"]["receipts"]), n)
                self.assertEqual(len(list((restored / "responses").iterdir())), n)
                self.assertEqual(len(result["manager"]["withheld"]), 13 - n)
                self.assertTrue(observations(result)["recovered"])
                self.assertFalse((source / "snapshot.sha256").exists())

    def test_pending_body_does_not_create_evidence_and_gaps_in_order_fail(self):
        partial = self.interrupt(3)
        (partial / "responses" / "4.json").write_bytes(
            b"discarded incomplete recording"
        )
        (partial / "requests" / "4.pending").write_bytes(b"unsealed")
        restored = self.root / "copy"
        recovered = recover(partial, restored)
        self.assertEqual(len(recovered["manager"]["receipts"]), 3)
        self.assertFalse((restored / "responses" / "4.json").exists())
        (partial / "requests" / "2.json").rename(partial / "requests" / "5.json")
        with self.assertRaises(ValueError):
            recover(partial, self.root / "broken")
        self.assertFalse((self.root / "broken").exists())

    def test_receipt_plan_body_report_and_local_seal_edits_fail(self):
        for key in (
            "plan",
            "inventory",
            "response",
            "journal",
            "extra",
            "report",
            "chain",
            "summary",
        ):
            dest = self.root / key
            shutil.copytree(self.capture, dest)
            if key == "plan":
                plan = read_json(dest / "plan.json")
                plan["scope"]["system_ips"].reverse()
                (dest / "plan.json").write_bytes(encode(plan))
            elif key in ("inventory", "response"):
                name = "1.json" if key == "inventory" else "2.json"
                saved = dest / "responses" / name
                saved.write_bytes(saved.read_bytes() + b" ")
            elif key == "report":
                (dest / "report.html").write_bytes(b"incomplete")
            elif key == "extra":
                (dest / "responses" / "99.json").write_bytes(b"{}")
            elif key in ("journal", "chain"):
                file = dest / "requests" / "3.json"
                envelope = read_json(file)
                if key == "journal":
                    envelope["entry"]["path"] = "/unrecognized"
                else:
                    envelope["previous_sha256"] = "0" * 64
                envelope["sha256"] = digest(
                    encode({k: v for k, v in envelope.items() if k != "sha256"})
                )
                file.write_bytes(encode(envelope))
            elif key == "summary":
                doc = read_json(dest / "snapshot.json")
                doc["devices"][0]["results"][0]["rows"][0]["host-name"] = "replacement"
                (dest / "snapshot.json").write_bytes(encode(doc))
                (dest / "snapshot.sha256").write_text(
                    digest(encode(doc)) + "\n", "ascii"
                )
            with self.subTest(item=key), self.assertRaises(ValueError):
                verify(dest)

    def test_missing_response_is_a_single_gap_and_not_filled_from_another_target(self):
        folder = self.root / "unavailable"
        shutil.copytree(self.source, folder)
        p = folder / mc.file_name("interfaces", WEST)
        p.rename(p.with_suffix(".unavailable"))
        place = self.root / "case"
        result = collect(DRAFT, Responses(folder), place)
        self.assertEqual(verify(place), result)
        self.assertEqual(result["manager"]["gaps"], 1)
        self.assertIsNone(result["manager"]["halt"])
        self.assertEqual(
            result["devices"][1]["results"][1]["error"], "missing_response"
        )
        self.assertEqual(result["devices"][2]["results"][1]["status"], "ok")
        self.assertEqual(
            changes(self.data, result)["summary"], {"unchanged": 14, "coverage_lost": 1}
        )
        self.assertFalse(compare(self.data, result)["changed"])

    def test_reused_ip_cannot_rebind_to_another_manager_or_device_uuid(self):
        previous = history.summarize(self.data, "snapshot")
        self.assertEqual(previous["attempted"], 0)
        self.assertEqual(previous["requests"], 0)
        for key, value in (
            ("manager_origin", ["192.0.2.77", 443]),
            ("manager_identity", "changed"),
        ):
            other = copy.deepcopy(self.data)
            other["devices"][0][key] = value
            self.assertEqual(
                changes(self.data, other)["inventory"][0]["kind"], "binding_changed"
            )
            self.assertEqual(
                compare(self.data, other)["not_comparable"][0]["reason"],
                "binding_changed",
            )
            new = history.summarize(other, "second")
            self.assertNotEqual(
                previous["devices"][0]["slot"], new["devices"][0]["slot"]
            )
        result = build_workspace(
            self.capture, self.root / "side-by-side", before=self.example
        )
        self.assertIn("incomplete_controller_scope", result["caveats"])

    def test_timestamps_and_unusable_endpoints_do_not_support_unsupported_inferences(
        self,
    ):
        changed = copy.deepcopy(self.data)
        changed["devices"][0]["results"][0]["rows"][0]["lastupdated"] = 100
        self.assertEqual(changes(self.data, changed)["summary"]["timers_only"], 1)
        self.assertEqual(len(compare(self.data, changed)["changed"]), 1)
        selected = next(
            item
            for item in changed["devices"][0]["results"]
            if item["dataset"] == "bfd_sessions"
        )
        for key, value in (("src-port", 0), ("src-ip", "0.0.0.0")):
            original = selected["rows"][0][key]
            selected["rows"][0][key] = value
            view = observations(changed)
            self.assertEqual(view["mirrored_pairs"], 1)
            self.assertEqual(view["reasons"]["transport_endpoints_unreported"], 2)
            selected["rows"][0][key] = original
        with patch("relaymap.manager_analysis.MAX_DETAIL", 5):
            brief = observations(changed, compact=True)
            self.assertTrue(brief["limited"])
            self.assertIsNone(brief["reciprocal_pairs"])
            self.assertEqual((len(brief["coverage"]), len(brief["devices"])), (15, 3))
            self.assertEqual(len(observations(changed)["bfd_sessions"]), 7)

    def test_demo_import_and_files_worker_share_verified_inputs(self):
        for kind, path, stats in [
            (manager_desktop.DEMO, "", (22, 24)),
            (manager_desktop.FILE, DATA, (22, 24)),
            (manager_desktop.FOLDER, self.source, (15, 15)),
        ]:
            events = queue.Queue()
            request = (desktop.MANAGER, kind, PLAN, path, self.root, "")
            desktop.worker(events, threading.Event(), request=request)
            event, (folder, parsed, asked) = list(events.queue)[-1]
            self.assertEqual((event, parsed, asked), ("verified", *stats))
            self.assertEqual(verify(folder)["provider"], "sdwan_manager")
        app = manager_desktop.save(DRAFT, self.root / "selected.json")
        with self.assertRaises(FileExistsError):
            manager_desktop.save(DRAFT, app)
        with self.assertRaisesRegex(ValueError, "simulation_address"):
            manager_desktop.prepare(manager_desktop.LIVE, self.root / "live", app)
        self.assertFalse((self.root / "live").exists())


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class ManagerDesktop(unittest.TestCase):
    def setUp(self):
        self.root = desktop.tk.Tk()
        self.root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(self.root.destroy)
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )

    def walk(self, node):
        for widget in node.winfo_children():
            yield widget
            yield from self.walk(widget)

    def test_launcher_modes_and_review_only_before_live_action(self):
        app = desktop.Desktop(self.root)
        app.values["out"].set(str(self.folder))
        self.assertEqual(app.manager_kind.get(), manager_desktop.DEMO)
        for mode, caption in [
            (manager_desktop.DEMO, "Run example"),
            (manager_desktop.FILE, "Import offline"),
            (manager_desktop.FOLDER, "Import offline"),
            (manager_desktop.LIVE, "Review Manager plan"),
        ]:
            app.manager_kind.set(mode)
            app.select(desktop.MANAGER)
            self.assertEqual(app.action.cget("text"), caption)
            self.assertTrue(app.manager_picker.grid_info())
            with patch.object(app, "launch") as launch:
                app.start()
                self.assertEqual(
                    launch.call_args.kwargs["request"][:2], (desktop.MANAGER, mode)
                )
            self.assertTrue(app.manager_picker.instate(["disabled"]))
            app.finish("done")
            self.assertEqual(app.action.cget("text"), caption)
            self.assertTrue(app.manager_picker.instate(["readonly"]))
        app.select(desktop.LIVE)
        self.assertFalse(app.manager_picker.grid_info())

    def test_new_scope_saves_only_the_explicit_manager_and_choices(self):
        def interact(win):
            win.withdraw()
            items = list(self.walk(win))
            entries = [w for w in items if w.winfo_class() == "TEntry"]
            self.assertEqual(len(entries), 2)
            entries[0].insert(0, DRAFT.manager)
            text = next(w for w in items if w.winfo_class() == "Text")
            text.insert("1.0", "\n".join(SYSTEMS))
            choices = [w for w in items if w.winfo_class() == "TCheckbutton"]
            self.assertEqual(len(choices), 4)
            for c in choices:
                c.invoke()
            next(
                w
                for w in items
                if w.winfo_class() == "TButton" and w.cget("text") == "Save new scope…"
            ).invoke()

        dest = self.folder / "scope.json"
        app = desktop.Desktop(self.root)
        app.select(desktop.MANAGER)
        with (
            patch.object(self.root, "wait_window", side_effect=interact),
            patch("tkinter.filedialog.asksaveasfilename", return_value=str(dest)),
        ):
            app.edit_devices()
        self.assertEqual(read_json(dest), DRAFT.record())
        self.assertEqual(app.manager_kind.get(), manager_desktop.FOLDER)
        self.assertEqual(app.values["manager_scope"].get(), str(dest))


if __name__ == "__main__":
    unittest.main()
