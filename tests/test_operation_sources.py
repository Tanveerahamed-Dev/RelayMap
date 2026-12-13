"""Check the evidence ledger, transport scope, local rendering and drift refusal."""

import copy
import csv
import gc
import hashlib
import io
import json
import queue
import re
import threading
import unittest
from collections import Counter
from unittest.mock import patch

from relaymap import collection_scope, desktop, site_jobs, source_plan
from relaymap import operation_sources as sources
from relaymap.catalog import COMMANDS, DEFAULT_DATASETS, command_for, template_files
from relaymap.editor import read_inventory
from relaymap.inventory import API_PROFILES, PAGING
from relaymap.manager_contract import HISTORY
from tests.test_site_jobs import BASE, DEVICE, FLEET, LAB, Offline, invoke

ROUTES = BASE / "route-limits" / "inventory.json"
AUTO = BASE / "identification" / "inventory.json"
CENTER = BASE / "catalyst" / "scope.json"
DASHBOARD = BASE / "dashboard" / "scope.json"
MANAGER = BASE / "manager" / "scope.json"


class CommandEvidence(Offline):
    @classmethod
    def setUpClass(cls):
        cls.data = sources.catalog()
        cls.records = sources.entries(cls.data)

    def test_reference_coverage_and_separate_family_matches(self):
        fixed = self.data["fixed"]
        self.assertEqual(len(self.records), 326)
        self.assertEqual(len(self.data["native"]), 7)
        self.assertTrue(
            all(r["matrix"] and not r["default"] for r in self.data["native"])
        )
        native = self.data["native"]
        for profile, count, width in (("juniper_junos", 4, 35), ("cisco_ios", 3, 24)):
            rows = [r for r in native if r["profile"] == profile]
            self.assertEqual(len(rows), count)
            self.assertEqual(sum(len(r["fields"]) for r in rows), width)
        self.assertEqual(len(fixed), 245)
        self.assertEqual(
            sum(i["default"] for i in fixed), sum(map(len, DEFAULT_DATASETS.values()))
        )
        self.assertEqual(sum(len(i["fields"]) for i in fixed), 2560)
        self.assertEqual(len({t["name"] for i in fixed for t in i["templates"]}), 250)
        self.assertEqual(sum(len(i["templates"]) > 1 for i in fixed), 3)
        self.assertEqual(sum(bool(i["matrix"]) for i in fixed), 189)
        self.assertEqual(len(self.data["families"]), 23)
        self.assertEqual(sum(v["rows"] for v in self.data["families"].values()), 2875)
        self.assertEqual(sum(len(i["extra_fields"]) for i in fixed), 3)
        for entry in fixed:
            p, k = entry["profile"], entry["dataset"]
            self.assertEqual(entry["command"], COMMANDS[p][k])
            self.assertEqual(
                tuple(t["name"] for t in entry["templates"]),
                tuple(template_files(p, k)),
            )
            self.assertTrue(entry["references"])
            if not entry["matrix"]:
                self.assertTrue(
                    any(
                        not r["url"].startswith("https://matrix.ipfabric.io/")
                        for r in entry["references"]
                    )
                )
            for match in entry["matrix"]:
                family = self.data["families"][match["family"]]
                self.assertEqual(family["profile"], p)
                self.assertTrue(match["rows"])
                self.assertTrue(all(1 <= n <= family["rows"] for n in match["rows"]))
            for t in entry["templates"]:
                body = (
                    sources.files("ntc_templates") / "templates" / t["name"]
                ).read_bytes()
                lines = body.decode("utf8").splitlines()
                for f in t["declarations"]:
                    self.assertIn(" " + f["name"] + " (", lines[f["line"] - 1])
        ios = [r for r in fixed if r["profile"] == "cisco_ios"]
        self.assertEqual(
            Counter(m["family"] for r in ios for m in r["matrix"]),
            {"cisco@ios": 23, "cisco@ios-xe": 24},
        )

    def test_original_refusals_separate_from_checked_excerpts(self):
        cases = [f for i in self.data["fixed"] for f in i["fixtures"]]
        self.assertEqual(len({f["input"] for f in cases}), 636)
        self.assertEqual(
            Counter(f["outcome"] for f in cases),
            {"exact": 594, "refused": 39, "restored": 1, "wrapped": 2},
        )
        self.assertEqual(sum("excerpt" in f for f in cases), 5)
        for f in cases:
            if f["outcome"] == "refused":
                self.assertIsNone(f["rows"])
                self.assertTrue(f["reason"])
            else:
                self.assertGreater(f["rows"], 0)
                self.assertNotIn("excerpt", f)
            # Some upstream basenames include dotted software versions.
            self.assertRegex(
                f["input"],
                r"^tests/[a-z0-9_-]+/[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+(?:[.][a-zA-Z0-9_-]+)*[.]raw$",
            )
            self.assertNotIn("..", f["input"])
            self.assertEqual(
                set(f) - {"rows", "reason", "input", "outcome", "excerpt"},
                {"raw_sha256", "yaml_sha256"},
            )

    def test_each_example_points_into_its_pinned_platform_and_primary_template(self):
        for record in self.data["fixed"]:
            profile = record["profile"]
            slug = (
                record["templates"][0]["name"]
                .removeprefix(profile + "_")
                .removesuffix(".textfsm")
            )
            for case in record["fixtures"]:
                self.assertEqual(case["input"].split("/")[:3], ["tests", profile, slug])
                for attr in ("raw_sha256", "yaml_sha256"):
                    self.assertRegex(case[attr], r"^[a-f0-9]{64}$")

    def test_controller_paths_and_inert_transport_property_lists(self):
        rows = self.data["controller"]
        get = [r for r in rows if r["method"] == "GET"]
        self.assertEqual(len(get), 37)
        self.assertEqual(len([r for r in get if r["profile"] != "cisco_apic"]), 26)
        (export,) = [r for r in rows if r not in get and r["profile"] != "cisco_apic"]
        from relaymap import apic_contract as apic

        nested = [r for r in rows if r["profile"] == "cisco_apic" and r not in get]
        self.assertEqual({r["dataset"] for r in nested}, set(apic.PARENT))
        self.assertEqual(len(nested), 19)
        self.assertTrue(all(r["path"] is None and r["method"] is None for r in nested))
        self.assertEqual(
            sum(len(r["fields"]) for r in rows if r["profile"] == "cisco_apic"), 82
        )
        self.assertIsNone(export["path"])
        self.assertIsNone(export["method"])
        self.assertEqual(export["dataset"], HISTORY)
        self.assertEqual(len(export["fields"]), 18)
        self.assertTrue(
            all(r["path"].startswith("/") and "?" not in r["path"] for r in get)
        )
        self.assertTrue(all(r["references"] for r in self.records.values()))
        self.assertIn(
            ["ports", "lldp", "systemName"],
            self.records["controller/meraki_dashboard/neighbors"]["fields"],
        )
        self.assertIn(
            ["response", "links", "startPortID"],
            self.records["controller/cisco_catalyst_center/topology"]["fields"],
        )
        transport = self.data["transport"]
        self.assertEqual(
            {r["profile"]: r["command"] for r in transport if "command" in r}, PAGING
        )
        for key, p in API_PROFILES.items():
            item = self.records[source_plan.entry_id("transport", p, key)]
            self.assertEqual(item["method"], "POST")
            self.assertEqual(len(item["fields"]), 6)
            self.assertNotIn("body", item)

    def test_checksum_changed_source_template_command_or_controller_refused(self):
        with (
            patch.object(sources, "INDEX_SHA256", "0" * 64),
            self.assertRaises(ValueError),
        ):
            sources.catalog()
        with (
            patch.dict(COMMANDS["cisco_ios"], version=COMMANDS["cisco_ios"]["arp"]),
            self.assertRaises(ValueError),
        ):
            sources.catalog()
        with (
            patch.dict(sources.center.PATHS, devices=sources.center.PATHS["topology"]),
            self.assertRaises(ValueError),
        ):
            sources.catalog()
        with (
            patch.dict(sources.manager.PROPERTIES, devices=[]),
            self.assertRaises(ValueError),
        ):
            sources.catalog()
        base = sources.files("ntc_templates")
        stale = self.root / "templates"
        stale.mkdir()
        name = self.data["fixed"][0]["templates"][0]["name"]
        (stale / name).write_bytes((base / "templates" / name).read_bytes() + b"\n")
        original = sources.files
        with (
            patch.object(
                sources,
                "files",
                side_effect=lambda pkg: (
                    self.root if pkg == "ntc_templates" else original(pkg)
                ),
            ),
            self.assertRaises(ValueError),
        ):
            sources.catalog()

    def test_all_shipped_plan_selections_bound_before_render(self):
        paths = [
            *BASE.rglob("inventory.json"),
            *BASE.rglob("scope.json"),
            LAB / "discovery.csv",
        ]
        self.assertGreaterEqual(len(paths), 17)
        for path in paths:
            with self.subTest(relative=str(path.relative_to(BASE))):
                plan = source_plan.read_plan(path)
                source_plan.check(plan, self.records)
                self.assertTrue(plan["groups"])
                if plan["type"] != "inventory":
                    continue
                devices = read_inventory(path)
                self.assertEqual(plan["devices"], len(devices))
                for group in plan["groups"]:
                    for n in group["rows"]:
                        device = devices[n - 1]
                        preview = device.preview()
                        commands = list(preview["commands"].values())
                        if device.disable_paging:
                            commands.insert(0, PAGING[device.platform])
                        for tables in preview.get("after_identification", {}).values():
                            commands.extend(tables.values())
                        self.assertEqual(
                            [s["request"] for s in group["steps"]], commands
                        )
        self.assertEqual(len(source_plan.read_plan(CENTER)["groups"][0]["steps"]), 7)
        self.assertEqual(
            len(source_plan.read_plan(DASHBOARD)["groups"][0]["steps"]), 16
        )
        self.assertNotIn(HISTORY, json.dumps(source_plan.read_plan(MANAGER)))

    def test_different_values_share_the_same_parser_but_keep_distinct_gates(self):
        plan = source_plan.read_plan(ROUTES)
        steps = plan["groups"][0]["steps"]
        self.assertEqual(steps[2]["sources"], steps[4]["sources"])
        self.assertNotIn("BLUE", json.dumps(steps[4]))
        self.assertEqual(steps[4]["request"], command_for("cisco_ios", "routes.RED"))
        self.assertIn("bgp ≤ 40,000", steps[4]["conditions"])
        self.assertEqual(steps[1]["dataset"], "route_summary.BLUE")
        self.assertEqual(steps[3]["dataset"], "route_summary.RED")
        self.assertIn("Observed VRF AMBER", steps[5]["conditions"])
        self.assertEqual(steps[5]["sources"], steps[1]["sources"])
        for attr, wrong in (
            ("sources", []),
            ("request", steps[3]["request"]),
            ("sources", steps[3]["sources"]),
            ("sources", plan["groups"][1]["steps"][0]["sources"]),
            ("sources", ["none"]),
        ):
            broken = copy.deepcopy(plan)
            broken["groups"][0]["steps"][2][attr] = wrong
            with self.assertRaises(ValueError):
                source_plan.check(broken, self.records)

    def test_session_setup_and_transport_schedules_with_private_labels(self):
        path = self.root / "private-plan.json"
        raw = {
            "devices": [
                {
                    "name": "private-name-01",
                    "host": "192.0.2.23",
                    "platform": "cisco_ios",
                    "account": "private-account",
                    "datasets": ["version", "arp"],
                    "disable_paging": True,
                    "confirm_platform": True,
                },
                {
                    "name": "private-name-02",
                    "host": "192.0.2.24",
                    "platform": "cisco_nxos",
                    "transport": "nxapi",
                    "datasets": ["version", "arp"],
                },
                {
                    "name": "private-name-03",
                    "host": "192.0.2.25",
                    "platform": "cisco_nxos",
                    "transport": "nxapi",
                    "datasets": ["version", "arp"],
                },
            ]
        }
        path.write_text(json.dumps(raw), "utf8")
        plan = source_plan.read_plan(path)
        source_plan.check(plan, self.records)
        first, second = plan["groups"]
        self.assertEqual(first["steps"][0]["request"], PAGING["cisco_ios"])
        self.assertEqual(first["steps"][-1]["conditions"], ["Confirm cisco_ios"])
        self.assertEqual(second["adapter"], "transport/cisco_nxos/nxapi")
        self.assertEqual(second["rows"], [2, 3])
        self.assertNotIn("192.0.2.", json.dumps(plan))
        self.assertNotIn("private-", json.dumps(plan))
        second["adapter"] = "transport/arista_eos/eapi"
        with self.assertRaises(ValueError):
            source_plan.check(plan, self.records)

    def test_identification_is_one_request_with_multiple_sources(self):
        plan = source_plan.read_plan(AUTO)
        (group,) = plan["groups"]
        first, *rest = group["steps"]
        self.assertEqual(first["dataset"], "version")
        self.assertEqual(len(first["sources"]), 8)
        self.assertTrue(all(s["branch"] and s["dataset"] != "version" for s in rest))
        self.assertEqual(
            {s["branch"] for s in rest}, set(read_inventory(AUTO)[0].candidates)
        )
        rest[0]["branch"] = rest[-1]["branch"]
        with self.assertRaises(ValueError):
            source_plan.check(plan, self.records)

    def test_site_method_and_filtered_scope_are_bound(self):
        scope = self.root / "selected.json"
        selection = collection_scope.prepare(
            FLEET, json.loads((LAB / "filters.json").read_bytes())
        )
        collection_scope.save(selection, scope)
        site_jobs.prepare(self.root / "plan", [("East", "files", scope)])
        path = self.root / "plan" / "jobs" / "East.site.json"
        job = source_plan.read_plan(path)
        self.assertEqual(job["method"], "files")
        self.assertEqual(job["sha256"], site_jobs.read_job(path).digest)
        self.assertEqual(job["groups"], source_plan.read_plan(scope)["groups"])
        self.assertNotEqual(job["groups"], source_plan.read_plan(DEVICE)["groups"])
        edited = json.loads(scope.read_bytes())
        edited["sha256"] = "0" * 64
        scope.write_text(json.dumps(edited), "utf8")
        with self.assertRaises(ValueError):
            source_plan.read_plan(scope)

    def test_invalid_plan_and_unsupported_properties_never_create_output(self):
        config = self.root / "input.json"
        out = self.root / "out"
        invalid = [
            [],
            {},
            {"devices": []},
            {"devices": [], "devices2": "private-text"},
            {**json.loads(MANAGER.read_bytes()), "tables": [HISTORY]},
        ]
        valid = json.loads(ROUTES.read_bytes())
        valid["devices"][0]["datasets"].append("private-text")
        for document in [*invalid, valid]:
            config.write_text(json.dumps(document), "utf8")
            with self.assertRaisesRegex(ValueError, "check the inventory") as ctx:
                source_plan.read_plan(config)
            self.assertNotIn("private-text", str(ctx.exception))
        with self.assertRaises(ValueError):
            sources.build(out, config)
        self.assertFalse(out.exists())


class ReportVerification(Offline):
    def test_build_verify_reconstruct_all_bytes_and_reject_changed_content(self):
        first = self.root / "first"
        baseline = sources.build(first, ROUTES)
        second = self.root / "second"
        self.assertEqual(baseline, sources.build(second, ROUTES))
        self.assertEqual(
            baseline, sources.verify(first, ROUTES, expected=baseline["sha256"])
        )
        for f in first.iterdir():
            origin = f.read_bytes()
            self.assertEqual(origin, (second / f.name).read_bytes())
            changed = bytes([origin[0] ^ 1]) + origin[1:]
            f.write_bytes(changed)
            try:
                with self.assertRaises(ValueError):
                    sources.verify(first, ROUTES)
            finally:
                f.write_bytes(origin)
        with self.assertRaises(FileExistsError):
            sources.build(first)
        with self.assertRaises(ValueError):
            sources.verify(first)
        with self.assertRaises(ValueError):
            sources.verify(first, CENTER)
        with self.assertRaises(ValueError):
            sources.verify(first, ROUTES, expected="0" * 64)
        (first / "unexpected").write_bytes(b"")
        with self.assertRaises(ValueError):
            sources.verify(first, ROUTES)

    def test_inventory_identity_checked_and_values_not_copied(self):
        path = self.root / "local.json"
        data = json.loads(ROUTES.read_bytes())
        data["devices"][0].update(name="private-node", account="private-group")
        path.write_text(json.dumps(data), "utf8")
        out = self.root / "report"
        info = sources.build(out, path)
        for file in out.iterdir():
            raw = file.read_bytes()
            for text in (
                b"private-node",
                b"private-group",
                b"192.0.2.1",
                bytes(str(path), "utf8"),
            ):
                self.assertNotIn(text, raw)
        self.assertIn("routes.BLUE", (out / "report.html").read_text("utf8"))
        data["devices"][0]["host"] = "192.0.2.211"
        path.write_text(json.dumps(data), "utf8")
        with self.assertRaises(ValueError):
            sources.verify(out, path, expected=info["sha256"])

    def test_cli_receipts_properties_and_record_selection(self):
        out = self.root / "out"
        info = invoke("sources", "build", "--out", out, "--plan", DASHBOARD)
        self.assertEqual(
            info,
            invoke(
                "sources",
                "verify",
                out,
                "--plan",
                DASHBOARD,
                "--expected",
                info["sha256"],
            ),
        )
        self.assertIn(
            "digest", invoke("sources", "verify", out, "--expected", "a" * 64, status=1)
        )
        response = invoke("sources", "show", "cisco_nxos", "arp")
        self.assertEqual(response["ntc"], sources.catalog()["ntc"])
        self.assertEqual(list(response["entries"]), ["fixed/cisco_nxos/arp"])
        self.assertIn(
            "unknown source",
            invoke("sources", "show", "cisco_nxos", "not-a-key", status=1),
        )
        self.assertEqual(
            info["sha256"],
            hashlib.sha256((out / sources.RECEIPT).read_bytes()).hexdigest(),
        )
        self.assertNotIn("DEMO-HARBOR", (out / "sources.json").read_text("utf8"))
        self.assertNotIn("DEMO-ORG", (out / "sources.json").read_text("utf8"))

    def test_csv_binding_order_and_strict_inline_content_policy(self):
        material, stats = sources._bundle(None)
        self.assertIsNone(stats["plan_sha256"])
        self.assertEqual(
            set(material),
            {
                "source-receipt.json",
                "sources.sha256",
                "report.html",
                "fields.csv",
                "sources.json",
                "coverage.html",
                "coverage.csv",
            },
        )
        rows = list(
            csv.DictReader(io.StringIO(material["fields.csv"].decode("utf-8-sig")))
        )
        self.assertEqual(sum(r["section"] == "fixed" for r in rows), 2560)
        self.assertTrue(
            all(isinstance(json.loads(r["field_parts"]), list) for r in rows)
        )
        self.assertFalse(
            any(
                v.lstrip().startswith(("=", "-", "+", "@"))
                for r in rows
                for v in r.values()
            )
        )
        html = material["report.html"].decode()
        self.assertIn("default-src 'none'", html)
        self.assertIn("connect-src 'none'", html)
        self.assertNotRegex(html, r"unsafe-(?:inline|eval)|<script [^>]*src=")
        self.assertNotIn("{{", html)
        for text in re.findall(
            r"<(?:style|script)[^>]*>(.*?)</(?:style|script)>", html, re.DOTALL
        ):
            self.assertIn(sources._hash(text), html)
        injection = b'{"test":"</script><p>&"}'
        self.assertNotIn(injection, sources._html(injection))

    def test_worker_and_stop_do_not_need_credentials_or_a_socket(self):
        events = queue.Queue()
        stop = threading.Event()
        args = (desktop.SOURCES, str(ROUTES), str(self.root))
        desktop.worker(events, stop, request=args)
        self.assertEqual(events.get_nowait()[0], "checking_sources")
        status, (folder, info) = events.get_nowait()
        self.assertEqual(status, "sources_ready")
        self.assertEqual(info, sources.verify(folder, ROUTES))
        self.assertTrue(events.empty())
        stop.set()
        desktop.worker(events, stop, request=args)
        self.assertEqual(events.get_nowait(), ("error", "Stopped. No report opened."))
        self.assertEqual(list(self.root.iterdir()), [folder])


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class SourceWindow(Offline):
    def setUp(self):
        super().setUp()
        self.window = desktop.tk.Tk()
        self.window.attributes("-alpha", 0.0)
        self.window.geometry("940x600+0+0")
        self.window.update()
        self.addCleanup(gc.collect)
        self.addCleanup(self.window.destroy)
        self.app = desktop.Desktop(self.window)
        self.app.select(desktop.SOURCES)
        self.app.values["out"].set(str(self.root))
        self.window.update_idletasks()

    def test_pick_clear_and_report_button_are_independent_from_live(self):
        app = self.app
        self.assertEqual(
            [i for i, w in enumerate(app.fields) if w[0].grid_info()], [0, 4]
        )
        app.values["inventory"].set(str(DEVICE))
        with patch.object(
            desktop.filedialog, "askopenfilename", return_value=str(MANAGER)
        ):
            app.fields[0][2].invoke()
        self.assertEqual(app.values["source_plan"].get(), str(MANAGER))
        self.assertEqual(app.fields[0][2].cget("text"), "Clear plan")
        app.fields[0][2].invoke()
        self.assertFalse(app.values["source_plan"].get())
        self.assertEqual(app.values["inventory"].get(), str(DEVICE))
        with patch.object(app, "launch") as launch:
            app.start()
        self.assertEqual(
            launch.call_args.kwargs["request"], (desktop.SOURCES, "", str(self.root))
        )
        self.assertTrue(app.edit.instate(["disabled"]))
        app.finish("done")
        self.assertTrue(app.edit.instate(["!disabled"]))
        self.assertEqual(app.action.cget("text"), "Open source browser")

    def test_an_open_plan_is_offered_only_after_an_explicit_action(self):
        app = self.app
        for mode, key, path in (
            (desktop.LIVE, "inventory", ROUTES),
            (desktop.MERAKI_LIVE, "scope", DASHBOARD),
            (desktop.MANAGER, "manager_scope", MANAGER),
            (desktop.CATALYST, "catalyst_scope", CENTER),
        ):
            app.manager_kind.set(desktop.manager_desktop.FOLDER)
            app.catalyst_kind.set(desktop.catalyst_desktop.FILES)
            app.values[key].set(str(path))
            app.select(mode)
            app.select(desktop.SOURCES)
            self.assertFalse(app.values["source_plan"].get())
            self.assertTrue(app.use_selected.grid_info())
            app.use_selected.invoke()
            self.assertEqual(app.values["source_plan"].get(), str(path))
            self.assertFalse(app.use_selected.grid_info())
            app.fields[0][2].invoke()
            self.assertFalse(app.values["source_plan"].get())
        with patch.object(desktop, "edit_inventory", return_value=DEVICE):
            app.edit.invoke()
        self.assertEqual(app.mode, desktop.SOURCES)
        self.assertEqual(app.values["source_plan"].get(), str(DEVICE))
        self.assertEqual(app.values["inventory"].get(), str(ROUTES))

    def test_success_opens_only_the_local_html_and_reports_no_connections(self):
        app = self.app
        app.values["source_plan"].set(str(ROUTES))
        with patch.object(app, "launch") as launch:
            app.start()
        desktop.worker(app.events, app.stop, **launch.call_args.kwargs)
        (folder,) = self.root.iterdir()
        with patch.object(desktop.webbrowser, "open_new_tab", return_value=True) as op:
            app.poll()
        op.assert_called_once_with((folder / "report.html").as_uri())
        self.assertFalse(app.busy)
        self.assertIn("No connections", str(app.status.cget("text")))
        self.assertFalse(app.values["interrupted"].get())
