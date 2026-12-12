"""Raw boundaries, evidence combinations and on-disk verification for VLAN views."""

import copy
import gc
import queue
import shutil
import tempfile
import threading
import unittest
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch

from textfsm import clitable

from relaymap import desktop, switch_tables, switching
from relaymap.catalog import COMMANDS, DEFAULT_DATASETS, parse, template_files
from relaymap.editor import read_inventory
from relaymap.engine import Files, digest, encode, recover, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.switching import Switching, path, policy_vlan, port_key, trunk_membership
from relaymap.workspace import build_switching_demo
from tests.test_scheduling import cli

DEMO = Path(__file__).resolve().parents[1] / "examples" / "switching"
FILES = DEMO / "responses"
FLEET = read_inventory(DEMO / "inventory.json")
CORE, RELAY, ACCESS, NEXUS, CLOSET = [d.name for d in FLEET]
IOS, NX, SG = "cisco_ios", "cisco_nxos", "cisco_s300"


def raw(device, table):
    return (FILES / device / (table + ".txt")).read_bytes()


def device(data, name):
    return next(d for d in data["devices"] if d["name"] == name)


def result(data, name, table):
    return next(r for r in device(data, name)["results"] if r["dataset"] == table)


def edge(data, a=CORE, b=RELAY):
    return next(r for r in data["links"] if (r["source"], r["target"]) == (a, b))


def endpoint(view, name, port="Gi1/0/1"):
    return next(r for r in view["ports"] if (r["device"], r["port"]) == (name, port))


class SwitchingInputs(unittest.TestCase):
    def test_inventory_defaults_do_not_widen(self):
        self.assertEqual(sum(map(len, switch_tables.COMMANDS.values())), 4)
        index = clitable.CliTable(
            "index", str(files("ntc_templates") / "templates")
        ).index
        for profile, selection in switch_tables.COMMANDS.items():
            for key, literal in selection.items():
                query = {"Platform": profile, "Command": literal}
                match = index.GetRowMatch(query)
                self.assertTrue(match)
                for field, value in query.items():
                    self.assertIsNotNone(index.compiled[match][field].fullmatch(value))
                self.assertEqual(
                    list(template_files(profile, key)), [index.index[match]["Template"]]
                )
                self.assertEqual(COMMANDS[profile][key], literal)
                self.assertNotIn(key, DEFAULT_DATASETS[profile])
        data = read_json(DEMO / "inventory.json")
        for name, key in ((CLOSET, "stp_roots"), (NEXUS, "stp")):
            user = copy.deepcopy(data)
            next(d for d in user["devices"] if d["name"] == name)["datasets"].append(
                key
            )
            with self.assertRaises(ValueError):
                inventory(user)

    def test_vlan_policy_and_abbreviations(self):
        for raw_value, want in ((1, "1"), ("0010", "10"), ("4094", "4094")):
            self.assertEqual(policy_vlan(raw_value), want)
        for bad in [
            True,
            False,
            None,
            1.2,
            0,
            4095,
            -1,
            [],
            {},
            "0",
            "00001",
            "1 2",
            "0000",
            " 1",
            "+1",
            "1\n",
            "0x1",
            "\u0661",
        ]:
            with self.assertRaises(ValueError, msg=repr(bad)):
                policy_vlan(bad)
        self.assertEqual(port_key(IOS, "GigabitEthernet3/0/13"), "Gi3/0/13")
        self.assertEqual(port_key(NX, "Ethernet1/12"), "Eth1/12")
        self.assertNotEqual(port_key(IOS, "Gi1/1"), port_key(IOS, "Gi1/0/1"))
        self.assertNotEqual(port_key(NX, "Ethernet1/1.1"), "Eth1/1")
        self.assertNotEqual(port_key(SG, "gi1"), port_key(IOS, "Gi1/0/1"))

    def test_ranges_never_authorize_a_partial_or_invalid_list(self):
        for value in ("ALL", ["ALL"], "1-4094", ["1", "9-10"], "10"):
            self.assertEqual(trunk_membership(value, "10"), "allowed")
        for value in ("1-9", ["11-20"], "1,2-9,11-4094"):
            self.assertEqual(trunk_membership(value, "10"), "not_allowed")
        self.assertEqual(trunk_membership(["NONE"], "10"), "no_vlans_allowed")
        for bad in (
            None,
            [],
            ",",
            "",
            ["ALL", "10"],
            [10],
            ["10", ""],
            "10,3-1",
            "10,12-4095",
            "10,0",
            ["10", "p"],
            "10,9-10-11",
            "1-40940",
            "3-",
            "10,",
            "10,20 30",
        ):
            self.assertEqual(trunk_membership(bad, 10), "unknown", repr(bad))

    def test_ios_port_duplicates_and_silently_truncated_values(self):
        body = raw(CORE, "switchports")
        self.assertEqual(len(parse(IOS, "switchports", body)), 2)
        for malformed in (
            body.replace(b"Native Mode VLAN: 1", b"Native Mode VLAN: 10x", 1),
            body.replace(b"Voice VLAN: none", b"Voice VLAN: none\nVoice VLAN: 10", 1),
            body.replace(
                b"Operational Mode: trunk",
                b"Operational Mode: down\nOperational Mode: trunk",
                1,
            ),
            body.replace(b"Enabled: 1,10,20", b"Enabled: 1,10,20,", 1),
            body.replace(
                b"Enabled: 1,10,20",
                b"Enabled: " + b",".join(str(i).encode() for i in range(1, 31)),
                1,
            ),
        ):
            with self.assertRaises(ValueError):
                parse(IOS, "switchports", malformed)

    def test_isolate_member_lists_and_reject_unbound_classification(self):
        one = raw(CLOSET, "switchports")
        two = (
            one.replace(b"gi1", b"gi2")
            .replace(b"10 ", b"20 ")
            .replace(b"Design", b"Research")
        )
        rows = parse(SG, "switchports", one + b"\n" + two)
        self.assertEqual(
            [(r["interface"], r["vlan_id"]) for r in rows],
            [("gi1", ["1", "10"]), ("gi2", ["1", "20"])],
        )
        self.assertEqual([r["egress_rule"] for r in rows], [["Untagged", "Tagged"]] * 2)
        for bad in (
            one + b"1 10\n",
            one.replace(b"Mac based", b"Mac   based") + b" 1 10\n",
            one.split(b"Forbidden VLANS:")[0],
            one.replace(b"10 ", b"4095 "),
            one + b"---?\n",
        ):
            with self.assertRaises(ValueError):
                parse(SG, "switchports", bad)

    def test_root_table_keeps_every_native_row_and_port(self):
        for name, profile in [(CORE, IOS), (NEXUS, NX)]:
            body = raw(name, "stp_roots")
            rows = parse(profile, "stp_roots", body)
            self.assertEqual([r["vlan_id"] for r in rows], ["VLAN0010", "VLAN0020"])
            for invalid in [
                body + body,
                body + b"VLAN0021\n",
                body.replace(b"VLAN0010", b"VLAN4095"),
                body.replace(b"00ff", b"xxyy", 1),
                body.replace(b"32778", b"x", 1),
            ]:
                with self.assertRaises(ValueError):
                    parse(profile, "stp_roots", invalid)
        self.assertEqual(
            parse(IOS, "stp_roots", raw(CORE, "stp_roots"))[0]["root_port"], ""
        )

    def test_tree_rows_and_sections_must_agree(self):
        b = raw(CORE, "stp")
        rows = parse(IOS, "stp", b)
        result = switch_tables.tree_headers(b.replace(b"\n", b"\r\r\n"), rows)
        self.assertEqual(result["state"], "matched")
        self.assertEqual([item["vlan"] for item in result["observed"]], ["10", "20"])
        for invalid in [
            b + b,
            b + b"Gi1/0/3\n",
            b.replace(b"VLAN0020", b"VLAN0010"),
            b.replace(b"128.1", b"128-1", 1),
            b.replace(b"32778", b"#"),
            b.replace(b"VLAN0020", b"VLAN0020 partial"),
            b.replace(b"Root ID", b"?", 1),
        ]:
            self.assertEqual(
                switch_tables.tree_headers(invalid, rows),
                {"state": "unconfirmed_layout", "observed": []},
            )


class SwitchingEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.folder = cls.base / "reference"
        cls.enterClassContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        cls.sample = build_switching_demo(cls.folder)
        cls.sha = digest(encode(cls.sample))

    def setUp(self):
        self.data = copy.deepcopy(self.sample)

    def test_complete_demonstration_and_every_exposed_coordinate(self):
        data = verify(self.folder, expected=self.sha)
        model = Switching(data)
        self.assertEqual([d["depth"] for d in data["devices"]], [0, 1, 1, 2, 2])
        self.assertEqual(len(model.coverage), 27)
        self.assertEqual(sum(r["count"] for r in model.coverage), 66)
        self.assertTrue(all(r["status"] == "ok" for r in model.coverage))
        self.assertEqual(len(data["links"]), 10)
        first = model.view(10, CORE, ACCESS)
        self.assertEqual(
            first["counts"], {"supported": 2, "blocked": 1, "conflict": 1, "unknown": 1}
        )
        self.assertEqual(first["path"]["devices"], [CORE, RELAY, ACCESS])
        self.assertEqual(first["path"]["links"], [1, 3])
        self.assertEqual(model.view("0020", ACCESS, CORE)["path"]["links"], [2])
        self.assertIn("stp_blocked", edge(first, CORE, ACCESS)["reasons"])
        self.assertIn("native_mismatch", edge(first, RELAY, NEXUS)["reasons"])
        self.assertEqual(edge(first, RELAY, NEXUS)["reasons"][0], "native_mismatch")
        self.assertEqual(
            endpoint(first, NEXUS, "Eth1/1")["labels"], ["Eth1/1", "Ethernet1/1"]
        )
        self.assertEqual(endpoint(first, CLOSET, "gi1")["egress"], "Tagged")
        self.assertEqual(edge(first, ACCESS, CLOSET)["assessment"], "unknown")
        for view in model.preview()["pages"]:
            for record in view["ports"] + view["links"]:
                for ref in record["evidence"]:
                    origin = result(data, ref["device"], ref["dataset"])
                    self.assertEqual(origin["sha256"], ref["sha256"])
                    self.assertGreaterEqual(ref["row"], 1)
                    self.assertLessEqual(ref["row"], len(origin["rows"]))
        self.assertEqual(encode(self.sample), encode(data))

    def test_all_pairs_and_no_unsubstantiated_shortcuts(self):
        model = Switching(self.data)
        for vlan in (1, 10, 20, 4094):
            for start in model.profiles:
                for end in model.profiles:
                    if start == end:
                        with self.assertRaises(ValueError):
                            model.view(vlan, start, end)
                        continue
                    item = model.view(vlan, start, end)
                    route = item["path"]
                    yes = {start, end}.issubset({CORE, RELAY, ACCESS}) and vlan in (
                        10,
                        20,
                    )
                    self.assertEqual(route["status"] == "supported_chain", yes)
                    if not yes:
                        self.assertEqual((route["devices"], route["links"]), ([], []))
                        continue
                    self.assertEqual(
                        (route["devices"][0], route["devices"][-1]), (start, end)
                    )
                    self.assertEqual(
                        route["links"],
                        model.view(vlan, end, start)["path"]["links"][::-1],
                    )
                    for i, n in enumerate(route["links"]):
                        link = item["links"][n - 1]
                        self.assertEqual(link["assessment"], "supported")
                        self.assertEqual(
                            set(route["devices"][i : i + 2]),
                            {link["source"], link["target"]},
                        )
        with self.assertRaises(ValueError):
            model.view(10, CORE, None)
        with self.assertRaises(ValueError):
            model.view(10, CORE, "missing")

    def test_each_removed_or_duplicate_endpoint_observation_closes_the_chain(self):
        for name in (CORE, RELAY):
            for key in ("switchports", "ports", "vlans", "stp", "stp_roots"):
                for mode in ("duplicate", "failed", "not_requested"):
                    data = copy.deepcopy(self.sample)
                    item = result(data, name, key)
                    if mode == "duplicate":
                        item["rows"] *= 2
                    elif mode == "failed":
                        item.update(status="failed", rows=[], error="incomplete_output")
                    else:
                        device(data, name)["results"].remove(item)
                    view = Switching(data).view(10, CORE, ACCESS)
                    with self.subTest(device=name, key=key, change=mode):
                        self.assertNotEqual(edge(view)["assessment"], "supported")
                        self.assertEqual(
                            view["path"]["status"], "insufficient_evidence"
                        )

    def test_contradictions_are_local_and_never_open_a_disputed_link(self):
        trials = [
            ("switchports", "native_vlan", "20", "native_mismatch"),
            ("switchports", "mode", "static access", "mode_conflict"),
            (
                "switchports",
                "mode",
                "trunk (member of bundle Po1)",
                "operational_mode_unconfirmed",
            ),
            ("switchports", "mode", "", "operational_mode_unconfirmed"),
            ("switchports", "native_vlan", "0", "native_unknown"),
            ("switchports", "trunking_vlans", ["1", "20"], "not_allowed"),
            ("switchports", "trunking_vlans", ["10", "22-20"], "membership_unknown"),
            ("switchports", "switchport", "Disabled", "disabled_switchport"),
            ("ports", "status", "notconnect", "down"),
            ("ports", "vlan_id", "1", "mode_conflict"),
            ("ports", "vlan_id", "", "port_mode_unconfirmed"),
            ("stp", "role", "Altn", "role_disagreement"),
            ("stp", "status", "LRN", "stp_not_forwarding"),
            ("stp_roots", "priority", "32788", "tree_header_disagreement"),
            ("stp_roots", "root_id", "0200.00ff.0003", "root_disagreement"),
            ("stp_roots", "root_port", "Gi1/0/3", "root_port_disagreement"),
            ("stp_roots", "root_cost", "8", "cost_disagreement"),
        ]
        for table, key, value, reason in trials:
            data = copy.deepcopy(self.sample)
            result(data, RELAY, table)["rows"][0][key] = value
            record = Switching(data).view(10, CORE, ACCESS)
            with self.subTest(key=key, value=value):
                self.assertIn(reason, edge(record)["reasons"])
                self.assertEqual(record["path"]["status"], "insufficient_evidence")

    def test_access_voice_and_forbidden_membership_are_separate(self):
        for name in (CORE, RELAY):
            result(self.data, name, "switchports")["rows"][0].update(
                mode="static access", access_vlan="10", voice_vlan="20"
            )
            result(self.data, name, "ports")["rows"][0]["vlan_id"] = "10"
        for vlan, kind, expected in (
            (10, "access", "supported"),
            (20, "voice", "unknown"),
            (1, "different_access_vlan", "blocked"),
        ):
            page = Switching(self.data).view(vlan)
            self.assertEqual(endpoint(page, CORE)["membership"], kind)
            self.assertEqual(edge(page)["assessment"], expected)
        row = result(self.data, CLOSET, "switchports")["rows"][0]
        row["forbidden_vlan"] = ["10", "20"]
        model = Switching(self.data)
        self.assertIn(
            "conflicting_membership", endpoint(model.view(10), CLOSET, "gi1")["reasons"]
        )
        self.assertEqual(
            endpoint(model.view(20), CLOSET, "gi1")["membership"], "forbidden"
        )

    def test_no_assumptions_from_other_stp_sections(self):
        for action in ("missing", "mismatch"):
            data = copy.deepcopy(self.sample)
            if action == "missing":
                del data["tree_headers"][RELAY]
            else:
                data["tree_headers"][RELAY]["observed"][0]["address"] = "0200.00ff.0003"
            view = Switching(data).view(10, CORE, ACCESS)
            self.assertEqual(view["path"]["status"], "insufficient_evidence")
            self.assertIn(
                "tree_header_"
                + ("unconfirmed" if action == "missing" else "disagreement"),
                edge(view)["reasons"],
            )
            self.assertEqual(
                Switching(data).view(20, CORE, ACCESS)["path"]["links"], [2]
            )

    def test_unresolved_and_shared_links_remain_visible(self):
        base = self.data
        reverse = edge(base, RELAY, CORE)
        base["links"].remove(reverse)
        page = Switching(base).view(10, CORE, ACCESS)
        self.assertIn("one_sided", edge(page)["reasons"])
        self.assertFalse(page["path"]["links"])
        base["links"].append(reverse)
        extra = {**reverse, "target": None, "neighbor": "unplaced", "match": "conflict"}
        base["links"].append(extra)
        page = Switching(base).view(10, CORE, ACCESS)
        self.assertEqual(edge(page)["assessment"], "conflict")
        self.assertIn("shared_endpoint", edge(page)["reasons"])
        self.assertIn("neighbor_conflict", page["links"][-1]["reasons"])
        self.assertFalse(page["path"]["links"])

    def test_bounded_views_preserve_complete_command_queries(self):
        s = Switching(self.data)
        self.assertEqual(s.preview()["known"], 3)
        with patch.object(switching, "MAX_VIEWS", 1):
            view = s.preview()
            self.assertEqual((len(view["pages"]), view["omitted"]), (1, 2))
            self.assertEqual(view["pages"][0]["vlan"], "10")
        with patch.object(switching, "MAX_EMBEDDED", 2):
            view = s.preview()
            self.assertEqual((view["pages"], view["omitted"]), ([], 3))
            self.assertEqual(s.view(20, CORE, ACCESS)["path"]["links"], [2])

    def test_chain_ties_use_inventory_name_and_source_row_order(self):
        rows = [
            {"source": x, "target": y, "assessment": "supported"}
            for x, y in (("a", "d"), ("a", "b"), ("b", "c"), ("d", "c"), ("b", "c"))
        ]
        self.assertEqual(path(rows, "a", "c")["links"], [2, 3])
        rows[2]["assessment"] = "earlier"
        self.assertEqual(path(rows, "a", "c")["links"], [2, 5])
        rows[-1]["assessment"] = "conflict"
        self.assertEqual(path(rows, "a", "c")["links"], [1, 4])

    def test_cli_exit_codes_expected_hash_and_filtered_views(self):
        command = ("switching", self.folder, "--vlan", "0010", "--expected", self.sha)
        for table, size in (
            ("links", 5),
            ("roots", 4),
            ("ports", 10),
            ("coverage", 27),
        ):
            rc, info = cli(*command, "--table", table)
            self.assertEqual(rc, 2)
            self.assertEqual(len(info[table]), size)
            self.assertEqual(
                set(info) & {"links", "ports", "roots", "coverage"}, {table}
            )
        rc, info = cli(*command, "--source", CORE, "--target", ACCESS)
        self.assertEqual(rc, 0)
        self.assertEqual(info["path"]["devices"], [CORE, RELAY, ACCESS])
        rc, info = cli(*command, "--source", CORE, "--target", CLOSET)
        self.assertEqual((rc, info["path"]["status"]), (2, "insufficient_evidence"))
        self.assertEqual(cli(*command, "--source", CORE), (1, None))
        self.assertEqual(
            cli("switching", self.folder, "--vlan", "10", "--expected", "0" * 64),
            (1, None),
        )
        self.assertEqual(cli("switching", self.folder, "--vlan", "4095"), (1, None))

    def test_different_transactions_cannot_jointly_prove_a_chain(self):
        refreshed = self.base / "refresh"
        child = run(
            FLEET,
            Files(FILES),
            refreshed,
            refresh=self.folder,
            selected=(CORE,),
            expected=self.sha,
        )
        self.assertEqual(child, verify(refreshed))
        view = Switching(child).view(10, CORE, ACCESS)
        self.assertEqual(view["counts"], {"earlier": 5})
        self.assertEqual(view["path"]["devices"], [])
        data = copy.deepcopy(self.sample)
        data["continuation"] = {"retained": {"1": self.sha}}
        self.assertEqual(Switching(data).view(10, CORE, ACCESS)["path"]["devices"], [])
        self.assertEqual(
            Switching(data).view(20, CORE, ACCESS)["path"]["devices"], [CORE, ACCESS]
        )

    def test_recover_then_continue_uses_original_evidence(self):
        class Cut(Files):
            def collect(self, device, limit, stop):
                if device.name == ACCESS:
                    raise InterruptedError
                yield from super().collect(device, limit, stop)

        failed = self.base / "cut"
        with self.assertRaises(InterruptedError):
            run(FLEET, Cut(FILES), failed, workers=1)
        interim = self.base / "recovered"
        saved = recover(failed, interim)
        self.assertEqual(verify(interim), saved)
        self.assertIn(CORE, saved["tree_headers"])
        self.assertFalse(Switching(saved).view(10, CORE, ACCESS)["path"]["links"])
        following = self.base / "following"
        current = run(
            FLEET,
            Files(FILES),
            following,
            resume=interim,
            expected=digest(encode(saved)),
        )
        self.assertEqual(current, verify(following))
        self.assertIn(CORE, Switching(current).view(10)["earlier"])
        self.assertFalse(Switching(current).view(10, CORE, ACCESS)["path"]["links"])

    def test_recomputed_snapshot_hash_cannot_hide_header_substitution(self):
        fake = self.base / "fake"
        shutil.copytree(self.folder, fake)
        self.data["tree_headers"][CORE]["observed"][0]["address"] = "0200.00ff.0003"
        altered = encode(self.data)
        (fake / "snapshot.json").write_bytes(altered)
        (fake / "snapshot.sha256").write_text(digest(altered) + "\n", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "replay differs"):
            verify(fake, check_report=False)
        self.assertEqual(cli("switching", fake, "--vlan", 10), (1, None))
        source = self.base / "changed"
        shutil.copytree(self.folder, source)
        (source / "raw" / "0-stp.bin").write_bytes(raw(ACCESS, "stp"))
        with self.assertRaises(ValueError):
            verify(source)

    def test_earlier_recording_cannot_enable_new_selections(self):
        source = self.base / "old"
        shutil.copytree(self.folder, source)
        plan = read_json(source / "plan.json")
        plan["versions"]["relaymap"] = "0.12.0"
        (source / "plan.json").write_bytes(encode(plan))
        with self.assertRaisesRegex(ValueError, "switching tables"):
            verify(source)

    def test_cli_demo_and_desktop_worker_are_offline(self):
        code, summary = cli("switching-demo", "--out", self.base / "example")
        self.assertEqual((code, summary["parsed"], summary["rows"]), (0, 27, 66))
        events = queue.Queue()
        desktop.worker(
            events,
            threading.Event(),
            request=(desktop.SWITCHING_DEMO, True, "", self.base),
        )
        name, (folder, parsed, requested) = list(events.queue)[-1]
        self.assertEqual((name, parsed, requested), ("verified", 27, 27))
        self.assertEqual(
            Switching(verify(folder)).view(10, CORE, ACCESS)["path"]["links"], [1, 3]
        )


@unittest.skipIf(desktop.tk is None, "optional Tk")
class SwitchingDesktop(unittest.TestCase):
    def test_switching_is_mutually_exclusive_and_hidden_in_collection(self):
        self.addCleanup(gc.collect)
        try:
            root = desktop.tk.Tk()
        except desktop.tk.TclError:
            self.skipTest("no Tk display")
        root.withdraw()
        self.addCleanup(root.destroy)
        app = desktop.Desktop(root)
        app.values["out"].set(self.enterContext(tempfile.TemporaryDirectory()))
        app.wireless_toggle.invoke()
        app.switching_toggle.invoke()
        self.assertTrue(app.switching_example.get())
        self.assertFalse(app.wireless_example.get())
        app.profile_toggle.invoke()
        self.assertFalse(app.switching_example.get())
        app.switching_toggle.invoke()
        self.assertFalse(app.profile_example.get())
        with patch.object(app, "launch") as launch:
            app.start()
            self.assertEqual(
                launch.call_args.kwargs["request"][0], desktop.SWITCHING_DEMO
            )
        app.finish("Test")
        self.assertEqual(app.action.cget("text"), "Run VLAN demo")
        app.select(desktop.LIVE)
        self.assertFalse(app.switching_toggle.grid_info())


if __name__ == "__main__":
    unittest.main()
