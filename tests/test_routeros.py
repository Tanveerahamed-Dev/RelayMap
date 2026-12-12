"""Profile and integration tests with simulated RouterOS observations."""

import copy
import gc
import io
import json
import queue
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop, routeros
from relaymap import routeros_tables as ros
from relaymap.catalog import COMMANDS, parse
from relaymap.cli import main
from relaymap.discovery import Eligibility
from relaymap.editor import read_inventory
from relaymap.endpoint import locate
from relaymap.engine import Files, _validate_plan, recover, run, verify
from relaymap.facts import inventory_facts
from relaymap.inventory import DETECTABLE, VERSION_PROFILES, Device, inventory
from relaymap.reference import compare
from relaymap.reference_input import inventory_bytes
from relaymap.topology import circuits, links
from relaymap.transport import SSHSession, TransportError, _matches_prompt
from relaymap.workspace import build_routeros_demo, build_workspace
from tests.test_transport import LOCAL, LocalShell

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "routeros"
INPUT = EXAMPLE / "responses"
FLEET = read_inventory(EXAMPLE / "inventory.json")
A, B, C, OTHER = [d.name for d in FLEET]
PROMPT = b"[operator@simulation] > "
PROFILE = ros.PROFILE


def raw(key):
    return (INPUT / A / f"{key}.txt").read_bytes()


def table(key):
    return parse(PROFILE, key, raw(key))


def entry(device, key):
    return next(r for r in device["results"] if r["dataset"] == key)


class RouterInputs(unittest.TestCase):
    def test_registration_requires_approved_profile_and_no_paging_setup(self):
        self.assertNotIn(PROFILE, DETECTABLE)
        self.assertNotIn(PROFILE, VERSION_PROFILES)
        self.assertEqual(set(ros.COMMANDS), set(ros.TEMPLATES))
        self.assertEqual(len(ros.COMMANDS), 15)
        data = {"name": "lab", "host": "192.0.2.1", "platform": PROFILE}
        self.assertEqual(inventory({"devices": [data]})[0].datasets, ros.DEFAULTS)
        for fields in (
            {"disable_paging": True},
            {"confirm_platform": True},
            {"transport": "nxapi"},
            {"datasets": ["version"]},
            {"datasets": ["routes"]},
            {"datasets": ["lldp"]},
            {"datasets": [ros.COMMANDS["interfaces"]]},
        ):
            with self.assertRaises(ValueError):
                inventory({"devices": [{**data, **fields}]})

    def test_exact_template_signatures_and_row_coverage(self):
        for key in COMMANDS[PROFILE]:
            with self.subTest(key=key):
                data = raw(key)
                self.assertTrue(table(key))
                with self.assertRaises(ValueError):
                    parse(PROFILE, key, data + b"\x1b")
                for other in COMMANDS[PROFILE].keys() - {key}:
                    with self.assertRaises(ValueError):
                        parse(PROFILE, other, data)
        for key in (
            "hostname",
            "system",
            "inventory",
            "clock",
            "interfaces",
            "ethernet",
            "arp",
            "route_entries",
            "ip_neighbors",
        ):
            with self.subTest(repeated=key), self.assertRaises(ValueError):
                parse(PROFILE, key, raw(key) * 2)
        with self.assertRaises(ValueError):
            parse(PROFILE, "interfaces", raw("interfaces") + b"6 malformed record\n")

    def test_mask_and_mac_checks_do_not_repair_invalid_network_evidence(self):
        for key, old, new in [
            ("ip_interfaces", b"/30", b"/45"),
            ("vlans", b"vlan-id=20", b"vlan-id=4095"),
            ("route_entries", b"203.0.113.0/24", b"203.0.113.1/24"),
            ("mac", b"02:00:00:00:20:55", b"GG:00:00:00:20:55"),
            ("ip_neighbors", b"192.0.2.2 ", b"299.0.2.2 "),
        ]:
            body = raw(key)
            self.assertIn(old, body)
            with self.subTest(key=key), self.assertRaises(ValueError):
                parse(PROFILE, key, body.replace(old, new))

    def test_duplicate_number_unrecognized_partial_and_no_header_are_refused(self):
        body = raw("interfaces")
        self.assertEqual(len(table("interfaces")), 5)
        for item in (
            body.replace(b" 1 R", b" 0 R"),
            body.replace(b" 1 R", b" 12345678 R"),
            b"\n".join(body.splitlines()[1:]),
            body.replace(b'name="ether4"', b'name="unfinished'),
        ):
            self.assertNotEqual(item, body)
            with self.assertRaises(ValueError):
                parse(PROFILE, "interfaces", item)

    def test_discovery_distinct_addresses_conflicts_and_weak_arp(self):
        first = table("ip_neighbors")[0]
        self.assertEqual(ros.neighbor_address(first), ("192.0.2.2", "ipv4_address"))
        self.assertEqual(
            ros.neighbor_address({**first, "ipv6_address": "fe80::4"}),
            ("192.0.2.2", "ipv4_address"),
        )
        for change in (
            {"ip_address": "192.0.2.3"},
            {"ipv6_address": "2001:db8::15"},
            {"ip_address": "", "ipv4_address": ""},
        ):
            self.assertEqual(ros.neighbor_address({**first, **change}), (None, None))
        record = table("arp")[0]
        self.assertTrue(ros.usable_arp(record))
        for edit in (
            {"flags": "X"},
            {"flags": "I"},
            {"flags": "P"},
            {"flags": "D", "status": "failed"},
            {"mac_address": "00:00:00:00:00:00"},
            {"mac_address": "01:00:00:00:00:00"},
        ):
            self.assertFalse(ros.usable_arp({**record, **edit}))
        self.assertFalse(ros.usable_arp(table("ipv6_neighbors")[0]))
        self.assertFalse(ros.remote_mac(table("mac")[2]))

    def test_only_plain_root_prompt_and_exact_original_prompt(self):
        self.assertTrue(_matches_prompt(PROMPT.rstrip(), None, PROFILE))
        self.assertFalse(_matches_prompt(PROMPT.rstrip(), None, "cisco_ios"))
        for prompt in (
            b"switch#",
            b"[operator@simulation] /interface>",
            b"<?>",
            b"\x1b[0m[operator@simulation] >",
        ):
            self.assertFalse(_matches_prompt(prompt, None, PROFILE))
        self.assertFalse(
            _matches_prompt(b"[operator@replacement] >", PROMPT.rstrip(), PROFILE)
        )


class RouterCollection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.folder = Path(temp.name) / "run"
        with patch("socket.socket", side_effect=AssertionError("offline")):
            cls.snap = build_routeros_demo(cls.folder)

    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data = copy.deepcopy(self.snap)
        self.device = self.data["devices"][0]

    def test_demo_replay_discovery_and_interface_addresses(self):
        self.assertEqual(self.data, verify(self.folder))
        self.assertEqual([r["depth"] for r in self.data["devices"]], [0, 1, 1, None])
        self.assertEqual(self.data["discovery"][1]["evidence"][0]["via"], ros.VIA)
        self.assertEqual(self.data["discovery"][2]["evidence"][0]["via"], "arp")
        self.assertEqual(self.data["discovery"][3]["reason"], "not_observed")
        self.assertFalse(list((self.folder / "raw").glob("3-*")))
        self.assertEqual(
            sum(len(r["rows"]) for d in self.data["devices"] for r in d["results"]), 50
        )
        self.assertEqual({r["protocol"] for r in self.data["links"]}, {"IP_NEIGHBORS"})
        self.assertEqual(len(self.data["links"]), 3)
        self.assertEqual(sum(r["both_ends"] for r in circuits(self.data["links"])), 1)
        facts = inventory_facts(self.data)
        self.assertEqual(facts["devices"][0]["reported_names"], [A])
        self.assertEqual(facts["devices"][0]["serials"], ["SIMRB0000001"])
        self.assertEqual(facts["devices"][0]["models"], ["RouterBOARD 750UP r2"])
        self.assertEqual(facts["devices"][0]["software"], ["6.48.6 (long-term)"])
        self.assertEqual(
            {(r["address"], r["prefix_length"]) for r in facts["addresses"]},
            {("192.0.2.1", 30), ("192.0.2.2", 30), ("198.51.100.1", 24)},
        )
        self.assertEqual(facts["peers"][0]["peer"], "192.0.2.2")

    def test_disabled_and_invalid_assignments_do_not_become_address_owners(self):
        rows = entry(self.device, "ip_interfaces")["rows"]
        for flags in ("X", "I", "XI"):
            rows[0]["flags"] = flags
            self.assertNotIn(
                "192.0.2.1",
                {r["address"] for r in inventory_facts(self.data)["addresses"]},
            )

    def test_names_and_ambiguous_reported_addresses_cannot_trigger_sessions(self):
        policy = Eligibility(FLEET)
        first = entry(self.device, "ip_neighbors")["rows"][0]
        self.assertEqual(policy.accepted(self.device), {FLEET[1].host, FLEET[2].host})
        first["identity"] = OTHER
        self.assertEqual(policy.accepted(self.device), {FLEET[2].host})
        self.assertEqual(links(self.data["devices"])[0]["match"], "conflict")
        first["identity"] = B
        first["ipv4_address"] = "192.0.2.99"
        self.assertEqual(policy.accepted(self.device), {FLEET[2].host})
        self.assertEqual(links(self.data["devices"])[0]["match"], "unresolved")
        entry(self.device, "arp")["rows"][0]["flags"] = "X"
        self.assertEqual(policy.accepted(self.device), set())
        first["ipv4_address"] = "192.0.2.2"
        ordinary = Eligibility([FLEET[0], replace(FLEET[1], via=())])
        self.assertFalse(ordinary.accepted(self.device))

    def test_bridge_candidate_selection_is_local_and_non_unique_rows_survive(self):
        report = routeros.observations(self.data)
        candidate = report["bridge_candidates"][0]
        self.assertEqual(candidate["status"], "one_candidate")
        self.assertEqual(candidate["hosts"][0]["interface"], "ether2")
        self.assertEqual(
            candidate["hosts"][0]["sha256"], entry(self.device, "mac")["sha256"]
        )
        endpoint = locate(self.data, "198.51.100.55")
        self.assertEqual(endpoint["mac"][0]["ports"], ["ether2"])
        self.assertEqual(endpoint["mac"][0]["on_interface"], "ether2")
        self.assertEqual(endpoint["mac"][0]["bridge_domain"], "bridge-lan")
        self.assertFalse(locate(self.data, "02:00:00:00:01:03")["mac"])
        rows = entry(self.device, "mac")["rows"]
        rows.extend([copy.deepcopy(rows[0]) for _ in range(11)])
        second = routeros.observations(self.data)["bridge_candidates"][0]
        self.assertEqual(
            (second["status"], second["total"], len(second["hosts"])),
            ("several_hosts", 12, 8),
        )
        entry(self.device, "arp")["rows"][0]["flags"] = "I"
        self.assertFalse(locate(self.data, "198.51.100.55")["mac"])
        self.assertEqual(
            routeros.observations(self.data)["bridge_candidates"][0]["status"],
            "unconfirmed_arp",
        )

    def test_contexts_are_independent_and_route_rows_have_provenance(self):
        target = "203.0.113.140"
        review = routeros.lookup(self.data, A, target)
        self.assertEqual(review["reason"], "select_route_context")
        self.assertEqual([item["row"] for item in review["contexts"]], [1, 3, 4])
        for pos, net, drop in (
            (1, "0.0.0.0/0", False),
            (3, "203.0.113.0/24", False),
            (4, "203.0.113.128/25", True),
            (5, "203.0.113.128/25", True),
        ):
            (match,) = routeros.lookup(self.data, A, target, pos)["matches"]
            self.assertEqual((match["prefix"], match["blackhole"]), (net, drop))
            self.assertEqual(
                match["sha256"], entry(self.device, "route_entries")["sha256"]
            )
        self.assertEqual(
            routeros.lookup(self.data, A, target, 99)["reason"], "context_row_not_found"
        )
        self.assertEqual(
            routeros.lookup(self.data, B, target)["reason"], "route_entries_unavailable"
        )
        self.assertEqual(
            routeros.lookup(self.data, A, "198.51.100.5", 3)["reason"],
            "no_active_prefix_match",
        )
        for device, addr, row in [
            ("no-such", target, None),
            (A, "host.example", 3),
            (A, target, 0),
            (A, target, True),
        ]:
            with self.assertRaises(ValueError):
                routeros.lookup(self.data, device, addr, row)

    def test_same_mark_does_not_merge_tables_or_inactive_and_equal_prefixes(self):
        rows = entry(self.device, "route_entries")["rows"]
        rows.append(dict(rows[2], gateway="192.0.2.9"))
        rows.append(dict(rows[2], routing_table="BLUE", gateway="192.0.2.8"))
        rows.append(dict(rows[2], flags="I", gateway="192.0.2.7"))
        target = "203.0.113.140"
        result = routeros.lookup(self.data, A, target, 3)
        self.assertEqual(
            [r["gateway"] for r in result["matches"]], ["192.0.2.2", "192.0.2.9"]
        )
        self.assertEqual(len(result["contexts"]), 4)
        self.assertEqual(
            routeros.lookup(self.data, A, target, 8)["matches"][0]["gateway"],
            "192.0.2.8",
        )

    def test_whole_table_preview_limits_do_not_change_raw_evidence(self):
        with patch.object(routeros, "MAX_VIEW_ROWS", 1):
            compact = routeros.observations(self.data, compact=True)
            self.assertFalse(compact["bridge_candidates"])
            self.assertFalse(compact["routes"])
            self.assertEqual(
                {r["table"] for r in compact["limited"]}, {"route_entries", "arp"}
            )
        self.assertEqual(len(routeros.observations(self.data)["routes"]), 6)
        self.assertEqual(self.data, self.snap)

    def test_reviewed_version_and_template_must_match_prior_generation(self):
        plan = json.loads((self.folder / "plan.json").read_bytes())
        plan["versions"]["relaymap"] = "0.19.0"
        with self.assertRaisesRegex(ValueError, "compatible"):
            _validate_plan(plan)
        with self.assertRaises(ValueError):
            verify(self.folder, expected="a" * 64)

    def test_source_rows_support_reference_comparison_and_missing_arp_remains_unknown(
        self,
    ):
        ref = inventory_bytes(
            json.dumps(
                [
                    {
                        "hostname": A,
                        "vendor": "mikrotik",
                        "family": "routeros",
                        "loginIpv4": "192.0.2.1",
                        "snHw": "SIMRB0000001",
                        "version": "6.48.6 (long-term)",
                        "model": "RouterBOARD 750UP r2",
                    }
                ]
            ).encode()
        )
        (item,) = compare(self.data, ref, [])["devices"]
        self.assertEqual(
            (item["status"], item["profile_review"]), ("paired", "compatible")
        )
        self.assertEqual(set(item["fields"].values()), {"agree"})
        entry(self.device, "mac")["status"] = "failed"
        self.assertEqual(
            {
                r["status"]
                for r in routeros.observations(self.data)["bridge_candidates"]
            },
            {"missing_bridge_table"},
        )

    def test_recovery_reparses_existing_inputs_and_matches_a_full_run(self):
        flag = threading.Event()

        def stop(i, record):
            if i == 0:
                flag.set()

        with self.assertRaises(InterruptedError):
            run(
                FLEET,
                Files(INPUT),
                self.root / "unsealed",
                stop=flag,
                progress=stop,
                workers=1,
            )
        prior = recover(self.root / "unsealed", self.root / "reviewed")
        self.assertEqual(prior, verify(self.root / "reviewed"))
        resumed = run(
            FLEET, Files(INPUT), self.root / "finished", resume=self.root / "reviewed"
        )
        self.assertEqual(resumed["links"], self.snap["links"])
        self.assertEqual(resumed["discovery"], self.snap["discovery"])
        self.assertEqual(resumed, verify(self.root / "finished"))

    def test_cli_operates_only_on_verified_snapshots(self):
        def invoke(*args, code=0):
            buf = io.StringIO()
            with redirect_stdout(buf), redirect_stderr(io.StringIO()):
                self.assertEqual(main(["routeros", *map(str, args)]), code)
            return json.loads(buf.getvalue()) if code != 1 else None

        sample = invoke("demo", "--out", self.root / "one", code=2)
        self.assertEqual(
            (sample["parsed"], sample["requested"], sample["rows"]), (25, 26, 50)
        )
        info = invoke(
            "evidence", self.root / "one", "--expected", sample["sha256"], code=2
        )
        self.assertEqual(len(info["routes"]), 6)
        invoke("evidence", self.root / "one", "--expected", "0" * 64, code=1)
        response = invoke("route", self.folder, A, "203.0.113.140", "--context-row", 4)
        self.assertTrue(response["matches"][0]["blackhole"])
        invoke("route", self.folder, A, "203.0.113.140", code=2)
        invoke("route", self.folder, A, "203.0.113.140", "--context-row", 0, code=1)

    def test_worker_and_mixed_platform_report(self):
        generated = queue.Queue()
        desktop.worker(
            generated,
            threading.Event(),
            request=(desktop.ROUTEROS_DEMO, False, "", str(self.root)),
        )
        kind, (path, ok, all_rows) = list(generated.queue)[-1]
        self.assertEqual((kind, ok, all_rows), ("verified", 25, 26))
        self.assertEqual(verify(path)["discovery"], self.snap["discovery"])
        from relaymap.workspace import build_vedge_demo

        build_vedge_demo(self.root / "edge")
        build_workspace(path, self.root / "pair", before=self.root / "edge")
        mixed = (self.root / "pair" / "report.html").read_text(encoding="utf8")
        self.assertIn("rosRoutes", mixed)
        self.assertIn("cisco_viptela", mixed)


class RouterWire(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pins = self.folder / "pins"

    def test_cli_exactly_fifteen_fixed_operational_commands_and_receipts(self):
        replies = {cmd: raw(k) for k, cmd in ros.COMMANDS.items()}
        with (
            patch("tests.test_transport.PROMPT", PROMPT),
            LocalShell(replies) as server,
        ):
            server.write_pins(self.pins)
            device = Device(
                "simulator", LOCAL, PROFILE, tuple(ros.COMMANDS), server.port
            )
            from relaymap.engine import SSH

            out = self.folder / "wire"
            snap = run(
                [device], SSH(server.username, server.password, self.pins, 9), out
            )
            self.assertEqual(server.commands, list(replies))
            self.assertEqual(server.auth_attempts, ["password"])
        self.assertEqual(verify(out), snap)
        for result in snap["devices"][0]["results"]:
            self.assertEqual(result["delivery"], "sent")
            self.assertEqual(result["rows"], table(result["dataset"]))
            self.assertEqual(
                (out / "raw" / f"0-{result['dataset']}.bin").read_bytes(),
                raw(result["dataset"]),
            )

    def test_frozen_review_and_wrong_prompt_prevent_unselected_requests(self):
        with (
            patch("tests.test_transport.PROMPT", PROMPT),
            LocalShell({ros.COMMANDS["system"]: raw("system")}) as server,
        ):
            server.write_pins(self.pins)
            selected = Device("chosen", LOCAL, PROFILE, ("system",), server.port)
            with SSHSession(
                LOCAL,
                server.port,
                server.username,
                server.password,
                self.pins,
                7,
                65536,
                routing_profile=PROFILE,
                reviewed=selected,
            ) as cli:
                with self.assertRaisesRegex(TransportError, "invalid_command"):
                    cli.run(ros.COMMANDS["clock"])
                self.assertEqual(cli.run(ros.COMMANDS["system"]), raw("system"))
                self.assertEqual(server.commands, [ros.COMMANDS["system"]])
        with LocalShell({}) as other:
            other.write_pins(self.pins)
            with (
                self.assertRaisesRegex(TransportError, "timeout"),
                SSHSession(
                    LOCAL,
                    other.port,
                    other.username,
                    other.password,
                    self.pins,
                    2,
                    65536,
                    routing_profile=PROFILE,
                ),
            ):
                self.fail("wrong prompt approved")
            self.assertEqual(other.commands, [])


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class RouterWindow(unittest.TestCase):
    def test_launcher_selector_and_busy_state(self):
        root = desktop.tk.Tk()
        root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        app = desktop.Desktop(root)
        app.select(desktop.ROUTING_DEMO)
        app.routeros_toggle.invoke()
        self.assertFalse(app.vedge_toggle.grid_info())
        self.assertFalse(app.account_toggle.grid_info())
        with patch.object(app, "launch") as launch:
            app.start()
        self.assertEqual(launch.call_args.kwargs["request"][0], desktop.ROUTEROS_DEMO)
        self.assertEqual(app.routeros_toggle.cget("state"), "disabled")
        app.finish("checked")
        self.assertEqual(app.action.cget("text"), "Run RouterOS demo")
        app.routeros_toggle.invoke()
        self.assertTrue(app.vedge_toggle.grid_info())
        self.assertTrue(app.account_toggle.grid_info())
        app.select(desktop.LIVE)
        self.assertFalse(app.routeros_toggle.grid_info())
