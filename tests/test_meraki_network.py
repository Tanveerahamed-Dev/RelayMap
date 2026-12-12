"""Independent Dashboard network operation and scope checks on synthetic inputs."""

import copy
import json
import shutil
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import meraki_network as extra
from relaymap.analysis import compare, find
from relaymap.changes import changes
from relaymap.engine import digest, encode, recover, verify
from relaymap.inventory import read_json
from relaymap.meraki_capture import check_live, collect
from relaymap.meraki_contract import (
    AVAILABILITY,
    DEVICES,
    NEIGHBORS,
    PATHS,
    PORTS,
    ROOT,
    STACKS,
    STATUSES,
    UPLINKS,
    ContractError,
    Request,
    parse_scope,
    project,
)
from relaymap.meraki_input import Dashboard, Responses
from relaymap.meraki_observations import observations
from relaymap.vendor_api import tls_context
from tests.test_meraki_https import TOKEN, serve
from tests.test_scheduling import cli
from tests.test_vendor_api import make_cert

DEMO = Path(__file__).resolve().parents[1] / "examples" / "dashboard"
SCOPE = parse_scope(read_json(DEMO / "scope.json"))
NETWORK = SCOPE.networks[0]
DATA = DEMO / "responses" / NETWORK
FIRST, SECOND, EDGE, AP, MX = [
    item["serial"] for item in read_json(DATA / DEVICES / "1.json")
]
STACK = read_json(DATA / STACKS / "1.json")[0]["id"]


def planned_paths(scope):
    """Expected GET paths independent of execution and journal order."""
    for op in (
        DEVICES,
        AVAILABILITY,
        UPLINKS,
        STACKS,
        extra.STACK_INTERFACES,
        extra.STACK_ROUTES,
        extra.APPLIANCE_ROUTES,
        extra.APPLIANCE_VLANS,
        extra.AGGREGATIONS,
        extra.STP,
    ):
        page = (
            DATA / ("stacks/" + STACK if op in extra.STACK_GETS else "") / op / "1.json"
        )
        query = ROOT + PATHS[op].format(
            organizationId=scope.organization, networkId=NETWORK, switchStackId=STACK
        )
        if op in (DEVICES, AVAILABILITY, UPLINKS):
            query += "?networkIds%5B%5D=" + NETWORK + "&perPage=1000"
        yield op, query, page
    for asset in (FIRST, SECOND, EDGE, AP, MX):
        selected = (
            PORTS,
            STATUSES,
            NEIGHBORS,
            extra.SWITCH_INTERFACES,
            extra.SWITCH_ROUTES,
        )
        if asset == AP:
            selected = (NEIGHBORS, extra.WIRELESS)
        elif asset == MX:
            selected = (NEIGHBORS,)
        for op in selected:
            yield (
                op,
                ROOT + PATHS[op].format(serial=asset),
                DATA / asset / op / "1.json",
            )


class LocalDashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.base = Path(cls.temp.name)
        cls.folder = cls.base / "harbor"
        with patch("socket.socket", side_effect=AssertionError("offline")):
            cls.record = collect(SCOPE, Responses(DEMO / "responses"), cls.folder)
            if verify(cls.folder) != cls.record:
                raise AssertionError("replay differs")
        cls.report = observations(cls.record)

    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("must stay local"))
        )

    def test_sources_and_same_id_across_owners(self):
        info = self.record["controller"]
        self.assertFalse(info["incomplete"])
        self.assertEqual(
            (len(self.record["devices"]), len(info["requests"]), len(info["shared"])),
            (5, 28, 6),
        )
        self.assertEqual(len(list(DATA.rglob("1.json"))), 28)
        self.assertEqual(len({*SCOPE.operations}), 16)
        self.assertEqual(set(SCOPE.operations), set(PATHS))
        expected = list(planned_paths(SCOPE))
        self.assertEqual(len(expected), len(info["requests"]))
        for (op, path, source), event in zip(expected, info["requests"], strict=True):
            self.assertEqual(
                (event["operation"], event["request_sha256"]),
                (op, digest(path.encode("ascii"))),
            )
            self.assertEqual(event["received_sha256"], digest(source.read_bytes()))
            saved = self.folder / "responses" / (str(event["ordinal"]) + ".json")
            self.assertEqual(event["response_sha256"], digest(saved.read_bytes()))
            self.assertEqual(read_json(saved), read_json(source))
        self.assertEqual(
            self.report["totals"],
            {
                "network_coverage": 13,
                "interfaces": 3,
                "static_routes": 4,
                "wireless": 3,
                "aggregations": 4,
                "spanning_tree": 1,
            },
        )
        self.assertFalse(self.report["truncated"])
        edge, stack, appliance, disabled = self.report["static_routes"]
        self.assertEqual(edge["data"]["staticRouteId"], stack["data"]["staticRouteId"])
        self.assertEqual(
            [r["scope"] for r in (edge, stack, appliance)],
            ["device", "stack", "network"],
        )
        self.assertEqual(
            [r["interface_evidence"]["request"] for r in (edge, stack, appliance)],
            [24, 5, 8],
        )
        self.assertEqual(disabled["relation"], "disabled")
        self.assertIsNone(disabled["interface_evidence"])
        self.assertTrue(
            all(
                r["relation"] == "config_and_status"
                for r in self.report["aggregations"]
            )
        )
        self.assertEqual(self.report["wireless"][0]["data"]["ssidNumber"], 0)
        self.assertFalse(self.report["wireless"][1]["data"]["visible"])
        self.assertTrue(self.report["wireless"][1]["data"]["broadcasting"])
        self.assertFalse(self.report["wireless"][2]["data"]["enabled"])
        self.assertEqual(
            self.report["spanning_tree"][0]["data"]["stpBridgePriority"][0]["stacks"],
            [STACK],
        )
        for row in self.report["network_coverage"]:
            if row["scope"] == "stack":
                self.assertEqual(
                    row["membership"],
                    {"request": 4, "row": 1, "verified_serials": [FIRST, SECOND]},
                )
        self.assertEqual(
            len([r for r in self.report["network_coverage"] if r["state"] == "empty"]),
            4,
        )

    def test_explicit_scope_and_demo_stays_offline(self):
        obj = SCOPE.record()
        with self.assertRaisesRegex(ValueError, "offline only"):
            check_live(SCOPE)
        with self.assertRaisesRegex(ContractError, "stack_inventory_required"):
            parse_scope({**obj, "operations": [DEVICES, extra.STACK_ROUTES]})
        for stack, members in (
            (None, (FIRST,)),
            ("../x", (FIRST,)),
            (STACK, ()),
            (STACK, (FIRST, FIRST.lower())),
        ):
            with self.assertRaisesRegex(ContractError, "invalid_stack_selection"):
                Request(SCOPE, extra.STACK_ROUTES, NETWORK, None, stack, members)
        with self.assertRaises(ContractError):
            Request(SCOPE, extra.APPLIANCE_VLANS, NETWORK, MX)
        with self.assertRaises(ContractError):
            Request(SCOPE, extra.WIRELESS, NETWORK, AP, STACK, (FIRST,))
        self.assertEqual(
            cli(
                "meraki",
                "evidence",
                self.folder,
                "--table",
                "static_routes",
                "--expected",
                "0" * 64,
            ),
            (1, None),
        )
        status, info = cli(
            "meraki",
            "evidence",
            self.folder,
            "--table",
            "static_routes",
            "--expected",
            digest(encode(self.record)),
        )
        self.assertEqual(status, 0)
        self.assertEqual(info["static_routes"], self.report["static_routes"])
        legacy = parse_scope({**obj, "operations": [DEVICES]})
        old = collect(legacy, Responses(DEMO / "responses"), self.home / "base")
        self.assertNotIn("shared", old["controller"])
        self.assertEqual(len(old["controller"]["requests"]), 1)
        self.assertEqual(
            cli("meraki", "evidence", self.home / "base", "--table", "wireless"),
            (1, None),
        )

    def test_typed_profiles_and_out_of_scope_entities(self):
        sources = [
            (extra.STACK_INTERFACES, None, "response_outside_stack", "serial", EDGE),
            (
                extra.APPLIANCE_ROUTES,
                None,
                "response_outside_network",
                "networkId",
                "DEMO-ELSEWHERE",
            ),
            (extra.SWITCH_INTERFACES, EDGE, "response_outside_device", "serial", FIRST),
        ]
        for op, serial, code, key, value in sources:
            stack = op in extra.STACK_GETS
            request = Request(
                SCOPE,
                op,
                NETWORK,
                serial,
                STACK if stack else None,
                (FIRST, SECOND) if stack else (),
            )
            folder = (
                DATA / "stacks" / STACK if stack else DATA / serial if serial else DATA
            )
            rows = read_json(folder / op / "1.json")
            rows[0][key] = value
            with self.subTest(op=op), self.assertRaisesRegex(ContractError, code):
                project(request, rows)
        request = Request(SCOPE, extra.WIRELESS, NETWORK, AP)
        for data in (
            [],
            {},
            None,
            {"basicServiceSets": None},
            {"basicServiceSets": [{}]},
            {"basicServiceSets": [{"ssidNumber": False}]},
            {"basicServiceSets": [{"visible": "yes"}]},
        ):
            with self.subTest(data=data), self.assertRaises(ContractError):
                project(request, data)
        request = Request(SCOPE, extra.SWITCH_INTERFACES, NETWORK, EDGE)
        with self.assertRaisesRegex(ContractError, "unknown_enum"):
            project(request, [{"mode": "unsupported"}])

    def test_ambiguous_or_unobserved_stack_cannot_drive_queries(self):
        original = read_json(DATA / STACKS / "1.json")[0]
        for j, items in enumerate(
            (
                [original, original],
                [{**original, "serials": [FIRST]}],
                [{**original, "serials": [FIRST, FIRST], "members": []}],
                [{**original, "serials": [FIRST, AP], "members": []}],
                [{**original, "serials": [], "members": []}],
                [
                    original,
                    {
                        **original,
                        "id": "SECOND-STACK",
                        "serials": [FIRST],
                        "members": [],
                    },
                ],
                None,
            )
        ):

            class Response(Responses):
                def read(self, q, cursor, page, stop, values=items):
                    if q.operation in extra.STACK_GETS:
                        raise AssertionError("ambiguous stack reached transport")
                    if q.operation == STACKS:
                        if values is None:
                            from relaymap.meraki_input import InputError

                            raise InputError("missing_response")
                        return replace(
                            super().read(q, cursor, page, stop), payload=encode(values)
                        )
                    return super().read(q, cursor, page, stop)

            plan = parse_scope(
                {
                    **SCOPE.record(),
                    "operations": [DEVICES, STACKS, *sorted(extra.STACK_GETS)],
                }
            )
            out = self.home / f"case{j}"
            result = collect(plan, Response(DEMO / "responses"), out)
            self.assertEqual(verify(out), result)
            self.assertTrue(result["controller"]["incomplete"])
            self.assertEqual(len(result["controller"]["requests"]), 2)
            self.assertTrue(
                all(r["status"] == "withheld" for r in result["controller"]["shared"])
            )
            self.assertFalse(observations(result)["static_routes"])

    def test_missing_vrf_duplicate_identity_and_wrong_subnet_prevent_matching(self):
        def evaluate(mutate):
            snap = copy.deepcopy(self.record)
            source = {r["dataset"]: r for r in snap["controller"]["shared"]}
            mutate(source)
            return observations(snap)["static_routes"]

        data = evaluate(lambda x: x["stack_interfaces"]["rows"][0].pop("vrf"))
        self.assertEqual(data[1]["relation"], "no_usable_vrf_interface")
        self.assertIsNone(data[1]["interface_evidence"])
        self.assertEqual(data[0]["relation"], "subnet_candidate")
        data = evaluate(
            lambda x: x["appliance_static_routes"]["rows"][0].update(gatewayVlanId=123)
        )
        self.assertEqual(data[2]["relation"], "gateway_vlan_conflict")
        data = evaluate(
            lambda x: x["stack_static_routes"]["rows"][0].update(
                nextHopIp="198.51.100.25"
            )
        )
        self.assertEqual(data[1]["relation"], "no_covering_subnet")
        data = evaluate(
            lambda x: x["stack_interfaces"]["rows"].append(
                {**x["stack_interfaces"]["rows"][0], "interfaceId": "999"}
            )
        )
        self.assertEqual(data[1]["relation"], "multiple_interfaces")
        data = evaluate(
            lambda x: x["stack_static_routes"]["rows"].append(
                dict(x["stack_static_routes"]["rows"][0])
            )
        )
        self.assertEqual(data[1]["relation"], "duplicate_identifier")
        data = evaluate(
            lambda x: x["stack_static_routes"]["rows"][0].update(nextHopIp="192.0.2.10")
        )
        self.assertEqual(data[1]["relation"], "local_address")
        data = evaluate(lambda x: x["stack_static_routes"]["rows"][0].pop("vrf"))
        self.assertEqual(data[1]["relation"], "unknown_vrf")
        data = evaluate(
            lambda x: x["appliance_static_routes"]["rows"][0].pop("enabled")
        )
        self.assertEqual(data[2]["relation"], "enablement_unknown")
        limited = observations(self.record, limit=2)
        self.assertIn("static_routes", limited["truncated"])
        self.assertEqual(
            (len(limited["static_routes"]), limited["totals"]["static_routes"]), (2, 4)
        )

    def test_scope_and_response_tampering_blocks_replay(self):
        folder = self.home / "changed"
        shutil.copytree(self.folder, folder)
        path = folder / "requests" / "5.json"
        original = path.read_bytes()
        value = read_json(path)
        value["switchStackId"] = "DIFFERENT"
        path.write_bytes(encode(value))
        with self.assertRaises(ValueError):
            verify(folder)
        path.write_bytes(original)
        response = folder / "responses" / "5.json"
        row = read_json(response)
        row[0]["serial"] = EDGE
        response.write_bytes(encode(row))
        value["switchStackId"] = STACK
        value["response_sha256"] = digest(response.read_bytes())
        path.write_bytes(encode(value))
        with self.assertRaisesRegex(ValueError, "response_outside_stack"):
            verify(folder)

    def test_interruption_does_not_create_synthetic_route_rows(self):
        signal = threading.Event()

        def interrupt(number, _operation):
            if number == 5:
                signal.set()

        pending = self.home / "cut"
        with self.assertRaises(InterruptedError):
            collect(
                SCOPE,
                Responses(DEMO / "responses"),
                pending,
                stop=signal,
                progress=interrupt,
            )
        result = recover(pending, self.home / "recovered")
        self.assertEqual(verify(self.home / "recovered"), result)
        self.assertEqual(len(result["controller"]["requests"]), 5)
        self.assertTrue(result["controller"]["incomplete"])
        report = observations(result)
        self.assertEqual(len(report["interfaces"]), 1)
        self.assertFalse(report["static_routes"])
        self.assertTrue(
            any(r["error"] == "interrupted" for r in report["network_coverage"])
        )

    def test_changed_shared_routes_no_cross_scope_correlation(self):
        class Shift(Responses):
            def read(self, q, cursor, page, stop):
                packet = super().read(q, cursor, page, stop)
                if q.operation == extra.STACK_ROUTES:
                    rows = json.loads(packet.payload)
                    rows[0]["nextHopIp"] = "192.0.2.220"
                    packet = replace(packet, payload=encode(rows))
                return packet

        out = self.home / "changed-hop"
        after = collect(SCOPE, Shift(DEMO / "responses"), out)
        self.assertEqual(verify(out), after)
        self.assertEqual(find(self.record, "192.0.2.220")["total"], 0)
        (hit,) = find(after, "192.0.2.220")["hits"]
        self.assertEqual((hit["shared"]["owner"], hit["request"]), (STACK, 6))
        self.assertIsNone(hit["device"])
        (one,) = compare(self.record, after)["changed"]
        self.assertEqual(one["shared"]["kind"], "stack")
        self.assertEqual(one["removed"][0]["nextHopIp"], "192.0.2.1")
        self.assertEqual(one["added"][0]["nextHopIp"], "192.0.2.220")
        differences = changes(self.record, after)
        self.assertEqual(differences["summary"], {"unchanged": 38, "rows_changed": 1})
        (row,) = [x for x in differences["datasets"] if x["kind"] == "rows_changed"]
        self.assertEqual(row["before_members"], row["after_members"])
        self.assertNotEqual(row["before_sha256"], row["after_sha256"])
        self.assertTrue(find(after, "Harbor Study")["hits"])

    def test_membership_shift_and_failed_selection_are_not_row_removals(self):
        class Partial(Responses):
            def read(self, q, cursor, page, stop):
                if q.operation == extra.APPLIANCE_ROUTES:
                    from relaymap.meraki_input import InputError

                    raise InputError("missing_response")
                packet = super().read(q, cursor, page, stop)
                if q.operation == STACKS:
                    rows = json.loads(packet.payload)
                    rows[0]["members"] = rows[0]["members"][:1]
                    rows[0]["serials"] = [FIRST]
                    packet = replace(packet, payload=encode(rows))
                return packet

        out = self.home / "different-scope"
        after = collect(SCOPE, Partial(DEMO / "responses"), out)
        self.assertEqual(verify(out), after)
        result = changes(self.record, after)
        self.assertEqual(result["summary"]["stack_membership_changed"], 2)
        self.assertEqual(result["summary"]["coverage_lost"], 1)
        self.assertIn("stack_membership_changed", result["caveats"])
        for row in result["datasets"]:
            if row["kind"] != "unchanged":
                self.assertNotIn("removed", row)
        self.assertEqual(compare(self.record, after)["changed"], [])
        foreign = copy.deepcopy(self.record)
        foreign["scope"]["organizationId"] = "OTHER"
        for d in foreign["devices"]:
            d["organizationId"] = "OTHER"
        self.assertFalse(
            any("removed" in row for row in changes(self.record, foreign)["datasets"])
        )


class EncryptedDashboard(unittest.TestCase):
    """Feed Cisco-shaped examples through TLS on an ephemeral loopback port only."""

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.server, cls.ca = make_cert(cls.root)
        cls.scope = replace(SCOPE, organization="LOCAL-ONLY")
        cls.expected = list(planned_paths(cls.scope))

    def capture(self, name, replies):
        out = self.root / name
        source = Dashboard(TOKEN)
        source._context = tls_context(self.ca)
        with serve(self.server, replies) as seen:
            snapshot = collect(self.scope, source, out)
        self.assertEqual(
            [r[0] for r in seen], [url for _, url, _ in self.expected[: len(replies)]]
        )
        self.assertTrue(
            all(r[1:] == (True, "application/json", None, None) for r in seen)
        )
        self.assertIsNone(source._token)
        with patch("socket.socket", side_effect=AssertionError("replay stays offline")):
            self.assertEqual(verify(out), snapshot)
        for path in out.rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                for marker in (TOKEN, b"OMITTED-DHCP", b"Set-Cookie", b"Authorization"):
                    self.assertNotIn(
                        marker.encode() if isinstance(marker, str) else marker,
                        data,
                        path.name,
                    )
        return snapshot

    def test_28_gets_match_paths_and_projections_no_request_bodies(self):
        replies = []
        for op, _url, source in self.expected:
            body = read_json(source)
            if op == extra.APPLIANCE_VLANS:
                # An unselected native string field from the public schema.
                body[0]["dhcpBootFilename"] = "OMITTED-DHCP"
            replies.append((200, {"Set-Cookie": "OMITTED-DHCP"}, encode(body)))
        snap = self.capture("all", replies)
        journal = snap["controller"]["requests"]
        self.assertEqual(len(journal), 28)
        self.assertEqual({r["operation"] for r in journal}, set(PATHS))
        self.assertFalse(snap["controller"]["incomplete"])
        self.assertEqual(sum("switchStackId" in item for item in journal), 2)
        self.assertEqual(
            [r["switchStackId"] for r in journal if "switchStackId" in r],
            [STACK, STACK],
        )
        for i, (_, _, source) in enumerate(self.expected):
            self.assertEqual(
                journal[i]["response_sha256"], digest(encode(read_json(source)))
            )
            self.assertEqual(journal[i]["received_sha256"], digest(replies[i][2]))
        facts = observations(snap)
        self.assertEqual(facts["totals"]["static_routes"], 4)
        self.assertEqual(facts["totals"]["wireless"], 3)
        self.assertEqual(
            [r["status"] for r in facts["aggregations"]], ["Connected"] * 4
        )
        self.assertFalse(any(d["session"]["attempted"] for d in snap["devices"]))

    def test_foreign_stack_response_halts_before_another_call(self):
        replies = [(200, {}, source.read_bytes()) for _, _, source in self.expected[:4]]
        op, _, source = self.expected[4]
        self.assertEqual(op, extra.STACK_INTERFACES)
        rows = read_json(source)
        rows[0]["serial"] = EDGE
        snap = self.capture("outside", [*replies, (200, {}, encode(rows))])
        control = snap["controller"]
        self.assertEqual(control["halt"], "response_outside_stack")
        self.assertEqual(len(control["requests"]), 5)
        self.assertIsNone(control["requests"][-1]["response_sha256"])
        self.assertFalse((self.root / "outside" / "responses" / "5.json").exists())
        self.assertFalse(observations(snap)["interfaces"])

    def test_stack_access_denial_is_terminal(self):
        replies = [(200, {}, source.read_bytes()) for _, _, source in self.expected[:4]]
        result = self.capture("denied", [*replies, (403, {}, b"")])
        controller = result["controller"]
        self.assertEqual(controller["halt"], "api_access_denied")
        self.assertEqual(len(controller["requests"]), 5)
        self.assertTrue(controller["incomplete"])
        self.assertEqual(len(observations(result)["static_routes"]), 0)


if __name__ == "__main__":
    unittest.main()
