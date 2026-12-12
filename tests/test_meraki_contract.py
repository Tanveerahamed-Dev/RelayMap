"""Offline wire audit against Cisco's pinned public Dashboard API v1.77.0 document."""

import hashlib
import json
import sys
import unittest
from pathlib import Path

from relaymap import meraki_network as extra
from relaymap.meraki_capture import CONTRACT, proposal
from relaymap.meraki_contract import (
    AVAILABILITY,
    DATASETS,
    DEVICES,
    ENUMS,
    FIELDS,
    HOST,
    NEIGHBORS,
    OAUTH_SCOPES,
    OBJECT_GETS,
    PAGED,
    PATHS,
    PER_DEVICE,
    PORT_OBSERVATION,
    PORTS,
    ROOT,
    STACKS,
    STATUSES,
    UPLINKS,
    ContractError,
    Request,
    next_cursor,
    parse_json,
    parse_scope,
    project,
)

SPEC_DIGEST = "527eca6c8e9de5a1c0d99107ef83f69d0187e257b0bbfb9da434f4a4c8c09004"
DEMO = Path(__file__).resolve().parents[1] / "examples" / "controller"
OFFICIAL_ORG = "549236"
OFFICIAL_NET = "N_24329156"
OFFICIAL_SERIAL = "Q234-ABCD-5678"
# Derived from the original seven-operation scope. Keep this replay independent
# of the added operations and also verify that the full catalog is covered.
BASE_OPERATIONS = (DEVICES, AVAILABILITY, UPLINKS, STACKS, PORTS, STATUSES, NEIGHBORS)


def selection():
    return parse_scope(
        {
            "organizationId": OFFICIAL_ORG,
            "networkIds": [OFFICIAL_NET],
            "operations": list(PATHS),
        }
    )


def audit_spec(path):
    check = unittest.TestCase()
    raw = path.read_bytes()
    check.assertEqual(hashlib.sha256(raw).hexdigest(), SPEC_DIGEST)
    doc = json.loads(raw)
    check.assertEqual((doc["openapi"], doc["info"]["version"]), ("3.0.1", "1.77.0"))
    server = doc["servers"][0]
    check.assertEqual(
        server["url"].format(basePath=server["variables"]["basePath"]["default"]),
        "https://" + HOST + ROOT,
    )
    check.assertEqual(
        doc["components"]["securitySchemes"]["bearerAuth"]["scheme"], "bearer"
    )
    kinds = {str: "string", bool: "boolean", int: "integer", dict: "object"}
    checked = 0

    def validate_fields(binding, schema):
        nonlocal checked
        if isinstance(binding, list):
            check.assertEqual(schema["type"], "array")
            validate_fields(binding[0], schema["items"])
        elif isinstance(binding, dict):
            check.assertEqual(schema["type"], "object")
            for name, child in binding.items():
                check.assertIn(name, schema["properties"])
                checked += 1
                validate_fields(child, schema["properties"][name])
        else:
            check.assertEqual(kinds[binding], schema["type"])

    examples = {}
    for op, endpoint in PATHS.items():
        definition = doc["paths"][endpoint]["get"]
        check.assertEqual(definition["operationId"], op)
        check.assertEqual(definition["security"], [{"oauth2": [OAUTH_SCOPES[op]]}])
        check.assertNotIn("requestBody", definition)
        qs = {
            item["name"] for item in definition["parameters"] if item["in"] == "query"
        }
        args = {
            item["name"] for item in definition["parameters"] if item["in"] == "path"
        }
        if op in PAGED:
            check.assertEqual(args, {"organizationId"})
            check.assertTrue({"networkIds", "perPage", "startingAfter"} <= qs)
            for p in definition["parameters"]:
                if p["name"] == "perPage":
                    check.assertEqual(p["schema"]["type"], "integer")
                    check.assertIn("Default is 1000", p["description"])
                if p["name"] == "networkIds":
                    check.assertEqual(p["schema"]["type"], "array")
                    check.assertEqual(p["schema"]["items"]["type"], "string")
        elif op == STACKS or op in extra.APPLIANCE_GETS | extra.SWITCH_GETS:
            check.assertEqual(args, {"networkId"})
        elif op in extra.STACK_GETS:
            check.assertEqual(args, {"networkId", "switchStackId"})
        else:
            check.assertEqual(args, {"serial"})
            if op == NEIGHBORS:
                check.assertEqual(qs, set())
            if op == STATUSES:
                check.assertEqual(qs, {"t0", "timespan"})
        content = definition["responses"]["200"]["content"]["application/json"]
        schema = content["schema"]
        if op in extra.PATHS:
            check.assertEqual(
                qs,
                {"mode", "protocol"}
                if op in {extra.SWITCH_INTERFACES, extra.STACK_INTERFACES}
                else set(),
            )
            check.assertFalse(
                any(
                    p["in"] == "query" and p.get("required")
                    for p in definition["parameters"]
                )
            )
            check.assertEqual(
                {v["name"] for v in definition["parameters"] if v.get("required")}, args
            )
        if op not in OBJECT_GETS:
            check.assertEqual(schema["type"], "array")
            schema = schema["items"]
        else:
            check.assertEqual(schema["type"], "object")
        validate_fields(FIELDS[op], schema)
        if op == NEIGHBORS:
            validate_fields(
                PORT_OBSERVATION, schema["properties"]["ports"]["additionalProperties"]
            )
        for (operation, key), values in ENUMS.items():
            if operation == op:
                check.assertEqual(values, set(schema["properties"][key]["enum"]))
        # The specification provides independent examples, not a single topology.
        # Use its example stack id and the separate example interface's serial.
        is_stack = op in extra.STACK_GETS
        request = Request(
            selection(),
            op,
            OFFICIAL_NET,
            OFFICIAL_SERIAL if op in PER_DEVICE else None,
            examples[STACKS][0]["id"] if is_stack else None,
            (OFFICIAL_SERIAL,) if is_stack else (),
        )
        if op in extra.PATHS:
            check.assertEqual(
                request.relative(),
                ROOT
                + endpoint.format(
                    networkId=OFFICIAL_NET,
                    serial=OFFICIAL_SERIAL,
                    switchStackId=examples[STACKS][0]["id"],
                ),
            )
        sample = project(request, content["example"])
        check.assertEqual(sample, project(request, sample))
        examples[op] = sample
        if op == NEIGHBORS:
            check.assertEqual(checked, 88)
        print(op, "matched schema and projected example")
    # Independent examples disagree. Do not infer a coherent network or a
    # particular organization's device assignment from this corpus.
    check.assertEqual(
        examples[DEVICES][0]["serial"], examples[AVAILABILITY][0]["serial"]
    )
    check.assertNotEqual(
        examples[DEVICES][0]["productType"], examples[AVAILABILITY][0]["productType"]
    )
    sample = examples[NEIGHBORS]["ports"]["22"]
    check.assertNotEqual(sample["lldp"]["sourcePort"], sample["cdp"]["sourcePort"])
    check.assertEqual((len(examples), checked), (16, 178))
    check.assertEqual(
        {k for k in doc["paths"] if k.endswith("/wireless/status")},
        {PATHS[extra.WIRELESS]},
    )
    print(
        f"{len(examples)} GET definitions, {checked} native properties checked. Pinned commit {CONTRACT}."
    )


class MerakiContractTests(unittest.TestCase):
    def test_read_only_allowlist_and_demo_uses_only_confirmed_fields(self):
        local = json.loads((DEMO / "scope.json").read_bytes())
        scope = parse_scope(local)
        self.assertEqual(scope.operations, BASE_OPERATIONS)
        self.assertEqual(set(scope.operations) | set(extra.PATHS), set(PATHS))
        self.assertEqual(set(PATHS), set(FIELDS))
        self.assertEqual(
            (len(BASE_OPERATIONS), len(extra.PATHS), len(DATASETS)), (7, 9, 16)
        )
        self.assertEqual(len(set(DATASETS.values())), 16)
        self.assertEqual(proposal(scope)["method"], "GET")
        count = 0
        for path in (DEMO / "responses").rglob("*.json"):
            parts = path.relative_to(DEMO / "responses").parts
            req = Request(
                scope, parts[-2], parts[0], parts[1] if len(parts) == 4 else None
            )
            data = parse_json(path.read_bytes())
            self.assertEqual(project(req, data), data)
            count += 1
        self.assertEqual(count, 18)

    def test_no_unsupported_fields_credentials_or_implicit_all_networks(self):
        spec = selection().record()
        for change in (
            {"networkIds": []},
            {"networkIds": ["null"]},
            {"networkIds": ["../other"]},
            {"networkIds": ["network", "Network"]},
            {"organizationId": "a/b"},
            {"operations": [AVAILABILITY]},
            {"operations": [DEVICES, DEVICES]},
            {"operations": [DEVICES, "?"]},
            {"operations": [DEVICES, False]},
            {"host": "untrusted.invalid"},
            {"token": "simulation"},
            {"url": "/"},
        ):
            with self.subTest(keys=list(change)), self.assertRaises(ContractError):
                parse_scope({**spec, **change})
        with self.assertRaises(ContractError):
            Request(selection(), NEIGHBORS, OFFICIAL_NET, "../serial")

    def test_exact_wire_paths_and_filter_preservation(self):
        scope = selection()
        req = Request(scope, DEVICES, OFFICIAL_NET)
        self.assertEqual(
            req.relative(),
            "/api/v1/organizations/549236/devices?networkIds%5B%5D=N_24329156&perPage=1000",
        )
        self.assertEqual(
            Request(scope, NEIGHBORS, OFFICIAL_NET, OFFICIAL_SERIAL).relative(),
            "/api/v1/devices/Q234-ABCD-5678/lldpCdp",
        )
        self.assertEqual(
            Request(scope, UPLINKS, OFFICIAL_NET).path,
            "/api/v1/organizations/549236/devices/uplinks/addresses/byDevice",
        )
        link = "https://" + HOST + req.relative("example-only+cursor")
        self.assertEqual(
            next_cursor(req, "<" + link + '>; rel="next"'), "example-only+cursor"
        )
        self.assertIsNone(next_cursor(req, "<" + link + ">; rel=prev"))
        for bad in [
            link.replace(HOST, "untrusted.invalid"),
            link.replace("https:", "http:"),
            link.replace(OFFICIAL_NET, "OTHER"),
            link.replace("549236", "111"),
            link.replace(HOST, HOST + "@other.invalid"),
            link + "#fragment",
            link + "&perPage=1000",
            link.replace("networkIds%5B%5D", "other"),
            link + "&extra=value",
        ]:
            with self.subTest(url=bad), self.assertRaises(ContractError):
                next_cursor(req, "<" + bad + '>; rel="next"')
        with self.assertRaises(ContractError):
            next_cursor(req, "<" + link + ">; rel=next, <" + link + ">; rel=next")
        with self.assertRaises(ContractError):
            next_cursor(
                Request(scope, NEIGHBORS, OFFICIAL_NET, OFFICIAL_SERIAL),
                "<" + link + ">; rel=next",
            )

    def test_selection_drops_notes_and_distinguishes_missing_and_empty(self):
        scope = selection()
        req = Request(scope, DEVICES, OFFICIAL_NET)
        row = {
            "networkId": OFFICIAL_NET,
            "serial": OFFICIAL_SERIAL,
            "notes": "simulation, do not save",
            "address": "simulation, private",
            "productType": "switch",
        }
        (selected,) = project(req, [row])
        self.assertEqual(set(selected), {"networkId", "serial", "productType"})
        self.assertNotIn("status", selected)
        available = Request(scope, AVAILABILITY, OFFICIAL_NET)
        self.assertEqual(project(available, []), [])
        for invalid in (
            None,
            {},
            [row],
            [{"network": {"id": "OTHER"}, "serial": OFFICIAL_SERIAL}],
            [
                {
                    "network": {"id": OFFICIAL_NET},
                    "serial": OFFICIAL_SERIAL,
                    "status": "?",
                }
            ],
        ):
            with self.assertRaises(ContractError):
                project(available, invalid)
        self.assertEqual(
            project(
                available,
                [{"network": {"id": OFFICIAL_NET}, "serial": OFFICIAL_SERIAL}],
            ),
            [{"network": {"id": OFFICIAL_NET}, "serial": OFFICIAL_SERIAL}],
        )
        with self.assertRaises(ContractError):
            parse_json(b'{"serial":"a","serial":"b"}')
        with self.assertRaises(ContractError):
            parse_json(b'{"value":Infinity}')


if __name__ == "__main__":
    if len(sys.argv) == 2 and Path(sys.argv[1]).is_file():
        audit_spec(Path(sys.argv[1]))
    else:
        unittest.main()
