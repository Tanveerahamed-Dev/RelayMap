"""Operator review-request validation never interprets selectors as commands."""

from copy import deepcopy
import unittest
from unittest.mock import patch

from relaymap.inventory import decode_json
from relaymap.review_request import validate_review_request


FACTS = {"id": "facts", "kind": "facts", "device": "Edge-01", "table": "addresses"}
ENDPOINT = {"id": "end", "kind": "endpoint", "device": "Edge-01", "address": "198.51.100.5", "vlan": 101}
ADJACENCY = {"id": "adj", "kind": "adjacency", "source": "Edge-01", "target": "Core.site"}
RIB = {"id": "route", "kind": "rib", "device": "Edge-01", "destination": "198.51.100.55", "vrf": "@unnamed"}
PAIR = {
    "id": "return", "kind": "rib_pair", "source_device": "Edge-01",
    "source_ip": "192.0.2.4", "source_vrf": "Apps-10", "destination_device": "Core.site",
    "destination_ip": "198.51.100.55", "destination_vrf": "@unnamed",
}
CHANGES = {"id": "diff", "kind": "changes"}


def request(*questions):
    return {"schema": 1, "questions": list(questions)}


class ReviewRequestTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(patch("builtins.open", side_effect=AssertionError("pure validation")))

    def invalid(self, value, pattern=None):
        with self.assertRaisesRegex(ValueError, pattern or r"\breview\b"):
            validate_review_request(value)

    def test_all_kinds_round_trip_to_fresh_ordered_questions_with_defaults(self):
        original = request(ENDPOINT, ADJACENCY, FACTS, PAIR, CHANGES, RIB)
        frozen = deepcopy(original)
        result = validate_review_request(original)
        self.assertEqual(result, request(
            ENDPOINT, {**ADJACENCY, "one_sided": False}, {**FACTS, "limit": 64, "offset": 0},
            {**PAIR, "max_hops": 16}, CHANGES, {**RIB, "max_hops": 16},
        ))
        self.assertEqual(validate_review_request(result), result)
        self.assertEqual(original, frozen)
        result["questions"][0]["device"] = "Modified"
        self.assertEqual(original, frozen)

    def test_bounded_numerics_and_boolean_are_exact_type(self):
        expected = request(
            {**FACTS, "offset": 2**31 - 1, "limit": 256},
            {**ADJACENCY, "one_sided": True}, {**PAIR, "max_hops": 64},
            {**RIB, "max_hops": 1}, {**ENDPOINT, "vlan": 4094},
        )
        self.assertEqual(validate_review_request(expected), expected)
        self.assertEqual(validate_review_request(request({**ENDPOINT, "vlan": 1}))["questions"][0]["vlan"], 1)
        invalid = (
            (FACTS, "offset", (-1, True, 0.0, "0", 2**31, None, [])),
            (FACTS, "limit", (0, 257, False, 4.0, "4", -5, None)),
            (ADJACENCY, "one_sided", (0, 1, None, "false", [])),
            (RIB, "max_hops", (0, 65, "2", True, 2.0, {}, None)),
            (PAIR, "max_hops", (0, 65, "2", True, 2.0, {}, None)),
            (ENDPOINT, "vlan", (0, 4095, True, 101.0, "101", None, {})),
        )
        for item, key, values in invalid:
            for value in values:
                with self.subTest(key=key, value=value):
                    self.invalid(request({**item, key: value}))

    def test_questions_and_identifiers_are_bounded_and_unique(self):
        maximum = request(*({**CHANGES, "id": f"q-{i}"} for i in range(24)))
        self.assertEqual(validate_review_request(maximum), maximum)
        self.invalid(request(*({**CHANGES, "id": f"q-{i}"} for i in range(25))))
        self.invalid(request())
        self.invalid(request(FACTS, {**PAIR, "id": FACTS["id"]}), "duplicate")
        ident = "a"+"1_-2"*9+"abc"
        self.assertEqual(len(ident), 40)
        self.assertEqual(validate_review_request(request({**CHANGES, "id": ident}))["questions"][0]["id"], ident)
        for value in ("", "1first", "_id", "ID", "q.f", "x/y", "a"*41, "id\n", "idé", True, {}):
            with self.subTest(value=value):
                self.invalid(request({**CHANGES, "id": value}))

    def test_unknown_missing_or_live_fields_are_not_ignored(self):
        for value in (
            None, [], {"schema": True, "questions": [CHANGES]},
            {"schema": 1.0, "questions": [CHANGES]}, {"schema": 2, "questions": [CHANGES]},
            {"schema": 1, "questions": (CHANGES,)}, {"schema": 1, "questions": [None]},
            {"schema": 1, "questions": {}}, {"schema": 1, "questions": [CHANGES], "path": "query.json"},
            {"questions": [CHANGES]}, {"schema": 1},
        ):
            with self.subTest(value=value):
                self.invalid(value)
        for item in (FACTS, ENDPOINT, ADJACENCY, RIB, PAIR, CHANGES):
            for key in item:
                self.invalid(request({k: v for k, v in item.items() if k != key}))
            for key in ("url", "file", "command", "host", "timeout", "password", "verify", "endpoint",
                        "ssh", "inventory", "snapshots", "collection", "credentials", "network"):
                self.invalid(request({**item, key: True}))
        self.invalid(request({**CHANGES, "kind": ["changes"]}))
        self.invalid(request({**CHANGES, "kind": "collect"}))
        self.invalid(request({**FACTS, "table": "raw"}))

    def test_selector_grammar_preserves_literal_case_and_forbids_path_syntax(self):
        valid = request(
            {**FACTS, "device": "core.site-a_B"},
            {**RIB, "vrf": "A"+"9"*63},
            {**PAIR, "source_vrf": "@unnamed", "destination_vrf": "Prod.10:Blue"},
            {**PAIR, "id": "named", "source_vrf": "default", "destination_vrf": "global"},
        )
        result = validate_review_request(valid)["questions"]
        self.assertEqual(result[0]["device"], "core.site-a_B")
        self.assertEqual(result[1]["vrf"], "A"+"9"*63)
        self.assertEqual(result[2]["destination_vrf"], "Prod.10:Blue")
        self.assertEqual(result[3]["source_vrf"], "default")
        self.assertEqual(result[3]["destination_vrf"], "global")
        for bad in ("https://example.invalid", "ssh://edge", "file:core.txt", "C:\\foo", "../core",
                    ".core", "core.", "core / inventory", "core\n", "core\u200b", "NUL.txt", "PRN",
                    "con", "Aux.site", "coM9.example", "LPT3", "d"*97, "*", 4, None):
            with self.subTest(bad=bad):
                for item, key in ((FACTS, "device"), (ENDPOINT, "device"), (ADJACENCY, "source"),
                                  (ADJACENCY, "target"), (RIB, "device"), (PAIR, "source_device"),
                                  (PAIR, "destination_device")):
                    self.invalid(request({**item, key: bad}))
        for bad in ("", "-blue", "show ip route", "app;sh", "https://blue", "../blue", "C:\\blue",
                    "@UNNAMED", "é", "v"*65, "blue\n", None):
            with self.subTest(bad=bad):
                self.invalid(request({**RIB, "vrf": bad}))
                self.invalid(request({**PAIR, "source_vrf": bad}))
                self.invalid(request({**PAIR, "destination_vrf": bad}))

    def test_ipv4_is_literal_and_endpoint_scope_is_unicast(self):
        for item, key in ((ENDPOINT, "address"), (RIB, "destination"), (PAIR, "source_ip"),
                          (PAIR, "destination_ip")):
            for bad in (1, True, None, "192.0.2.05", " 192.0.2.5", "192.0.2.5 ", "192.0.2.5\n",
                        "::ffff:192.0.2.5", "192.0.2.5/24", "192.0.2.5%blue", "192.0.2.256",
                        "192.0.２.5", "host.name", "192.0.2.5:123", "0.0.0.0", "239.0.0.1",
                        "255.255.255.255"):
                with self.subTest(key=key, bad=bad):
                    self.invalid(request({**item, key: bad}))
        for bad in ("0.0.0.0", "239.0.0.1", "255.255.255.255", "127.0.0.1", "240.0.0.1"):
            self.invalid(request({**ENDPOINT, "address": bad}))
        data = validate_review_request(request({**RIB, "destination": "127.0.0.1"}))
        self.assertEqual(data["questions"][0]["destination"], "127.0.0.1")

    def test_duplicate_json_keys_rejected_at_existing_decoding_boundary(self):
        for raw in (
            b'{"schema":1,"schema":1,"questions":[{"id":"a","kind":"changes"}]}',
            b'{"schema":1,"questions":[{"id":"a","kind":"changes","id":"b"}]}',
        ):
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                validate_review_request(decode_json(raw))
