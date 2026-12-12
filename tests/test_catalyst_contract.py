"""Pinned field contracts, fixed page sequence and no live defaults."""

import unittest
from dataclasses import replace
from unittest.mock import patch

from relaymap import catalyst_contract as api
from relaymap.catalyst_input import Center
from relaymap.checks import columns
from relaymap.engine import encode
from tests.catalyst_samples import ORDER, PIN, SCOPE, pages


class CatalystContract(unittest.TestCase):
    def test_plan_matches_dispatch_for_selected_maxima(self):
        plan = api.plan(SCOPE)
        self.assertEqual(plan["controller_version"], "2.3.7.9")
        self.assertEqual(plan["max_requests"], 10)
        self.assertEqual(plan["method"], "GET")
        self.assertEqual(plan["plan_sha256"], PIN)
        self.assertEqual(plan["scope"], SCOPE.record())
        self.assertEqual(
            {k: len(v) for k, v in plan["projected"].items()},
            {"devices": 20, "interfaces": 20, "nodes": 11, "links": 13},
        )
        for key in ("devices", "interfaces", "catalyst_links"):
            self.assertEqual(
                columns(api.PROFILE, key),
                tuple(api.FIELDS["links" if key == "catalyst_links" else key]),
            )
        with self.assertRaises(ValueError):
            columns(api.PROFILE, "topology")
        human = pages()
        cursor = api.Cursor(SCOPE)
        for route, file in ORDER:
            request = cursor.pending
            self.assertEqual((request.path(), request.filename()), (route, file))
            cursor.consume(request, api.project(request.key, human[file]))
        self.assertIsNone(cursor.pending)
        self.assertIsNone(cursor.halt)
        self.assertTrue(cursor.topology_seen)
        self.assertEqual(cursor.stats["devices"]["pages"], 2)
        self.assertEqual(cursor.stats["interfaces"]["pages"], 3)
        self.assertEqual(sum(v["seen"] for v in cursor.stats.values()), 8)
        for key, v in {
            "controller": "192.0.2.202",
            "port": 9443,
            "page_size": 1,
            "max_devices": 3,
            "max_interfaces": 0,
            "topology": False,
        }.items():
            self.assertNotEqual(
                api.plan(replace(SCOPE, **{key: v}))["plan_sha256"], PIN
            )

    def test_scope_fails_closed_and_limits_noncanonical_values(self):
        default = api.parse_scope({"controller": "2001:db8::1"})
        self.assertFalse(default.topology)
        self.assertEqual(default.max_interfaces, 0)
        self.assertEqual(len(api.plan(default)["groups"]), 1)
        for bad in (
            {"port": False},
            {"port": 0},
            {"port": 65536},
            {"page_size": 0},
            {"page_size": 501},
            {"max_devices": True},
            {"max_devices": 4097},
            {"max_interfaces": 32769},
            {"max_interfaces": -1},
            {"page_size": 1, "max_devices": 509},
            {"topology": 1},
            {"controller": "https://example.invalid/"},
            {"controller": "127.0.0.1:1234"},
            {"controller": "::ffff:192.0.2.1"},
            {"controller": "0.0.0.0"},
            {"controller": "ff02::1"},
            {"path": api.PATHS["devices"]},
            {"token": "removed"},
        ):
            with self.subTest(fields=bad), self.assertRaises(ValueError):
                api.parse_scope({**SCOPE.record(), **bad})
        with patch("socket.socket", side_effect=AssertionError("no I/O")):
            for host in ("192.0.2.1", "198.51.100.99", "203.0.113.1", "2001:db8::1"):
                with self.assertRaisesRegex(ValueError, "simulation_address"):
                    Center(replace(SCOPE, controller=host), "fake-value")
            for token in (
                None,
                "",
                "token",
                "\r\nlocal-marker",
                "bad token",
                "z" * 8193,
            ):
                with self.assertRaises(ValueError):
                    Center(replace(SCOPE, controller="127.0.0.1"), token)

    def test_request_language_excludes_user_paths_offsets_and_method_overrides(self):
        for args in (
            (api.PATHS["devices"], "page", 1, 2),
            ("interfaces", "page", True, 4),
            ("interfaces", "page", 1, 0),
            ("devices", "page", 0, 1),
            ("devices", "page", 1, 501),
            ("devices", "page", 32769, 1),
            ("device_count", "after", 1, 3),
            ("topology", "after"),
            ("devices", "before"),
        ):
            with self.subTest(args=args), self.assertRaises(ValueError):
                api.Request(*args)
        cursor = api.Cursor(SCOPE)
        with self.assertRaises(ValueError):
            cursor.consume(api.Request("topology", "snapshot"), None)

    def test_count_json_and_projection_are_strict(self):
        for key, body, err in (
            ("device_count", b'{"response":1,"response":2}', "invalid_json"),
            ("device_count", b'{"response":true}', "invalid_count"),
            ("device_count", b'{"response":-1}', "invalid_count"),
            ("interface_count", b'{"response":1.0}', "invalid_count"),
            ("devices", b'{"response":[],"version":[]}', "invalid_envelope"),
            ("devices", b'{"response":{} }', "invalid_record_count"),
            ("devices", b'{"response":[{}]}', "invalid_id"),
            ("interfaces", b'{"response":[{"id":"","deviceId":"a"}]}', "invalid_id"),
            (
                "devices",
                b'{"response":[{"id":"a","interfaceCount":2}]}',
                "invalid_column",
            ),
            (
                "devices",
                b'{"response":[{"id":"a","lastUpdateTime":true}]}',
                "invalid_column",
            ),
            (
                "devices",
                b'{"response":[{"id":"a","lastUpdateTime":1e9000}]}',
                "invalid_number",
            ),
            (
                "interfaces",
                b'{"response":[{"id":"a","portName":"b\\n"}]}',
                "invalid_column",
            ),
            ("topology", b'{"response":{"nodes":[]}}', "invalid_topology"),
            ("devices", b'{"response":[],"token":null}', "sensitive_response"),
            ("devices", b'{"response":[],"next":false}', "invalid_envelope"),
            ("topology", b"\xff", "invalid_json"),
            ("device_count", b"", "response_limit"),
            ("devices", b"[" * 25 + b"]" * 25, "invalid_depth"),
        ):
            with self.subTest(reason=err), self.assertRaisesRegex(api.Refusal, err):
                api.project(key, body)
        row = {"id": "A", "lastUpdateTime": 510, "serialNumber": None}
        self.assertEqual(api.project("devices", encode({"response": [row]})), [row])
        self.assertEqual(
            api.project("devices", encode({"response": [{**row, "extra": 1}]})), [row]
        )
        with self.assertRaisesRegex(api.Refusal, "response_limit"):
            api.project("devices", b"x" * (api.MAX_FILE + 1))

    def test_requested_upper_boundary_has_finite_contiguous_cursor(self):
        scope = replace(SCOPE, page_size=500, max_devices=4096, max_interfaces=32768)
        state = api.Cursor(scope)
        total = 0
        seen = {"devices": 0, "interfaces": 0}
        while item := state.pending:
            total += 1
            if item.step == "snapshot":
                data = {"nodes": [], "links": []}
            elif item.step == "page":
                self.assertEqual(item.offset, seen[item.key] + 1)
                data = [
                    {"id": str(n)} for n in range(item.offset, item.offset + item.limit)
                ]
                seen[item.key] += len(data)
            else:
                data = (
                    scope.max_devices
                    if item.key == "device_count"
                    else scope.max_interfaces
                )
            state.consume(item, data)
        self.assertEqual((seen, total), ({"devices": 4096, "interfaces": 32768}, 80))
        self.assertEqual(scope.maximum(), total)
        self.assertIsNone(state.halt)

    def test_next_table_is_not_started_until_first_count_is_rechecked(self):
        state = api.Cursor(SCOPE)
        state.consume(state.pending, 0)
        self.assertEqual(
            (state.pending.key, state.pending.step), ("device_count", "after")
        )
        state.consume(state.pending, 0)
        self.assertEqual(state.halt, "no_inventory")
        self.assertIsNone(state.pending)

    def test_empty_interfaces_remain_counted_and_never_generate_a_page(self):
        state = api.Cursor(SCOPE)
        state.consume(state.pending, 1)
        state.consume(state.pending, [{"id": "A"}])
        state.consume(state.pending, 1)
        state.consume(state.pending, 0)
        self.assertEqual(
            (state.pending.key, state.pending.step), ("interface_count", "after")
        )
        state.consume(state.pending, 0)
        self.assertEqual(state.pending.key, "topology")
        self.assertEqual(state.stats["interfaces"]["pages"], 0)
