"""TLS loopback with an ephemeral CA and a synthetic token. No external contacts."""

import copy
import json
import queue
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop, manager_desktop
from relaymap.engine import digest, encode, verify
from relaymap.manager_analysis import observations
from relaymap.manager_capture import collect
from relaymap.manager_contract import DEVICES, PATHS, path, proposal
from relaymap.manager_input import Failed, Manager
from tests.manager_samples import (
    DRAFT,
    HOST,
    PLAN,
    SAMPLE,
    SYSTEMS,
    TOKEN,
    responses,
    server,
)
from tests.test_scheduling import cli
from tests.test_vendor_api import make_cert

INVENTORY = PATHS[DEVICES]
FIRST = SYSTEMS[0]
FIRST_GET = path(DRAFT, "interfaces", FIRST)


def clear(root):
    for file in root.rglob("*"):
        if file.is_file():
            assert TOKEN.encode() not in file.read_bytes(), file


class ManagerHTTPS(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.ctx, self.ca = make_cert(self.base)
        self.out = self.base / "run"
        self.replies = responses()

    def execute(self, answer, *, folder=None, scope=DRAFT, cert=None):
        output = folder or self.out
        with server(cert or self.ctx, answer) as (port, calls):
            selected = replace(scope, manager=HOST, port=port)
            source = Manager(selected, TOKEN, ca_file=self.ca, timeout=6)
            result = collect(selected, source, output)
        self.assertIsNone(source._token)
        clear(output)
        self.assertEqual(verify(output), result)
        return result, calls

    def test_inventory_then_twelve_gets_agree_with_review_and_saved_bytes(self):
        state, calls = self.execute(self.replies.__getitem__)
        expected = [
            INVENTORY,
            *[entry["path"] for entry in proposal(DRAFT)["conditional"]],
        ]
        self.assertEqual(len(calls), 13)
        self.assertEqual([req[0] for req in calls], expected)
        self.assertTrue(
            all(r[1:] == (True, "application/json", None, None, None) for r in calls)
        )
        self.assertEqual([d["name"] for d in state["devices"]], list(SYSTEMS))
        self.assertEqual(
            (state["manager"]["unselected"], state["manager"]["incomplete"]), (1, False)
        )
        self.assertTrue(all(not d["session"]["attempted"] for d in state["devices"]))
        for receipt, wire in zip(state["manager"]["receipts"], calls, strict=True):
            self.assertEqual(receipt["path"], wire[0])
            self.assertEqual(receipt["response_sha256"], digest(self.replies[wire[0]]))
            self.assertEqual(receipt["http_status"], 200)
        report = observations(state)
        self.assertEqual((report["reciprocal_pairs"], report["mirrored_pairs"]), (3, 2))
        self.assertEqual(report["reasons"]["peer_not_in_view"], 4)
        self.assertFalse(report["control_connections_history"])

    def test_plan_and_raw_inventory_are_both_required_before_dispatch(self):
        with server(self.ctx, self.replies.__getitem__) as (port, calls):
            scope = replace(DRAFT, manager=HOST, port=port)
            client = Manager(scope, TOKEN, ca_file=self.ca)
            self.addCleanup(client.close)
            stop = threading.Event()
            with self.assertRaises(Failed):
                client.authorize(self.replies[INVENTORY])
            with self.assertRaises(Failed):
                client.read(scope, "interfaces", FIRST, stop)
            with self.assertRaises(Failed):
                client.read(DRAFT, DEVICES, None, stop)
            self.assertFalse(calls)
            body, status = client.read(scope, DEVICES, None, stop)
            self.assertEqual(status, 200)
            with self.assertRaises(Failed):
                client.authorize(body + b" ")
            with self.assertRaises(Failed):
                client.read(scope, "interfaces", FIRST, stop)
            client.authorize(body)
            with self.assertRaises(Failed):
                client.authorize(body)
            for name, addr in [
                ("interfaces", SYSTEMS[-1]),
                ("bfd_sessions", FIRST),
                ("control_connections_history", FIRST),
                ("interfaces", "192.0.2.100"),
            ]:
                with self.assertRaises(Failed):
                    client.read(scope, name, addr, stop)
            client.read(scope, "interfaces", FIRST, stop)
            with self.assertRaises(Failed):
                client.read(scope, "interfaces", FIRST, stop)
            self.assertEqual([c[0] for c in calls], [INVENTORY, FIRST_GET])

    def test_unlisted_or_unconfirmed_devices_never_get_a_followup(self):
        data = copy.deepcopy(SAMPLE)
        del data["devices"][1]["reachability"]
        scope = replace(
            DRAFT, system_ips=(SYSTEMS[1], "192.0.2.170", "192.0.2.100", FIRST)
        )
        bodies = responses(data, scope)
        state, calls = self.execute(bodies.__getitem__, scope=scope)
        requested = [q[0] for q in calls]
        self.assertEqual(len(requested), 8)
        self.assertEqual(requested[0], INVENTORY)
        self.assertTrue(
            all("192.0.2.170" not in q and SYSTEMS[1] not in q for q in requested)
        )
        self.assertNotIn(path(scope, "bfd_sessions", "192.0.2.100"), requested)
        blocked = state["manager"]["withheld"]
        self.assertEqual(len(blocked), 9)
        self.assertEqual(
            {entry["reason"] for entry in blocked},
            {"not_an_edge", "system_not_observed", "manager_reachability_unconfirmed"},
        )
        self.assertTrue(state["manager"]["incomplete"])

    def test_denied_redirected_or_rate_limited_runs_do_not_repeat_or_continue(self):
        for status, code in (
            (401, "api_access_denied"),
            (403, "api_access_denied"),
            (302, "api_redirect"),
            (429, "rate_limited"),
        ):

            def respond(url, code=status):
                if url == INVENTORY:
                    return self.replies[url]
                return code, b"not retained", {"Location": "/", "Retry-After": "1"}

            with self.subTest(status=status):
                state, calls = self.execute(
                    respond, folder=self.base / f"status-{status}"
                )
                self.assertEqual([q[0] for q in calls], [INVENTORY, FIRST_GET])
                self.assertEqual(state["manager"]["halt"], code)
                self.assertEqual(len(state["manager"]["receipts"]), 2)
                self.assertIsNone(state["manager"]["receipts"][1]["response_sha256"])
                self.assertEqual(len(state["manager"]["withheld"]), 11)

    def test_certificate_mismatch_precedes_token_or_http_request(self):
        other, self.ca = make_cert(self.base, address="127.0.0.2")
        state, calls = self.execute(self.replies.__getitem__, cert=other)
        self.assertEqual(calls, [])
        self.assertEqual(state["manager"]["halt"], "certificate_rejected")
        self.assertFalse(list((self.out / "responses").iterdir()))

    def test_reflection_is_discarded_even_for_an_escaped_value(self):
        for escaped in (False, True):

            def respond(url, escape=escaped):
                if url == INVENTORY:
                    return self.replies[url]
                raw = json.loads(self.replies[url])
                raw["data"][0]["ifname"] = TOKEN
                body = encode(raw)
                return body.replace(b"unit-", b"\\u0075nit-") if escape else body

            root = self.base / f"private-{escaped}"
            state, calls = self.execute(respond, folder=root)
            self.assertEqual([r[0] for r in calls], [INVENTORY, FIRST_GET])
            self.assertEqual(state["manager"]["halt"], "sensitive_manager_response")
            self.assertFalse((root / "responses" / "2.json").exists())

    def test_mixed_owners_in_one_response_prevent_all_rows_and_further_access(self):
        def respond(url):
            if url == INVENTORY:
                return self.replies[url]
            return encode(
                {"data": SAMPLE["interfaces"][FIRST] + SAMPLE["interfaces"][SYSTEMS[1]]}
            )

        state, calls = self.execute(respond)
        self.assertEqual(len(calls), 2)
        self.assertEqual(state["manager"]["halt"], "manager_owner_mismatch")
        self.assertEqual(state["devices"][0]["results"][1]["rows"], [])
        self.assertFalse((self.out / "responses" / "2.json").exists())

    def test_inventory_only_never_contacts_returned_addresses(self):
        scope = replace(DRAFT, tables=(), system_ips=())
        result, calls = self.execute(self.replies.__getitem__, scope=scope)
        self.assertEqual((len(calls), len(result["devices"])), (1, 4))
        self.assertFalse(result["manager"]["incomplete"])

    def test_cli_requires_expected_plan_before_prompt_and_does_not_use_the_demo_target(
        self,
    ):
        with patch(
            "relaymap.cli.getpass.getpass", side_effect=AssertionError("too early")
        ):
            self.assertEqual(
                cli("manager", "collect", PLAN, "--out", self.out), (1, None)
            )
        with server(self.ctx, self.replies.__getitem__) as (port, calls):
            scope = replace(DRAFT, manager=HOST, port=port)
            cfg = manager_desktop.save(scope, self.base / "selected.json")
            call = (
                "manager",
                "collect",
                cfg,
                "--ca-file",
                self.ca,
                "--out",
                self.out,
                "--plan-sha256",
            )
            with patch("relaymap.cli.getpass.getpass", return_value=TOKEN) as ask:
                self.assertEqual(cli(*call, "0" * 64), (1, None))
                ask.assert_not_called()
                self.assertFalse(self.out.exists())
                self.assertFalse(calls)
                valid = digest(encode(proposal(scope)))
                rc, summary = cli(*call, valid)
                self.assertEqual(
                    (rc, summary["receipts"], summary["requested"]), (0, 13, 15)
                )
                ask.assert_called_once()
        self.assertEqual(len(calls), 13)
        clear(self.out)

    def test_desktop_freezes_scope_and_rechecks_the_trust_input(self):
        with server(self.ctx, self.replies.__getitem__) as (port, calls):
            selected = replace(DRAFT, manager=HOST, port=port)
            path = manager_desktop.save(selected, self.base / "manager.json")
            request = (
                desktop.MANAGER,
                manager_desktop.LIVE,
                path,
                "",
                self.base,
                self.ca,
            )
            events = queue.Queue()
            desktop.worker(events, threading.Event(), request=request)
            message, plan = list(events.queue)[-1]
            self.assertEqual(message, "review")
            self.assertEqual(calls, [])
            self.assertIn(FIRST_GET, desktop.preview(plan))
            standard = self.ca.read_bytes()
            self.ca.write_bytes(standard + b"\n")
            events = queue.Queue()
            desktop.worker(events, threading.Event(), plan=plan, credentials=(TOKEN,))
            self.assertEqual(list(events.queue)[-1][0], "error")
            self.assertFalse(plan.output.exists())
            self.assertEqual(calls, [])
            self.ca.write_bytes(standard)
            path.write_bytes(encode(DRAFT.record()))
            events = queue.Queue()
            desktop.worker(events, threading.Event(), plan=plan, credentials=(TOKEN,))
            self.assertEqual(list(events.queue)[-1][0], "verified")
            self.assertEqual(len(calls), 13)
            self.assertEqual(verify(plan.output)["scope"], selected.record())
            clear(plan.output)


if __name__ == "__main__":
    unittest.main()
