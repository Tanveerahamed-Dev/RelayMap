"""Network transactions use ephemeral loopback only. No platform discovery by label."""

import queue
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import batch, batch_plan, desktop, gap_plan, ip_observations
from relaymap.editor import save_inventory
from relaymap.engine import SSH, Files, Network, run, verify
from relaymap.inventory import inventory
from relaymap.vendor_api import request_body
from tests.test_batch_desktop import WindowBase
from tests.test_campus_access import EDGE as PEER
from tests.test_campus_access import raw as sample
from tests.test_ip_interfaces import (
    CAPTURES,
    CONFIG,
    EDGE,
    GATEWAY,
    IOS,
    IP,
    IP_BYTES,
    NEXUS,
    VRF,
    VRF_BYTES,
)
from tests.test_route_limits_wire import nx_answer
from tests.test_transport import LOCAL, LocalShell
from tests.test_vendor_api import PASSWORD, USER, loopback, make_cert


class Captures(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pins = self.base / "keys"
        self.out = self.base / "capture"

    def capture(self, device, values):
        with LocalShell(values) as server:
            server.write_pins(self.pins)
            target = replace(device, host=LOCAL, port=server.port)
            result = run(
                [target], SSH(server.username, server.password, self.pins, 10), self.out
            )
            self.assertEqual(server.commands, list(values))
            self.assertEqual(server.auth_attempts, ["password"])
        with patch(
            "socket.socket", side_effect=AssertionError("replay cannot connect")
        ):
            self.assertEqual(verify(self.out), result)
        return result

    def test_exact_ssh_requests_only_and_unmodified_replies(self):
        self.assertEqual(EDGE.commands[IP], "show ip interface")
        self.assertEqual(EDGE.commands[VRF], "show ip vrf interfaces")
        output = self.capture(
            EDGE, {EDGE.commands[IP]: IP_BYTES, EDGE.commands[VRF]: VRF_BYTES}
        )
        results = output["devices"][0]["results"]
        self.assertEqual([item["delivery"] for item in results], ["sent", "sent"])
        self.assertEqual(results[0]["ipv4_context"][2]["scope_label"], "tunnel")
        for key, expected in ((IP, IP_BYTES), (VRF, VRF_BYTES)):
            self.assertEqual(
                (self.out / "raw" / ("0-" + key + ".bin")).read_bytes().rstrip(b"\r\n"),
                expected.rstrip(b"\r\n"),
            )
        data = ip_observations.observations(output)
        self.assertEqual(data["counts"]["conflicts"], 1)
        self.assertEqual(data["counts"]["agrees"], 1)

    def test_ambiguous_display_never_causes_fallback_or_another_request(self):
        d = replace(EDGE, datasets=("interface_detail", VRF))
        result = self.capture(
            d, {d.commands["interface_detail"]: IP_BYTES, d.commands[VRF]: VRF_BYTES}
        )
        physical, member = result["devices"][0]["results"]
        self.assertEqual(
            (physical["status"], physical["error"]),
            ("failed", "interface_layout_unconfirmed"),
        )
        self.assertEqual(physical["rows"], [])
        self.assertEqual(member["status"], "ok")
        self.assertFalse((self.out / "raw" / ("0-" + IP + ".bin")).exists())

    def test_reviewed_auto_branch_is_narrower_than_the_selected_profiles(self):
        (d,) = inventory(
            {
                "devices": [
                    {
                        "name": "Probe",
                        "host": "192.0.2.2",
                        "platform": "auto",
                        "branches": {IOS: [IP], "cisco_nxos": [IP]},
                    }
                ]
            }
        )
        result = self.capture(
            d,
            {
                d.commands["version"]: sample(PEER, "version"),
                EDGE.commands[IP]: IP_BYTES,
            },
        )
        chosen = result["devices"][0]
        self.assertEqual(chosen["platform"], IOS)
        self.assertEqual(chosen["datasets"], ["version", IP])
        self.assertEqual(chosen["results"][1]["command"], EDGE.commands[IP])
        self.assertNotEqual(chosen["results"][1]["command"], NEXUS.commands[IP])

    def test_nexus_only_uses_the_original_all_vrf_envelope(self):
        context, ca = make_cert(self.base)
        raw = (CAPTURES / NEXUS.name / (IP + ".txt")).read_bytes()
        with loopback(context, nx_answer({NEXUS.commands[IP]: raw})) as (
            port,
            requests,
        ):
            d = replace(NEXUS, host=LOCAL, transport="nxapi", port=port)
            result = run([d], Network(USER, PASSWORD, None, 10, ca_file=ca), self.out)
            self.assertEqual(
                [entry[3] for entry in requests], [request_body("nxapi", IP)]
            )
        self.assertEqual(verify(self.out), result)
        rows = ip_observations.observations(result)
        self.assertEqual(rows["counts"]["agrees"], 0)
        self.assertEqual([r["interface_vrf"] for r in rows["rows"]], ["BLUE", "BLUE"])
        self.assertTrue(all(r["state"] == "unconfirmed" for r in rows["rows"]))

    def test_unavailable_response_becomes_one_explicit_gap_and_one_proven_controller_free_assignment(
        self,
    ):
        missing = self.base / "missing"
        (missing / GATEWAY).mkdir(parents=True)
        (missing / GATEWAY / (VRF + ".txt")).write_bytes(VRF_BYTES)
        input_path = self.base / "selection.json"
        save_inventory([EDGE.record()], input_path)
        with patch("socket.socket", side_effect=AssertionError("offline")):
            run([EDGE], Files(missing), self.out)
            pin = (self.out / "snapshot.sha256").read_text().strip()
            planned = gap_plan.plan(input_path, self.out, expected=pin)
            self.assertEqual(planned.job.devices[0].datasets, (IP,))
            self.assertEqual(planned.job.method, "files")
            job = {
                "name": "Branch",
                "type": "devices",
                "plan": str(CONFIG),
                "files": str(CAPTURES),
            }
            plan = batch_plan.compile_plan({"parallel": 1, "jobs": [job]}, self.base)
            result = batch.collect(plan, self.base / "bundle")
            self.assertEqual(result, batch.verify_batch(self.base / "bundle"))
            self.assertEqual(result["summary"]["parsed"], 3)

    def test_worker_and_cancel_do_not_connect(self):
        for stopped in (True, False):
            events = queue.Queue()
            stop = threading.Event()
            if stopped:
                stop.set()
            with patch("socket.socket", side_effect=AssertionError("offline")):
                desktop.worker(
                    events, stop, request=(desktop.IP_DEMO, False, "", str(self.base))
                )
            messages = []
            while not events.empty():
                messages.append(events.get_nowait())
            if stopped:
                self.assertEqual(messages[-1][0], "error")
                self.assertFalse(list(self.base.iterdir()))
            else:
                self.assertEqual(messages[-1][0], "verified")
                path, parsed, total = messages[-1][1]
                self.assertEqual((parsed, total), (3, 3))
                self.assertEqual(
                    ip_observations.observations(verify(path))["counts"]["interfaces"],
                    8,
                )


class Window(WindowBase):
    def test_device_view_and_ip_demo_switch_back_without_stale_controls(self):
        app = self.app
        app.select(desktop.IP_DEMO)
        self.root.update()
        self.assertEqual(app.action.cget("text"), "Run example")
        self.assertEqual([i for i, w in enumerate(app.fields) if w[0].grid_info()], [4])
        self.assertLessEqual(
            app.action.winfo_rooty() + app.action.winfo_height(),
            self.root.winfo_rooty() + self.root.winfo_height(),
        )
        self.assertFalse(app.batch_picker.grid_info() or app.gap_picker.grid_info())
        app.start()
        self.finish()
        self.assertIn("3/3", app.status.cget("text"))
        (folder,) = list(self.home.iterdir())
        self.open.assert_called_once_with((folder / "report.html").as_uri())
        self.assertEqual(
            ip_observations.observations(verify(folder))["counts"]["conflicts"], 1
        )
        app.select(desktop.RAW)
        self.assertNotEqual(app.action.cget("text"), "Run example")
