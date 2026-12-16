"""Headless lifecycle and real, local saved evidence checks for the native diagnostic."""

from dataclasses import FrozenInstanceError, replace
from hashlib import sha256
from pathlib import Path
from queue import SimpleQueue
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from relaymap import diagnostic_panel as panel
from relaymap.engine import Files, digest, encode, run
from relaymap.inventory import inventory, read_json
from tests.test_diagnostic_correlations import _capture, _SELECTION
from tests.test_diagnostic_report import model, model_v2

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"


def form(**update):
    return {"snapshot": "saved run", "snapshot_sha": "a" * 64, "request": "request.json", "request_sha": "b" * 64,
            "acl": "", "acl_sha": "", **update}


class DiagnosticPanelModel(unittest.TestCase):
    @staticmethod
    def projection(fixture):
        return panel._project(fixture, panel._make_action(form(
            snapshot_sha=fixture["snapshot_sha256"], request_sha=fixture["request_sha256"],
            acl="saved ACL display.txt", acl_sha=fixture["acl_display_sha256"],
        )))

    def test_v1_native_projection_unchanged_at_supported_schema(self):
        result = self.projection(model())
        wire = chr(0).join((result.heading, *result.tabs)).encode("utf-8")
        self.assertEqual(sha256(wire).hexdigest(), "32b550c5a6ae0ddf2f77b2b7564db45bfb4c2cbddb63132f1cfe2e0b5424c9aa")

    def test_v2_native_return_evidence_and_relation_never_promote_held_or_absent(self):
        for state, heading, relation in (
            ("recorded", "Recorded", "Matched saved observations"),
            ("held", "Held", "Inconclusive"),
            ("not_selected", "Not selected", "Not selected"),
        ):
            with self.subTest(state=state):
                output = self.projection(model_v2(state))
                overview, forward, ret, local, acl = output.tabs
                self.assertIn(f"Return FIB: {heading}", overview)
                self.assertIn(f"Return FIB — {heading}", local)
                self.assertIn(f"Return RIB and independently selected FIB: {relation}", local)
                self.assertIn("actual return delivery", acl)
                self.assertIn("no combined verdict", output.heading.casefold())
                self.assertNotIn("fabric-c", forward)
                if state != "not_selected":
                    self.assertIn("fabric-c", ret)
                    self.assertIn("Declared return start: fabric-b", local)
                    self.assertIn("Return lookup target IPv4: 192.0.2.1", local)
                    self.assertIn("scope default", local)
                    self.assertIn("one-based native result row 7", local)
                else:
                    self.assertNotIn("Return lookup target IPv4:", local)
                self.assertNotIn("INTERNAL RETURN BODY NOT TO PRINT", local)
        malformed = model_v2()
        malformed["layers"]["return_fib"]["evidence"]["vrf"] = "other"
        with self.assertRaises(ValueError):
            self.projection(malformed)

    def test_explicit_local_immutable_action_independent_pins_and_acl_pair(self):
        separate = panel._make_action(form(acl="ACL display.txt", acl_sha="C" * 64))
        self.assertEqual((separate.snapshot, separate.request, separate.acl),
                         (Path("saved run"), Path("request.json"), Path("ACL display.txt")))
        self.assertEqual((separate.snapshot_sha, separate.request_sha, separate.acl_sha),
                         ("a" * 64, "b" * 64, "c" * 64))
        with self.assertRaises(FrozenInstanceError):
            separate.request = Path("different.json")
        for update, message in (
            ({"acl": "ACL display.txt"}, "both"),
            ({"acl_sha": "c" * 64}, "both"),
            ({"snapshot_sha": "copied display"}, "Snapshot SHA-256"),
            ({"request_sha": "a" * 63}, "Request SHA-256"),
            ({"request": "request.txt"}, ".json"),
            ({"request": "https://example.test/request.json"}, "ordinary local"),
            ({"snapshot": "//example/share"}, "ordinary local"),
            ({"request": r"\\server\share\request.json"}, "ordinary local"),
            ({"request": r"folder\..\request.json"}, "ordinary local"),
        ):
            with self.subTest(update=update), self.assertRaisesRegex(ValueError, message):
                panel._make_action(form(**update))

    def test_frozen_operation_and_no_reuse_of_an_older_or_malformed_result(self):
        cycle = panel._Cycle()
        old = panel._View("Saved separately", ("text",) * len(panel._TABS))
        self.assertEqual(cycle.finish(old), (None, None))
        selected = cycle.begin(form())
        self.assertTrue(cycle.busy)
        self.assertIsNone(cycle.begin(form(request="other.json")))
        self.assertEqual(selected.request, Path("request.json"))
        self.assertEqual(cycle.finish(old), (old, old.heading))
        cycle.edit()
        self.assertIsNone(cycle.view)
        cycle.begin(form())
        cycle.edit()
        value, message = cycle.finish(old)
        self.assertIsNone(value)
        self.assertIn("exact new selection", message)
        cycle.begin(form())
        self.assertEqual(cycle.finish(panel._Failure("Failed"))[1], "Failed")
        self.assertFalse(cycle.busy)
        cycle.begin(form())
        value, reason = cycle.finish({"tabs": ["injected"]})
        self.assertIsNone(value)
        self.assertIn("did not return valid", reason)
        with self.assertRaises(ValueError):
            cycle.begin(form(request_sha="bad"))
        self.assertIsNone(cycle.view)

    def test_worker_does_not_leak_unknown_error_or_accept_an_unbound_result(self):
        action = panel._make_action(form())
        out = SimpleQueue()
        with patch.object(panel, "build_saved_diagnostic", return_value={"result": "reachable", "raw": "PRIVATE"}) as run:
            panel._worker(action, out)
            self.assertIsInstance(out.get_nowait(), panel._Failure)
            run.assert_called_once_with(action.snapshot, action.request, expected="a" * 64, expected_request="b" * 64,
                                        acl_display=None, expected_acl=None)
        with patch.object(panel, "build_saved_diagnostic", side_effect=ValueError("PRIVATE /home/example secret")):
            panel._worker(action, out)
            self.assertNotIn("PRIVATE", out.get_nowait().text)

    def test_click_path_locks_fields_and_only_passes_frozen_action_and_queue_to_worker(self):
        ui = panel._DiagnosticPanel.__new__(panel._DiagnosticPanel)
        ui.cycle, ui.events, ui.poll = panel._Cycle(), SimpleQueue(), None
        ui.fields = {key: Mock(get=Mock(return_value=value)) for key, value in form().items()}
        ui._fill, ui._lock, ui.status, ui.window = Mock(), Mock(), Mock(), Mock()
        ui.book, ui.pages, ui.run_button = Mock(), [Mock()], Mock()
        ui.window.after.return_value = "poll"
        with patch.object(panel, "Thread") as thread:
            self.assertEqual(ui.start(), "break")
            kwargs = thread.call_args.kwargs
            self.assertEqual(kwargs["target"], panel._worker)
            self.assertIsInstance(kwargs["args"][0], panel._Action)
            self.assertIs(kwargs["args"][1], ui.events)
            self.assertTrue(kwargs["daemon"])
            ui._lock.assert_called_once_with(True)
            self.assertEqual(ui.start(), "break")
            thread.assert_called_once()
            self.assertEqual(ui.close(), "break")
            ui.window.destroy.assert_not_called()
            self.assertEqual(ui.poll, "poll")
            ui._poll()
            self.assertTrue(ui.cycle.busy)
            ui.events.put(panel._View("Verified separate evidence", ("text",) * len(panel._TABS)))
            ui._poll()
            self.assertFalse(ui.cycle.busy)
            ui._lock.assert_called_with(False)
            ui.pages[0].focus_set.assert_called_once()


class ShippedSavedDiagnostic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = TemporaryDirectory(prefix="RelayMap native saved diagnostic ")
        cls.addClassCleanup(temp.cleanup)
        cls.root = root = Path(temp.name)
        cls.saved = root / "Saved fictional network"
        cls.request = LAB / "diagnostic-request.json"
        cls.acl = LAB / "diagnostic-acl.txt"
        with patch("socket.socket", side_effect=AssertionError("only local saved evidence")):
            snap = run(inventory(read_json(LAB / "diagnostic-network.json")), Files(LAB / "diagnostic-network"), cls.saved)
            cls.literal_source, cls.special, special_snapshot = _capture(root, "Saved literal egress sample")
            cls.literal_inventory = special_snapshot["inventory"]
            cls.special_pin = digest(encode(special_snapshot))
        cls.action = panel._make_action(form(snapshot=str(cls.saved), snapshot_sha=digest(encode(snap)),
                                            request=str(cls.request), request_sha=digest(cls.request.read_bytes()),
                                            acl=str(cls.acl), acl_sha=digest(cls.acl.read_bytes())))

    @staticmethod
    def execute(action):
        out = SimpleQueue()
        with (patch("socket.socket", side_effect=AssertionError("diagnostic may not connect")),
              patch("subprocess.Popen", side_effect=AssertionError("diagnostic may not start a process"))):
            panel._worker(action, out)
        return out.get_nowait()

    def test_real_pinned_layer_receipts_return_held_and_model_independent_with_no_writes(self):
        snapshot = {f: digest(f.read_bytes()) for f in self.saved.rglob("*") if f.is_file()}
        before = sorted(self.root.iterdir())
        out = self.execute(self.action)
        self.assertIsInstance(out, panel._View)
        overview, fw, ret, local, acl = out.tabs
        self.assertIn("No combined verdict", out.heading)
        self.assertIn("4 recorded · 1 held · 0 not selected · 1 modeled only", overview)
        self.assertIn("Forward RIB: Recorded", overview)
        self.assertIn("Return RIB: Held", overview)
        self.assertIn("ports do not enter RIB lookup", overview)
        self.assertIn("Vlan10", fw)
        self.assertIn("one-based native result row", fw)
        self.assertNotIn("Eth1/2", fw)
        self.assertIn("Return RIB — Held", ret)
        self.assertNotIn("Modeled deny", ret)
        self.assertIn("BLK", local)
        self.assertIn("Eth1/2", local)
        self.assertIn("Forward RIB and selected FIB: Matched saved observations", local)
        self.assertIn("Forward branch and detailed LLDP: Inconclusive", local)
        self.assertIn("physical lines in saved reply", local)
        self.assertIn("Raw-route source guard: Not needed", local)
        self.assertIn("Modeled deny", acl)
        self.assertIn("Physical line in the separate ACL display: 2", acl)
        self.assertIn("ACL attachment, enforcement, NAT, and actual packet treatment are not established", acl)
        self.assertIn(self.action.acl_sha, acl)
        self.assertNotIn(str(self.saved), "\n".join(out.tabs))
        self.assertEqual(snapshot, {f: digest(f.read_bytes()) for f in self.saved.rglob("*") if f.is_file()})
        self.assertEqual(before, sorted(self.root.iterdir()))

    def test_each_real_bad_independent_pin_fails_and_missing_plus_held_acl_stay_distinct(self):
        for key, title in (("snapshot_sha", "Snapshot"), ("request_sha", "Request"), ("acl_sha", "ACL")):
            result = self.execute(replace(self.action, **{key: "0" * 64}))
            self.assertIsInstance(result, panel._Failure)
            self.assertIn(title + " SHA-256 did not match", result.text)
        self.assertIsInstance(self.execute(replace(self.action, acl=None, acl_sha=None)), panel._Failure)
        request = read_json(self.request)
        request["acl"]["sequences"] = [10, 30]
        with TemporaryDirectory() as folder:
            detached = Path(folder) / "wrong but pinned question.json"
            detached.write_bytes(encode(request))
            result = self.execute(replace(self.action, request=detached, request_sha=digest(detached.read_bytes())))
        self.assertIsInstance(result, panel._View)
        self.assertIn("Independent ACL model: Held", result.tabs[0])
        self.assertNotIn("Modeled deny", result.tabs[-1])

    def test_actual_literal_qualified_links_do_not_promote_return_direction(self):
        with TemporaryDirectory() as folder:
            detached = Path(folder) / "reviewed literal question.json"
            detached.write_bytes(encode({"schema": 1, **_SELECTION}))
            out = self.execute(replace(self.action, snapshot=self.special, snapshot_sha=self.special_pin,
                                       request=detached, request_sha=digest(detached.read_bytes()),
                                       acl=None, acl_sha=None))
        self.assertIsInstance(out, panel._View)
        self.assertIn("Return RIB: Held", out.tabs[0])
        self.assertIn("Independent ACL model: Not selected", out.tabs[0])
        self.assertIn("qualified in this saved scope", out.tabs[3].casefold())
        self.assertIn("Forward branch and detailed LLDP: Matched saved observations", out.tabs[3])
        self.assertIn("Source hop 1", out.tabs[3])
        self.assertNotIn("Modeled deny", out.tabs[-1])


    def test_real_raw_route_conflict_withholds_both_links_but_not_independent_layers(self):
        with TemporaryDirectory() as folder:
            local = Path(folder)
            raw = local / "contradictory route input"
            copytree(self.literal_source, raw)
            table = raw / "fabric-a" / "routes.txt"
            data = table.read_bytes()
            old = b"198.51.100.0/24, ubest/mbest: 1/0"
            self.assertIn(old, data)
            table.write_bytes(data.replace(old, b"198.51.100.0/24, ubest/mbest: 2/0", 1))
            saved = local / "new sealed contradiction"
            snap = run(inventory({"devices": self.literal_inventory}), Files(raw), saved)
            question = local / "operator scope.json"
            question.write_bytes(encode({"schema": 1, **_SELECTION, "forward_fib": None}))
            outcome = self.execute(replace(self.action, snapshot=saved, snapshot_sha=digest(encode(snap)),
                                           request=question, request_sha=digest(question.read_bytes()),
                                           acl=None, acl_sha=None))
        self.assertIsInstance(outcome, panel._View)
        self.assertIn("Forward RIB: Recorded", outcome.tabs[0])
        self.assertIn("Detailed LLDP: Recorded", outcome.tabs[0])
        self.assertIn("Local port and VLAN: Recorded", outcome.tabs[0])
        self.assertIn("Forward FIB: Not selected", outcome.tabs[0])
        local_checks = outcome.tabs[3]
        self.assertIn("Forward branch and detailed LLDP: Inconclusive", local_checks)
        self.assertIn("Forward egress and selected local port: Inconclusive", local_checks)
        self.assertIn("Raw-route source guard: Inconclusive", local_checks)
        self.assertIn("declared_count_mismatch", local_checks)
        self.assertNotIn("Matched saved observations", local_checks)


class NativeOnly(unittest.TestCase):
    def test_open_reuses_owned_window_and_never_starts_read(self):
        import tkinter as tk

        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"No Tk display ({type(exc).__name__})")
        self.addCleanup(root.destroy)
        root.update()
        with patch.object(panel, "build_saved_diagnostic") as build:
            first = panel.open_reachability_diagnostic(root)
            self.assertIs(first, panel.open_reachability_diagnostic(root))
            view = root._relaymap_diagnostic_panel
            self.assertFalse(view.cycle.busy)
            self.assertEqual(view.pages[0].get("1.0", "end-1c"), panel._EMPTY)
            view.close()
            self.assertFalse(first.winfo_exists())
            self.assertFalse(hasattr(root, "_relaymap_diagnostic_panel"))
            build.assert_not_called()
