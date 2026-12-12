"""Verify source isolation, multiset changes and time-aware history aggregation."""

import io
import json
import os
import shutil
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from relaymap import history
from relaymap.cli import main
from relaymap.editor import read_inventory
from relaymap.engine import Files, digest, encode, run, verify
from relaymap.inventory import Device, read_json
from relaymap.meraki_capture import collect
from relaymap.meraki_contract import DEVICES, parse_scope
from relaymap.meraki_input import Responses
from relaymap.pages import PAGE_ROWS
from tests.test_catalog import NX
from tests.test_meraki_contract import DEMO
from tests.test_pages import macs

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "examples" / "lab"


def copy_files(source, dest):
    shutil.copytree(source, dest)


class HistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.demo = Path(temp.name) / "demo"
        with patch("socket.socket", side_effect=AssertionError("no network")):
            cls.model = history.demo(cls.demo)
        cls.source = cls.demo / "snapshots"
        cls.first = cls.source / "01-baseline"
        cls.refresh = cls.source / "02-selective"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.inputs = self.root / "snapshots"
        self.inputs.mkdir()
        self.output = self.root / "history"
        self.enterContext(
            patch(
                "socket.socket",
                side_effect=AssertionError("cannot open a network connection"),
            )
        )
        self.enterContext(
            patch(
                "getpass.getpass",
                side_effect=AssertionError("history cannot prompt for secrets"),
            )
        )

    def cli(self, *args, status=0):
        with (
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as error,
        ):
            rc = main(["history", *(str(a) for a in args)])
        self.assertEqual(rc, status, error.getvalue())
        return json.loads(out.getvalue()) if out.getvalue() else None

    def synthetic(self, output, *, host="192.0.2.4", name="edge", raw=NX, run_id=None):
        folder = self.root / "example" / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "version.txt").write_bytes(raw)
        device = Device(name, host, "cisco_nxos", ("version",))
        if run_id:
            with patch(
                "relaymap.engine.uuid.uuid4", return_value=SimpleNamespace(hex=run_id)
            ):
                return run([device], Files(folder.parent), output)
        return run([device], Files(folder.parent), output)

    def test_five_run_demo_rescans_exactly_and_has_no_absolute_paths(self):
        model = history.verify_history(
            self.demo, source=self.source, expected=digest(encode(self.model))
        )
        self.assertEqual(model, self.model)
        self.assertEqual(
            (
                model["candidates"],
                len(model["runs"]),
                model["endpoints"],
                model["issues"],
            ),
            (5, 5, 6, []),
        )
        self.assertEqual([r["parsed"] for r in model["runs"]], [51, 19, 49, 10, 51])
        self.assertEqual(model["runs"][1]["parent"]["state"], "matched")
        self.assertEqual(model["runs"][1]["states"], {"retained": 4, "complete": 2})
        self.assertEqual(model["runs"][3]["states"]["not_observed"], 5)
        for file in ("report.html", "history.json"):
            data = (self.demo / file).read_bytes()
            self.assertNotIn(str(self.demo).encode(), data)
            self.assertNotIn(b"show ip route", data)
            self.assertNotIn(b"Cisco Nexus Operating System (NX-OS) Software", data)
        result = self.cli("verify", self.demo)
        self.assertFalse(result["sources_replayed"])
        self.assertEqual(result["partial_or_mixed_runs"], 3)
        self.assertTrue(
            self.cli(
                "verify",
                self.demo,
                "--source",
                self.source,
                "--expected",
                result["sha256"],
            )["sources_replayed"]
        )

    def test_lookup_counts_only_new_responses_and_does_not_turn_unobserved_into_failure(
        self,
    ):
        found = self.cli("trace", self.demo, "floor-01")
        self.assertEqual(found["matches"], 1)
        (row,) = found["series"]
        self.assertEqual(row["listed_runs"], 5)
        self.assertEqual(row["processed_runs"], 3)
        self.assertIsNone(row["last_accepted_run"])
        statuses = [d["status"] for d in row["observations"]]
        self.assertEqual(
            statuses, ["complete", "retained", "complete", "not_observed", "complete"]
        )
        self.assertEqual(
            row["observations"][0]["last_response"],
            row["observations"][1]["last_response"],
        )
        self.assertEqual(self.cli("trace", self.demo, "192.0.2.11"), found)
        self.assertEqual(
            self.cli("trace", self.demo, "no-such-device", status=2)["matches"], 0
        )
        self.cli("trace", self.demo, "", status=1)

    def test_mixed_inputs_retain_distinct_slots_for_overlapping_ids_and_addresses(self):
        copy_files(self.first, self.inputs / "campus")
        run(
            read_inventory(ROOT / "examples" / "routing" / "inventory.json"),
            Files(ROOT / "examples" / "routing" / "responses"),
            self.inputs / "routes",
        )
        controller = parse_scope(read_json(DEMO / "scope.json"))
        collect(controller, Responses(DEMO / "responses"), self.inputs / "dashboard")
        model = history.build(self.inputs, self.output)
        self.assertEqual(model["endpoints"], 14)
        self.assertEqual(
            {r["family"] for r in model["runs"]}, {"files", "meraki_files"}
        )
        for address in ("192.0.2.1", "192.0.2.10"):
            matched = history.trace(model, address)
            self.assertEqual(matched["matches"], 2)
            self.assertTrue(
                all("shared_address" in item["flags"] for item in matched["series"])
            )
        self.assertEqual(history.trace(model, "campus-core")["matches"], 2)
        controller_run = next(r for r in model["runs"] if r["family"] == "meraki_files")
        self.assertEqual(controller_run["requests"], 18)
        self.assertEqual(controller_run["controller_issues"], 3)
        self.assertEqual(
            [d["availability"] for d in controller_run["devices"]],
            ["online", "alerting", "online", None],
        )
        self.assertEqual(history.verify_history(self.output), model)
        with self.assertRaisesRegex(ValueError, "same input family"):
            history.compare_sources(
                self.inputs, model["runs"][0], controller_run, self.root / "mixed"
            )

    def test_same_snapshot_copy_counted_once_damaged_unsealed_and_unrelated_data_excluded(
        self,
    ):
        for key in ("first", "copy", "corrupt"):
            copy_files(self.first, self.inputs / key)
        (self.inputs / "corrupt" / "raw" / "0-version.bin").write_bytes(
            b"do not disclose this input"
        )
        (self.inputs / "cut").mkdir()
        (self.inputs / "cut" / "plan.json").write_text("{}", encoding="utf8")
        (self.inputs / "unrelated").mkdir()
        copy_files(self.refresh, self.inputs / "unrelated" / "not-a-recognized-lab")
        status = self.cli("build", self.inputs, "--out", self.output, status=2)
        self.assertEqual((status["candidates"], status["verified"]), (4, 1))
        self.assertEqual(
            {i["reason"] for i in status["issues"]},
            {"unsealed", "duplicate_copy", "verification_failed"},
        )
        self.assertNotIn(b"do not disclose", (self.output / "report.html").read_bytes())
        self.assertEqual(
            history.verify_history(self.output, source=self.inputs)["endpoints"], 6
        )

    def test_conflicting_ids_and_their_dependents_are_excluded_without_first_wins(self):
        copy_files(self.first, self.inputs / "01")
        copy_files(self.refresh, self.inputs / "02")
        same_id = self.model["runs"][0]["id"]
        replacement = self.synthetic(self.inputs / "03", run_id=same_id)
        self.assertEqual(verify(self.inputs / "03")["id"], same_id)
        self.assertNotEqual(
            digest(encode(replacement)), self.model["runs"][0]["sha256"]
        )
        model = history.build(self.inputs, self.output)
        self.assertEqual(model["runs"], [])
        self.assertEqual(model["endpoints"], 0)
        self.assertEqual(
            [i["reason"] for i in model["issues"]],
            ["id_conflict", "id_conflict", "parent_conflict"],
        )
        self.assertEqual(history.verify_history(self.output), model)

    def test_missing_parent_is_unknown_and_replacement_with_same_id_is_not_trusted(
        self,
    ):
        copy_files(self.refresh, self.inputs / "child")
        standalone = history.scan(self.inputs)
        self.assertEqual(
            standalone["issues"],
            [{"folder": "child", "reason": "parent_outside_history"}],
        )
        self.assertEqual(standalone["runs"][0]["parent"]["state"], "outside_history")
        self.synthetic(self.inputs / "proposed", run_id=self.model["runs"][0]["id"])
        changed = history.scan(self.inputs)
        self.assertEqual([r["folder"] for r in changed["runs"]], ["proposed"])
        self.assertEqual(
            changed["issues"], [{"folder": "child", "reason": "parent_conflict"}]
        )

    def test_digest_trust_and_source_revalidation_have_different_meanings(self):
        snap = self.synthetic(self.inputs / "capture")
        model = history.build(self.inputs, self.output)
        entry = model["runs"][0]
        self.assertEqual(history.resolve_source(self.inputs, entry)[1], snap)
        with self.assertRaises(ValueError):
            history.resolve_source(self.inputs, {**entry, "folder": "../escape"})
        with self.assertRaises(ValueError):
            history.resolve_source(self.inputs, {**entry, "family": "live"})
        (self.inputs / "capture" / "report.html").write_text("changed", encoding="utf8")
        self.assertEqual(history.verify_history(self.output), model)
        with self.assertRaisesRegex(ValueError, "differs"):
            history.verify_history(self.output, source=self.inputs)
        with self.assertRaises(ValueError):
            history.resolve_source(self.inputs, entry)
        with self.assertRaisesRegex(ValueError, "digest"):
            history.verify_history(self.output, expected="f" * 64)
        with self.assertRaises(FileExistsError):
            history.build(self.inputs, self.output)

    def test_report_digest_model_tampering_and_structural_inconsistency_are_rejected(
        self,
    ):
        self.synthetic(self.inputs / "capture")
        model = history.build(self.inputs, self.output)
        page = self.output / "report.html"
        page.write_text("changed", encoding="utf8")
        with self.assertRaisesRegex(ValueError, "report differs"):
            history.verify_history(self.output)
        (self.output / "history.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "digest"):
            history.verify_history(self.output)
        model["runs"][0]["current"] = 900
        body = encode(model)
        (self.output / "history.json").write_bytes(body)
        (self.output / "history.sha256").write_text(digest(body), encoding="ascii")
        page.write_bytes(history.render(model))
        with self.assertRaisesRegex(ValueError, "history structure"):
            history.verify_history(self.output)

    def test_history_honors_limits_cancellation_and_depth(self):
        with self.assertRaisesRegex(ValueError, "folder"):
            history.scan(self.inputs)
        self.synthetic(self.inputs / "a")
        self.synthetic(self.inputs / "b")
        stop = threading.Event()
        progress = []

        def first(n, total):
            progress.append((n, total))
            stop.set()

        with self.assertRaises(InterruptedError):
            history.build(self.inputs, self.output, stop=stop, progress=first)
        self.assertEqual(progress, [(1, 2)])
        self.assertFalse(self.output.exists())
        with (
            patch.object(history, "MAX_RUNS", 1),
            self.assertRaises(history.CapacityError),
        ):
            history.scan(self.inputs)
        with (
            patch.object(history, "MAX_DEVICES", 1),
            self.assertRaises(history.CapacityError),
        ):
            history.build(self.inputs, self.output)
        self.assertFalse(self.output.exists())
        with (
            patch.object(history, "MAX_HISTORY", 20),
            self.assertRaises(history.CapacityError),
        ):
            history.build(self.inputs, self.output)
        self.assertFalse(self.output.exists())

    def test_recognized_labs_auto_detected_and_full_comparison_reverified(self):
        folder = self.inputs / "pair"
        folder.mkdir()
        (folder / "workspace.json").write_bytes(b"{}")
        copy_files(self.first, folder / "before")
        copy_files(self.refresh, folder / "after")
        before, after = history.scan(self.inputs)["runs"]
        self.assertEqual(
            [before["folder"], after["folder"]], ["pair/before", "pair/after"]
        )
        report = history.compare_sources(self.inputs, before, after, self.output)
        self.assertEqual(report["lineage"]["retained_verified"], 4)
        self.assertEqual(report["changes"]["not_refreshed"], 32)
        with self.assertRaises(ValueError):
            history.compare_sources(self.inputs, after, before, self.root / "swapped")
        with self.assertRaises(ValueError):
            history.compare_sources(self.inputs, before, before, self.root / "same")
        (folder / "after" / "snapshot.json").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            history.compare_sources(self.inputs, before, after, self.root / "mutated")
        self.assertFalse((self.root / "mutated").exists())

    def test_comparison_fingerprints_retain_duplicates_but_ignore_row_and_field_order(
        self,
    ):
        x = {"device": "first", "models": ["A", "B"]}
        y = {"device": "second", "models": ["C"]}
        digest_rows = history._normalized_digest
        self.assertEqual(
            digest_rows([x, y]), digest_rows([y, dict(reversed(list(x.items())))])
        )
        self.assertNotEqual(digest_rows([x, y]), digest_rows([x, y, x]))
        self.assertNotEqual(
            digest_rows([x, y]), digest_rows([{**x, "models": ["B", "A"]}, y])
        )
        root = self.root / "raw" / "edge"
        root.mkdir(parents=True)
        (root / "mac.txt").write_bytes(macs(PAGE_ROWS + 2))
        device = Device("edge", "192.0.2.18", "cisco_ios", ("mac",))
        snap = run([device], Files(root.parent), self.inputs / "paged")
        expected = digest_rows(snap["devices"][0]["results"][0]["rows"])
        entry = history.scan(self.inputs)["runs"][0]["devices"][0]["tables"][0]
        self.assertEqual(
            (entry["count"], entry["rows_sha256"]), (PAGE_ROWS + 2, expected)
        )

    def test_new_observed_serial_for_one_endpoint_requires_review(self):
        native = (LAB / "before" / "core-01" / "version.txt").read_bytes()
        assigned = history.summarize(
            self.synthetic(self.inputs / "one", raw=native), "one"
        )
        self.assertTrue(assigned["devices"][0]["serials"])
        serial = assigned["devices"][0]["serials"][0]
        self.synthetic(
            self.inputs / "two", raw=native.replace(serial.encode(), b"SIMCORE0002")
        )
        model = history.scan(self.inputs)
        self.assertIn("serial_changed", model["bindings"][0]["flags"])
        self.assertNotIn("serial_unconfirmed", model["bindings"][0]["flags"])
        self.assertEqual(model["endpoints"], 1)

    def test_missing_identity_evidence_is_uncertain_not_a_serial_change(self):
        native = (LAB / "before" / "core-01" / "version.txt").read_bytes()
        self.synthetic(self.inputs / "one", raw=native)
        self.synthetic(self.inputs / "two", raw=NX)
        model = history.scan(self.inputs)
        self.assertEqual(model["bindings"][0]["flags"], ["serial_unconfirmed"])
        self.assertEqual(model["endpoints"], 1)

    def test_trace_normalizes_literal_ipv6_without_mixing_collection_families(self):
        self.synthetic(self.inputs / "switch", host="2001:db8::45")
        scope = parse_scope(read_json(DEMO / "scope.json"))
        collect(scope, Responses(DEMO / "responses"), self.inputs / "controller")
        model = history.scan(self.inputs)
        traced = history.trace(model, "2001:0DB8:0000:0000:0000:0000:0000:0045")
        self.assertEqual(traced["matches"], 1)
        (row,) = traced["series"]
        self.assertEqual(row["family"], "files")
        self.assertEqual(len(row["observations"]), 1)
        self.assertEqual(row["observations"][0]["host"], "2001:db8::45")
        dashboard = history.trace(model, "DEMO-CORE-0001")
        self.assertEqual(dashboard["series"][0]["family"], "meraki_files")
        self.assertEqual(len(dashboard["series"][0]["observations"]), 1)

    def test_hardlinked_receipt_excluded_and_unverified_bytes_not_used(self):
        self.synthetic(self.inputs / "copy")
        os.link(self.inputs / "copy" / "snapshot.json", self.root / "extra")
        data = history.scan(self.inputs)
        self.assertEqual(data["runs"], [])
        self.assertEqual(data["issues"][0]["reason"], "verification_failed")

    def test_hostile_device_names_and_notes_stay_out_of_markup(self):
        mob = self.root / "mock"
        copy_files(DEMO / "responses", mob)
        file = mob / "DEMO-NORTH" / DEVICES / "1.json"
        records = read_json(file)
        records[0]["name"] = '</script><img src="https://bad.invalid/pixel">'
        records[0]["notes"] = "PRIVATE-TEST-ONLY"
        file.write_bytes(encode(records))
        collect(
            parse_scope(read_json(DEMO / "scope.json")),
            Responses(mob),
            self.inputs / "controller",
        )
        model = history.build(self.inputs, self.output)
        self.assertEqual(history.verify_history(self.output), model)
        text = (self.output / "report.html").read_text(encoding="utf8")
        self.assertNotIn("</script><img", text)
        self.assertNotIn("PRIVATE-TEST-ONLY", text)
        self.assertIn(r"\u003c/script\u003e", text)
        self.assertIn("default-src 'none'", text)
