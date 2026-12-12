"""Performance measurements are observations. Old receipts remain unknown."""

import tempfile
import time
import unittest
from itertools import count
from pathlib import Path
from unittest.mock import patch

from relaymap.acquire import interpret
from relaymap.engine import Files, encode, recover, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.timings import summarize
from tests.test_scheduling import CONFIG, LAB, cli


class TimingsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.fleet = inventory(read_json(LAB / "inventory.json"))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))

    def test_local_parse_delay_is_measured_separately_and_never_retimed(self):
        observed = []

        def slow(*args):
            if args[2] == "version":
                observed.append(args[2])
                time.sleep(0.018)
            return interpret(*args)

        out = self.root / "slow"
        with patch("relaymap.acquire.interpret", side_effect=slow):
            snap = run(self.fleet[:1], Files(LAB / "before"), out)
        self.assertEqual(observed, ["version"])
        result = summarize(snap, "core-01", "version")
        (row,) = result["commands"]
        self.assertEqual(
            row["processing"]["body_bytes"],
            (out / "raw" / "0-version.bin").stat().st_size,
        )
        self.assertGreaterEqual(row["processing"]["parse_us"], 16000)
        self.assertEqual(row["processing"]["envelope_bytes"], 0)
        self.assertEqual(summarize(verify(out), "core-01", "version"), result)
        self.assertEqual(
            cli("timings", out, "--device", "core-01", "--dataset", "version"),
            (0, result),
        )
        self.assertEqual(cli("timings", out, "--device", "nonexistent"), (1, None))

    def test_one_high_resolution_counter_measures_all_direct_intervals(self):
        destination = self.root / "precise"
        with patch("relaymap.acquire.time", spec_set=["perf_counter_ns"]) as clock:
            clock.perf_counter_ns.side_effect = count(30_000_000_000, 1_932_123)
            snap = run(self.fleet[:1], Files(LAB / "before"), destination)
        for row in snap["devices"][0]["results"]:
            self.assertEqual(row["elapsed_ms"], 1)
            for key in ("capture_us", "parse_us", "table_us"):
                self.assertEqual(row["processing"][key], 1932)
        self.assertEqual(snap, verify(destination))

    def test_withheld_and_failed_tables_have_no_undelivered_processing(self):
        out = self.root / "partial"
        snap = run(self.fleet, Files(LAB / "after"), out)
        result = summarize(snap)
        self.assertEqual(result["current"]["requested"], 51)
        self.assertEqual(result["current"]["responses_measured"], 49)
        missing = [r for r in result["commands"] if r["processing"] is None]
        self.assertEqual(len(missing), 2)
        self.assertTrue(all(not r["sha256"] and r["status"] != "ok" for r in missing))
        self.assertEqual(cli("timings", out), (2, result))
        self.assertEqual(cli("timings", out, "--expected", "0" * 64), (1, None))
        route = self.root / "vrf"
        self.assertEqual(cli("routing-demo", "--out", route)[0], 2)
        status, data = cli("timings", route, "--dataset", "routes.AMBER")
        self.assertEqual(status, 2)
        self.assertIsNone(data["current"]["parse_us"])
        self.assertEqual(data["commands"][0]["delivery"], "not_sent")

    def test_parser_refusal_retains_processing_and_body_evidence(self):
        class Refused(Files):
            def collect(self, device, limit, stop):
                for key in device.datasets:
                    yield key, b"unrecognized text\n"

        snap = run(self.fleet[:1], Refused(self.root), self.root / "refused")
        self.assertEqual(verify(self.root / "refused"), snap)
        result = summarize(snap)
        self.assertEqual(cli("timings", self.root / "refused"), (2, result))
        for item in result["commands"]:
            self.assertEqual(item["status"], "failed")
            self.assertTrue(item["sha256"])
            self.assertEqual(
                item["processing"]["body_bytes"], len(b"unrecognized text\n")
            )
        self.assertEqual(
            result["current"]["responses_measured"], len(self.fleet[0].datasets)
        )

    def test_retained_timings_stay_out_of_fresh_totals(self):
        base = self.root / "base"
        parent = run(self.fleet, Files(LAB / "before"), base, limits=read_json(CONFIG))
        child = run(
            self.fleet,
            Files(LAB / "after"),
            self.root / "next",
            refresh=base,
            selected=("core-01", "border-01"),
        )
        data = summarize(child)
        self.assertEqual(
            (data["current"]["responses_measured"], data["earlier"]), (19, 32)
        )
        self.assertEqual(
            data["current"]["body_bytes"],
            sum(
                r["processing"]["body_bytes"]
                for d in child["devices"][:2]
                for r in d["results"]
            ),
        )
        first = summarize(parent, "floor-02", "version")
        old = summarize(child, "floor-02", "version")
        self.assertEqual(
            old["commands"][0]["processing"], first["commands"][0]["processing"]
        )
        self.assertEqual(old["commands"][0]["source_snapshot"], parent["id"])
        self.assertIsNone(old["current"]["acquisition_ms"])
        self.assertIsNone(old["current"]["body_bytes"])
        self.assertEqual(
            cli("timings", self.root / "next", "--device", "floor-02")[0], 2
        )

    def test_recovery_retains_only_completed_prefix_times(self):
        class Cut(Files):
            def collect(self, device, limit, stop):
                for key, value in super().collect(device, limit, stop):
                    yield key, value
                    raise InterruptedError

        with self.assertRaises(InterruptedError):
            run(self.fleet[:1], Cut(LAB / "before"), self.root / "cut")
        out = self.root / "salvage"
        recover(self.root / "cut", out)
        status, data = cli("timings", out)
        self.assertEqual((status, data["current"]["responses_measured"]), (2, 1))
        self.assertEqual(data["commands"][0]["basis"], "recovery")
        self.assertTrue(all(r["processing"] is None for r in data["commands"][1:]))

    def test_reject_invalid_processing_bytes_time_and_types(self):
        out = self.root / "modified"
        run(self.fleet[:1], Files(LAB / "before"), out)
        journal = out / "journal" / "0.json"
        original = journal.read_bytes()
        for key, wrong in [
            ("body_bytes", 0),
            ("envelope_bytes", 1),
            ("capture_us", True),
            ("parse_us", None),
            ("table_us", -1),
            ("extra", 1),
            ("parse_us", 10**17),
        ]:
            with self.subTest(key=key, value=wrong):
                data = read_json(journal)
                data["results"][0]["processing"][key] = wrong
                journal.write_bytes(encode(data))
                with self.assertRaisesRegex(ValueError, "processing|command times"):
                    verify(out)
                journal.write_bytes(original)
        data = read_json(journal)
        del data["results"][0]["processing"]
        journal.write_bytes(encode(data))
        with self.assertRaisesRegex(ValueError, "invalid session journal"):
            verify(out)

    def test_legacy_values_are_unknown_without_measured_records(self):
        historical = {
            "id": "old",
            "source": "files",
            "devices": [
                {
                    "name": "core-01",
                    "platform": "cisco_nxos",
                    "results": [
                        {"dataset": "version", "status": "ok", "sha256": "0" * 64}
                    ],
                }
            ],
        }
        data = summarize(historical)
        self.assertIsNone(data["current"]["parse_us"])
        self.assertIsNone(data["current"]["acquisition_ms"])
        self.assertIsNone(data["commands"][0]["processing"])
        with self.assertRaises(ValueError):
            summarize({**historical, "provider": "meraki"})


if __name__ == "__main__":
    unittest.main()
