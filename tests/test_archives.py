"""End-to-end archive review, restoration and bounded collection selection."""

import contextlib
import gzip
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import archive_bundle as reports
from relaymap import archive_demo as demo
from relaymap import archive_jobs as jobs
from relaymap import archive_review as reader
from relaymap import archive_tables as tables
from relaymap import cli
from relaymap.archive_reader import decode, encoded, sha


class Local(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.sock = self.enterContext(
            patch("socket.socket", side_effect=AssertionError("no device access"))
        )
        self.prompt = self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("no prompts"))
        )
        self.old = self.base / "prior.tar"
        self.source = self.base / "latest.tar"
        self.report = self.base / "result"
        self.config = self.base / "config.json"
        data, parts, task, _ = demo._inputs(False)
        self.old.write_bytes(demo._pack(data, parts, task))
        self.key, self.parts, self.tasks, self.devices = demo._inputs(True)
        self.config.write_bytes(encoded({"devices": self.devices}))
        self.save()

    def tearDown(self):
        self.sock.assert_not_called()
        self.prompt.assert_not_called()

    def save(self):
        self.source.write_bytes(demo._pack(self.key, self.parts, self.tasks))

    def update(self, index, change):
        path, raw = self.parts[2 * index + 1]
        row = decode(raw)
        change(row)
        self.parts[2 * index + 1] = (path, encoded(row))

    def change_log(self, index, change):
        path, raw = self.parts[2 * index]
        entries = [decode(line) for line in gzip.decompress(raw).splitlines()]
        change(entries)
        self.parts[2 * index] = (path, demo._gzip(b"".join(map(encoded, entries))))

    def review(self):
        self.save()
        return reader.review(self.source).data

    def build(self, *, before=True, identify=False):
        self.save()
        self.prior = self.old if before else None
        self.receipt = reports.build(
            self.source, self.report, before=self.prior, identify=identify
        )
        self.pin = self.receipt["sha256"]
        self.verify()
        return decode((self.report / "archive.json").read_bytes())

    def verify(self):
        self.assertEqual(
            reports.verify(
                self.report, self.source, before=self.prior, expected=self.pin
            ),
            self.receipt,
        )

    def assign(self, mode, out=None, **extra):
        dest = out or self.base / mode

        def request(pin=None):
            return jobs.prepare(
                self.report,
                self.source,
                self.config,
                dest,
                mode,
                expected=self.pin,
                before=self.prior,
                assignment_sha256=pin,
                **extra,
            )

        result = request()
        self.assertEqual(request(result["sha256"]), result)
        return result


class Attribution(Local):
    def test_exact_public_setup_is_counted_without_becoming_a_table_or_session(self):
        from relaymap.inventory import PAGING

        def line(items):
            items[0]["command"]["name"] = PAGING["cisco_ios"]
            items[0]["error"] = {"message": "private-test-message"}

        self.change_log(1, line)
        self.change_log(2, line)
        result = self.build(before=False)
        data = result["sources"][0]
        (entry,) = data["published"]
        self.assertEqual(
            (entry["events"], entry["devices"], entry["errors"]), (2, 2, 2)
        )
        self.assertTrue(entry["session"])
        self.assertEqual(entry["request"], PAGING["cisco_ios"])
        self.assertTrue(entry["matrix"])
        self.assertEqual(data["summary"]["published"], 2)
        self.assertNotIn(
            b"private-test-message", (self.report / "coverage.csv").read_bytes()
        )
        self.assertNotIn(
            PAGING["cisco_ios"].encode(), (self.report / "events.csv").read_bytes()
        )

    def test_no_gateway_route_or_diagnostic_laundering(self):
        from relaymap.catalog import COMMANDS
        from tests.test_ios_gateway import DISPLAY

        def replace_one(items):
            command = items[0]["command"]
            name = COMMANDS["cisco_ios"]["routes"]
            command["name"] = name
            body = b"\r\n".join(DISPLAY).decode("ascii")
            command["responseRaw"] = name + "\r\n" + body + "\r\n" + command["prompt"]

        self.change_log(1, replace_one)
        entry = self.review()["devices"][1]["events"][0]
        self.assertEqual((entry["status"], entry["rows"]), ("default_gateway_only", 0))
        self.assertNotIn("rows_sha256", entry)
        self.assertNotIn("overlap", entry)

    def test_log_folder_is_not_authority(self):
        # The exact task and device paths agree even with a different alias.
        name, body = self.parts[2]
        moved = name.replace("192.0.2.11", "alias")
        self.assertNotEqual(moved, name)
        self.parts[2] = (moved, body)
        self.tasks[1]["logFile"] = self.tasks[1]["logFile"].replace(name, moved)
        self.update(1, lambda d: d.update(logFile=self.tasks[1]["logFile"]))
        current = self.review()["devices"][1]
        self.assertEqual(
            (current["state"], current["counts"]["parsed"]), ("tracked", 4)
        )

    def test_mismatched_task_is_visible_but_never_replayed(self):
        self.tasks[1]["status"] = "error"
        model = self.review()
        row = model["devices"][1]
        self.assertEqual(
            (row["state"], row["task_state"], row["device_state"]),
            ("task_conflict", "error", "ok"),
        )
        self.assertFalse(row["events"])
        self.assertEqual(row["tables"]["arp"]["rows"], 2)
        self.assertEqual(len(model["topology"]["links"]), 2)

    def test_ambiguous_identity_missing_host_foreign_task_and_log(self):
        self.update(0, lambda d: d.update(vTaskId=self.tasks[1]["_id"]))
        self.update(2, lambda d: d.update(vCollectId="different"))
        self.update(3, lambda d: d.update(ip=None))
        self.tasks[3]["ip"] = None
        data = self.review()
        self.assertEqual(
            [d["state"] for d in data["devices"]],
            ["shared_task", "shared_task", "foreign_task", "invalid_address"],
        )
        self.assertEqual(data["summary"]["parsed"], 0)
        self.assertEqual(data["topology"]["links"], [])

    def test_shared_member_does_not_belong_to_two_devices(self):
        same = self.tasks[0]["logFile"]
        self.tasks[1]["logFile"] = same
        self.update(1, lambda d: d.update(logFile=same))
        data = self.review()
        self.assertEqual(data["summary"]["states"]["shared_log"], 2)
        self.assertEqual(data["unreferenced_logs"], 1)

    def test_wrong_event_invalidates_whole_log_not_other_devices(self):
        self.change_log(0, lambda rows: rows[-1].update(host="192.0.2.99"))
        data = self.review()
        self.assertEqual(data["devices"][0]["log_error"], "session_identity_conflict")
        self.assertEqual(data["devices"][0]["counts"]["events"], 0)
        self.assertEqual(data["summary"]["with_rows"], 3)

    def test_repeated_entry_identity_never_becomes_two_independent_captures(self):
        self.change_log(1, lambda rows: rows.append(rows[0]))
        self.assertEqual(
            self.review()["devices"][1]["log_error"], "ambiguous_command_identity"
        )

    def test_duplicate_address_and_nonreciprocal_neighbors(self):
        def modify(d):
            d["l3Interfaces"] = [{"ipList": [{"ip": "192.0.2.11"}]}]
            d["neighbors"][0]["dstIntL2Name"] = "different"

        self.update(2, modify)
        self.update(3, lambda d: d["neighbors"][0].update(protocols=["cdp"]))
        topology = self.review()["topology"]
        self.assertEqual(topology["links"], [])
        self.assertEqual(topology["unpaired"]["multiple_owners"], 1)
        self.assertEqual(topology["unpaired"]["different_protocols"], 2)
        self.assertEqual(topology["considered"], 6)

    def test_duplicated_edges_are_not_reciprocal_proof(self):
        self.update(1, lambda d: d["neighbors"].append(d["neighbors"][0]))
        top = self.review()["topology"]
        self.assertEqual((len(top["links"]), top["unpaired"]["ambiguous_pair"]), (2, 3))

    def test_api_records_and_unknown_profiles_are_not_network_requests(self):
        self.update(0, lambda d: d.update(connType="api"))
        self.update(1, lambda d: d.update(versionDetail={}))
        data = self.review()
        self.assertEqual(
            [v["state"] for v in data["devices"][:2]], ["api_record", "unknown_family"]
        )
        self.assertEqual(data["devices"][1]["counts"]["unknown"], 5)
        self.assertEqual(data["devices"][0]["counts"]["matched"], 0)

    def test_neither_task_addresses_nor_log_messages_enter_masked_reports(self):
        secret = "INERT-LOG-CANARY"

        def messages(rows):
            rows[0]["message"] = secret
            rows[1]["error"] = {"message": secret}
            rows[2]["command"]["name"] = secret
            rows.append({"messageSubType": "cliInternal", "message": secret})
            rows.append({"messageSubType": "cliUi", "message": "</script><i>" + secret})

        self.change_log(0, messages)
        model = self.build(before=False)
        self.assertEqual(model["sources"][0]["summary"]["reported_errors"], 1)
        for p in self.report.iterdir():
            content = p.read_bytes()
            for forbidden in (
                secret.encode(),
                b"192.0.2.11",
                b"floor-01",
                b"example-task-",
                b"</script><i>",
            ):
                self.assertNotIn(forbidden, content, p.name)
        self.assertEqual(model["sources"][0]["devices"][0]["counts"]["unknown"], 1)

    def test_display_names_are_opt_in_and_port_values_remain_text(self):
        self.update(0, lambda d: d["devInfo"].update(hostname="</script><img>"))
        self.update(1, lambda d: d["neighbors"][0].update(srcIntL2Name="=untrusted"))
        self.update(0, lambda d: d["neighbors"][0].update(dstIntL2Name="=untrusted"))
        model = self.build(before=False, identify=True)
        self.assertEqual(model["sources"][0]["devices"][0]["label"], "192.0.2.1")
        self.assertIn(b"'=untrusted", (self.report / "links.csv").read_bytes())
        self.assertNotIn(b"</script><img>", (self.report / "report.html").read_bytes())


class Compare(Local):
    def test_no_cli_reader_does_not_erase_reciprocal_processed_records(self):
        # Keep the same task, record identities, addresses and port evidence.
        # This exact family has no key in the fixed public family index.
        def unmatched(d):
            d["versionDetail"] = {"vendor": "hp", "family": "arubacx"}

        self.update(1, unmatched)
        key, parts, tasks, _ = demo._inputs(False)
        one = decode(parts[3][1])
        unmatched(one)
        parts[3] = (parts[3][0], encoded(one))
        self.old.write_bytes(demo._pack(key, parts, tasks))
        data = self.build()
        for source in data["sources"]:
            item = source["devices"][1]
            self.assertEqual(item["state"], "unknown_family")
            self.assertIsNone(item["profile"])
            self.assertFalse(item["events"])
        result = data["comparison"]
        self.assertEqual(result["devices"]["paired"], 3)
        self.assertEqual(result["links"]["shared"], [[1, 1], [2, 2]])
        self.assertEqual(result["pairs"][1]["request_scope"], "no_reader")
        self.assertEqual(result["pairs"][1]["requests"], [])

    def test_different_unmapped_families_still_hold_the_link(self):
        self.update(
            1, lambda d: d.update(versionDetail={"vendor": "hp", "family": "comware"})
        )
        data = self.build()
        self.assertEqual(data["comparison"]["pairs"][1]["state"], "scope_changed")
        self.assertEqual(data["comparison"]["links"]["unpaired_earlier"], [1])

    def test_unattributed_log_is_not_an_earlier_only_request_or_link(self):
        self.update(1, lambda d: d.pop("vTaskId"))
        result = self.build()["comparison"]
        pair = result["pairs"][1]
        self.assertEqual(pair["later"], 2)
        self.assertEqual(pair["state"], "source_unverified")
        self.assertNotIn("requests", pair)
        self.assertNotIn("earlier_request_only", result["requests"])
        self.assertEqual(result["links"]["earlier_only"], [])
        self.assertEqual(result["links"]["unpaired_earlier"], [1])

    def test_claims_from_partial_or_missing_device_tables(self):
        def damage(d):
            del d["arp"][0]["mac"]

        self.update(1, damage)
        doc = self.build()
        item = doc["comparison"]["pairs"][1]
        comparison = item["tables"]["arp"]
        self.assertEqual(
            (
                comparison["shared"],
                comparison["earlier_only"],
                comparison["later_only"],
            ),
            (1, None, None),
        )
        self.assertEqual(
            (
                comparison["state"],
                comparison["earlier_skipped"],
                comparison["later_skipped"],
            ),
            ("partial", 0, 1),
        )
        self.assertNotIn("mac", item["tables"])
        overlap = doc["sources"][-1]["devices"][1]["events"][-1]["overlap"]
        self.assertEqual(
            (overlap["state"], overlap["shared"], overlap["saved_skipped"]),
            ("partial", 1, 1),
        )

    def test_bad_tables_and_one_sided_neighbors_require_attention(self):
        data, parts, tasks, _ = demo._inputs(False)
        for name in ("arp", "neighbors"):
            device = decode(parts[3][1])
            if name == "arp":
                device[name] = None
            else:
                device[name] = []
            sources = parts[:]
            sources[3] = (parts[3][0], encoded(device))
            current = self.base / (name + ".tar")
            current.write_bytes(demo._pack(data, sources, tasks))
            result = reports.build(current, self.base / name)
            self.assertTrue(result["review"])
            if name == "neighbors":
                snap = decode((self.base / name / "archive.json").read_bytes())[
                    "sources"
                ][0]
                self.assertEqual(snap["topology"]["unpaired"]["one_direction"], 1)
        self.assertFalse(reports.build(self.old, self.base / "clean")["review"])

    def test_summary_no_disappearance_from_absent_or_repeated_attempts(self):
        doc = self.build()
        pair = doc["comparison"]
        self.assertEqual(pair["devices"], {"paired": 3, "later_only": 1})
        self.assertEqual(
            pair["requests"],
            {"same_rows": 13, "no_longer_readable": 1, "multiple_attempts": 1},
        )
        self.assertEqual(pair["links"]["shared"], [[1, 1], [2, 2]])
        self.assertEqual(pair["links"]["unpaired_later"], [3])
        self.assertEqual(pair["links"]["later_only"], [])
        a, b = doc["sources"]
        self.assertEqual((a["summary"]["events"], b["summary"]["events"]), (15, 20))
        self.assertEqual(b["summary"]["rows"], 48)
        self.assertEqual(b["summary"]["reasons"], {"empty_output": 1})
        self.assertEqual(b["tasks"]["count"], 4)

    def test_device_join_rejects_changed_hardware_or_multiple_identifiers(self):
        self.update(0, lambda d: d["sn"].update(snHw="OTHER"))
        self.update(1, lambda d: d["sn"].update(sn=self.devices[2]["name"]))
        doc = self.build()
        pair = doc["comparison"]
        self.assertEqual(pair["devices"]["hardware_conflict"], 1)
        self.assertGreater(pair["devices"]["uncertain_identity"], 0)
        self.assertFalse(pair["requests"])
        self.assertFalse(pair["links"]["shared"])

    def test_device_order_without_alias_or_ip_inference(self):
        self.parts = self.parts[2:] + self.parts[:2]
        doc = self.build()
        links = doc["comparison"]["links"]
        self.assertEqual(len(links["shared"]), 2)
        self.assertEqual(doc["comparison"]["pairs"][0]["later"], 4)
        self.assertEqual(doc["comparison"]["requests"]["same_rows"], 13)

    def test_key_normalization_and_missing_fields_preserve_multiplicity(self):
        known = [
            {"ip": "192.0.2.1", "mac": value}
            for value in ("0200.0000.0001", "02:00:00:00:00:01", "020000000001")
        ]
        projected, skipped = tables.keys(known + [{"ip": "missing"}], "arp")
        self.assertEqual(skipped, 1)
        self.assertEqual(projected[("192.0.2.1", "020000000001")], [1, 2, 3])
        self.assertEqual(
            tables.keys([{"mac": "01-22:33:44:55:00", "ip": "192.0.2.3"}], "arp")[1], 1
        )
        route = {"prefix": "192.0.2.0", "mask": 24}
        saved, skipped = tables.keys(
            [route, {**route, "netLong": 0}, {**route, "mask": True}], "routes"
        )
        self.assertEqual(skipped, 2)
        asa, _ = tables.keys(
            [{"network": "192.0.2.0", "netmask": "255.255.255.0"}],
            "routes",
            "cisco_asa",
        )
        self.assertEqual(saved, asa)
        self.assertEqual(
            tables.listing({"routingTable": None}, "routes"), ("invalid", [])
        )
        self.assertEqual(tables.listing({}, "routes"), ("absent", []))
        self.assertEqual(tables.listing({"vlan": []}, "vlans"), ("present", []))

    def test_row_reordering_distinct_from_a_changed_value(self):
        def reorder(entries):
            record = entries[-1]["command"]
            lines = record["responseRaw"].split("\r\n")
            self.assertEqual(len(lines), 5)
            lines[2], lines[3] = lines[3], lines[2]
            record["responseRaw"] = "\r\n".join(lines)

        self.change_log(1, reorder)
        pair = self.build()["comparison"]
        self.assertEqual(pair["requests"]["order_only"], 1)
        self.assertNotIn("rows_differ", pair["requests"])


class Sealed(Local):
    def test_every_report_file_rebuilt_and_immutable(self):
        self.build()
        for file in self.report.iterdir():
            expected = file.read_bytes()
            file.write_bytes(expected + b" ")
            with self.subTest(file=file.name), self.assertRaises(ValueError):
                self.verify()
            file.write_bytes(expected)
        self.verify()
        with self.assertRaises(FileExistsError):
            reports.build(self.source, self.report)
        (self.report / "extra.txt").write_text("unexpected")
        with self.assertRaisesRegex(ValueError, "file list"):
            self.verify()

    def test_unknown_role_or_wrong_order_cannot_reproduce_a_comparison(self):
        self.build()
        for values in (
            (self.old, self.source),
            (self.source, None),
            (self.source, self.source),
        ):
            with self.subTest(values=values), self.assertRaises(ValueError):
                reports.verify(
                    self.report, values[0], before=values[1], expected=self.pin
                )
        with self.assertRaisesRegex(ValueError, "receipt digest"):
            reports.verify(self.report, self.source, before=self.old, expected="f" * 64)
        self.source.write_bytes(self.source.read_bytes() + bytes(512))
        with self.assertRaisesRegex(ValueError, "archive digest"):
            self.verify()

    def test_relocate_inputs_and_outputs_without_rewriting_them(self):
        self.build()
        component = self.base / "moved"
        component.mkdir()
        for what in ("source", "old", "report"):
            src = getattr(self, what)
            dst = component / what
            if src.is_file():
                shutil.copyfile(src, dst)
            else:
                shutil.copytree(src, dst)
            setattr(self, what, dst)
        self.verify()

    def test_one_event_export_corresponds_to_the_verified_native_rows(self):
        data = self.build()
        target = self.base / "arp"

        def check(**opts):
            return reports.table(
                self.report,
                self.source,
                target,
                device=2,
                event=5,
                expected=self.pin,
                before=self.old,
                **opts,
            )

        info = check()
        table = decode((target / "table.json").read_bytes())
        self.assertEqual(table["entry"], data["sources"][1]["devices"][1]["events"][4])
        self.assertEqual(sha(encoded(table["rows"])), table["entry"]["rows_sha256"])
        self.assertEqual((table["input"], len(table["rows"])), ("current", 2))
        self.assertEqual([v["state"] for v in table["positions"]], ["shared", "shared"])
        self.assertEqual(info, check(verify_output=True))
        (target / "table.json").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            check(verify_output=True)

    def test_missing_failed_or_unauthorized_output_cannot_create_a_table(self):
        self.build()
        target = self.base / "blocked"
        for device, event in ((2, 2), (True, 1), (7, 2), (1, 100)):
            with self.assertRaises(ValueError):
                reports.table(
                    self.report,
                    self.source,
                    target,
                    device=device,
                    event=event,
                    expected=self.pin,
                    before=self.old,
                )
            self.assertFalse(target.exists())
        (self.report / "report.html").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            reports.table(
                self.report,
                self.source,
                target,
                device=1,
                event=1,
                expected=self.pin,
                before=self.old,
            )
        self.assertFalse(target.exists())

    def test_stop_before_write(self):
        with self.assertRaises(InterruptedError):
            reports.build(
                self.source,
                self.report,
                stop=unittest.mock.Mock(side_effect=InterruptedError),
            )
        self.assertFalse(self.report.exists())

    def test_command_line_output_is_counts_only(self):
        def command(words, code):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(list(map(str, ["archive", *words]))), code)
            value = out.getvalue()
            self.assertNotIn("floor-01", value)
            self.assertNotIn("192.0.2.", value)
            return json.loads(value)

        result = command(
            ["review", self.source, "--out", self.report, "--before", self.old], 2
        )
        expected = result["sha256"]
        args = [self.report, self.source, "--before", self.old, "--expected", expected]
        self.assertEqual(result, command(["verify", *args], 0))
        info = command(
            ["table", *args, "--out", self.base / "table", "--event", 1, "--device", 1],
            0,
        )
        self.assertEqual(info["dataset"], "interfaces")
        for mode, wanted in (("restore", 17), ("plan", 3)):
            words = [mode, *args, "--inventory", self.config, "--out", self.base / mode]
            job = command(words, 0)
            self.assertEqual(job["selected"], wanted)
            self.assertEqual(
                job, command(words + ["--assignment-sha256", job["sha256"]], 0)
            )
