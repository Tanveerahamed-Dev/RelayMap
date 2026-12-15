"""End-to-end saved replies. Fixtures here are synthetic, all data remain local."""

from unittest.mock import patch

from relaymap import (
    archive_bundle,
    archive_jobs,
    archive_signals,
)
from relaymap import recorded_multicast as mc
from relaymap import recorded_outcomes as outcomes
from relaymap.archive_reader import decode, encoded, sha
from relaymap.catalog import COMMANDS, parse
from relaymap.inventory import inventory
from tests.test_archive_cisco_evidence import put
from tests.test_archives import Local
from tests.test_recorded_multicast import (
    IF_HEAD,
    IGMP_HEAD,
    MEMBERSHIP,
    PEER_HEAD,
    link,
    peer,
    raw,
)

IOS = "cisco_ios"
BINDINGS = (
    b"MacAddress          IpAddress        Lease(sec)  Type           VLAN  Interface\n"
    b"------------------  ---------------  ----------  -------------  ----  --------------------\n"
    b"Total number of bindings: 0\n"
)


class Recovery(Local):
    def test_exact_saved_version_recovery_cannot_supply_a_restore_job(self):
        from tests.test_recorded_version import packet

        raw_version = packet()
        with self.assertRaisesRegex(ValueError, "incomplete_output"):
            parse(IOS, "version", raw_version)

        def edit(lines):
            put(lines[0], COMMANDS[IOS]["version"], raw_version)
            put(lines[1], COMMANDS[IOS]["version"], raw_version + b"--More--")
            put(lines[2], COMMANDS[IOS]["version"], raw_version)
            lines[2]["error"] = {}

        self.change_log(1, edit)
        model = self.build(before=False)
        version, bad, error = model["sources"][0]["devices"][1]["events"][:3]
        self.assertEqual(version["archive_recovery"], "incomplete_output")
        self.assertEqual(version["status"], "parsed")
        self.assertEqual(bad["status"], "pager")
        self.assertEqual(error["status"], "reported_error")
        self.assertNotIn("archive_recovery", bad)
        self.assertNotIn("archive_recovery", error)
        device = inventory(
            {
                "devices": [
                    {
                        "name": "edge",
                        "platform": IOS,
                        "host": "192.0.2.1",
                        "datasets": ["version"],
                    }
                ]
            }
        )[0]
        self.assertEqual(
            archive_jobs._decision(device, "version", [version]), "withheld"
        )
        self.assertNotIn(b"12345678", encoded(model))
        dest = self.base / "version"
        archive_bundle.table(
            self.report, self.source, dest, expected=self.pin, device=2, event=1
        )
        data = decode((dest / "table.json").read_bytes())
        self.assertEqual(data["rows"][0]["version"], "15.0(20121031:154527)")
        self.assertEqual(sha(encoded(data["rows"])), version["rows_sha256"])

    def test_host_data_in_private_export_only(self):
        from relaymap import recorded_hosts
        from tests.test_recorded_hosts import CLASSIC, continuation, host, raw

        target = " " * 15
        self.enterContext(
            patch.object(recorded_hosts, "_REQUEST", sha(target.encode()))
        )

        def mock(entries):
            put(entries[0], target, raw([*CLASSIC, host(), continuation()]))
            put(entries[1], target, raw(CLASSIC))
            put(entries[2], target, raw([*CLASSIC, continuation()]))

        self.change_log(1, mock)
        with patch("socket.getaddrinfo", side_effect=AssertionError("DNS")):
            report = self.build(before=False)
        first, resolver, missing = report["sources"][0]["devices"][1]["events"][:3]
        self.assertEqual(first["context"], {"classic_host": 1, "resolver_settings": 1})
        self.assertEqual(
            (resolver["rows"], resolver["context"]), (1, {"resolver_settings": 1})
        )
        self.assertNotIn("empty_summary", resolver)
        self.assertNotIn("rows_sha256", missing)
        for name in (b"edge_01", b"example.com", b"192.0.2.7"):
            self.assertNotIn(name, encoded(report))
        dest = self.base / "hosts"
        archive_bundle.table(
            self.report, self.source, dest, expected=self.pin, device=2, event=1
        )
        selected = decode((dest / "table.json").read_bytes())
        self.assertEqual(selected["rows"][1]["Host"], "edge_01")
        self.assertEqual(sha(encoded(selected["rows"])), first["rows_sha256"])

    def test_reader_counts_include_each_attempt_and_keep_recovery_separate(self):
        import csv

        def sample(entries):
            for i, body in enumerate((BINDINGS, BINDINGS, b"", BINDINGS[:-2])):
                put(entries[i], COMMANDS[IOS]["snooping"], body)
            entries[1]["error"] = {}

        self.change_log(1, sample)
        model = self.build(before=False)
        source = model["sources"][0]
        summary = source["summary"]
        self.assertEqual(
            sum(t["matched"] for t in source["readers"]), summary["matched"]
        )
        self.assertEqual(sum(t["rows"] for t in source["readers"]), summary["rows"])
        self.assertEqual(
            sum(t["empty"] for t in source["readers"]), summary["verified_empty"]
        )
        self.assertEqual(
            sum(t["populated"] + t["empty"] for t in source["readers"]),
            summary["parsed"],
        )
        with (self.report / "readers.csv").open(
            encoding="utf-8-sig", newline=""
        ) as stream:
            records = [v for v in csv.DictReader(stream) if v["dataset"] == "snooping"]
        (r,) = records
        self.assertEqual(
            [
                r[k]
                for k in (
                    "matched",
                    "devices",
                    "populated",
                    "empty",
                    "withheld",
                    "recovered",
                )
            ],
            ["4", "1", "0", "1", "3", "1"],
        )
        self.assertIn("reported_error 1", r["hold_counts"])

    def test_printed_total_only(self):
        self.assertTrue(outcomes.zero_bindings(BINDINGS))
        for eol in (b"\r\n", b"\r\r\n", b"\n"):
            self.assertTrue(outcomes.zero_bindings(BINDINGS.replace(b"\n", eol)))
        for damaged in (
            b"",
            b"\n",
            BINDINGS.replace(b"0", b"1"),
            BINDINGS * 2,
            BINDINGS.replace(b"Type", b""),
            BINDINGS.replace(b"Total", b"invalid\nTotal"),
            BINDINGS.replace(b"\n", b"\r\r\r\n"),
            BINDINGS.split(b"\n", 1)[1],
            b"\x1b[K" + BINDINGS,
            BINDINGS[:-2],
            BINDINGS + b"\r",
            BINDINGS + b"0",
        ):
            self.assertFalse(outcomes.zero_bindings(damaged))

    def test_archived_zero_never_restores_an_ordinary_file(self):
        with self.assertRaisesRegex(ValueError, "unrecognized_output"):
            parse(IOS, "snooping", BINDINGS)

        def edit(lines):
            for i, value in enumerate(
                (
                    BINDINGS,
                    b"",
                    BINDINGS[:-2],
                    BINDINGS,
                    BINDINGS.replace(b"\n", b"\r\r\r\n"),
                )
            ):
                put(lines[i], COMMANDS[IOS]["snooping"], value)
            lines[3]["error"] = {}

        self.change_log(1, edit)
        model = self.build(before=False)
        d = model["sources"][0]["devices"][1]
        row, empty, cut, failed, damaged = d["events"]
        self.assertEqual(row["match"], "exact")
        self.assertEqual(row["archive_recovery"], "unrecognized_output")
        self.assertEqual(row["status"], "parsed")
        self.assertEqual(
            row["empty_summary"], {"state": "explicit_zero", "bindings": 0}
        )
        device = inventory(
            {
                "devices": [
                    {
                        "name": "edge",
                        "platform": IOS,
                        "host": "192.0.2.1",
                        "datasets": ["snooping"],
                    }
                ]
            }
        )[0]
        self.assertEqual(archive_jobs._decision(device, "snooping", [row]), "withheld")
        self.assertEqual(
            (d["counts"]["archive_recovered"], d["counts"]["verified_empty"]), (1, 1)
        )
        for bad in (empty, cut, failed, damaged):
            self.assertNotIn("rows_sha256", bad)
            self.assertNotIn("empty_summary", bad)
        self.assertEqual(failed["status"], "reported_error")
        self.assertEqual(damaged["status"], "unsupported_control")
        dest = self.base / "zero"
        archive_bundle.table(
            self.report, self.source, dest, expected=self.pin, device=2, event=1
        )
        data = decode((dest / "table.json").read_bytes())
        self.assertEqual(data["rows"], [])
        self.assertEqual(sha(encoded(data["empty_summary"])), row["context_sha256"])

    def test_flow_status_never_derives_an_empty_table(self):
        # A public base alone cannot identify the separately filtered observation.
        name = "show ip flow export"
        marker = "Flow export v1 is disabled for main cache"
        text = "\n".join([marker] * 5)
        self.assertFalse(outcomes.disabled_export("cisco@ios", name, text))
        with patch.object(outcomes, "_FLOW", sha(name.encode())):
            self.assertFalse(outcomes.disabled_export("cisco@ios", name, text))
            with patch.object(outcomes, "_DISABLED", {sha(text.encode())}):
                self.assertTrue(outcomes.disabled_export("cisco@ios", name, text))
                self.assertFalse(
                    outcomes.disabled_export("cisco@ios", name, text + "x")
                )
                self.assertFalse(outcomes.disabled_export("cisco@nx-os", name, text))
                self.assertFalse(
                    outcomes.disabled_export("cisco@ios", name, text + "\r")
                )
                self.assertFalse(
                    outcomes.disabled_export(
                        "cisco@ios", name, text.replace("disabled", "enabled")
                    )
                )

                def signal(error):
                    return archive_signals.screen(
                        "cisco@ios", IOS, name, error, text.encode()
                    )

                self.assertEqual(signal(None), "flow_export_disabled")
                self.assertEqual(signal("reported_error"), "reported_error")
                self.assertEqual(signal("unconfirmed_boundary"), "unconfirmed_frame")


class Adjacent(Local):
    def setUp(self):
        super().setUp()
        self.peers, self.interfaces, self.groups = (" " * n for n in (16, 17, 18))
        self.enterContext(
            patch.object(
                mc,
                "_SAVED",
                {
                    sha(self.peers.encode()): mc.PEERS,
                    sha(self.interfaces.encode()): mc.INTERFACES,
                    sha(self.groups.encode()): mc.GROUPS,
                },
            )
        )

    def test_receipt_cross_checks_the_immediately_preceding_peers(self):
        def edit(lines):
            put(lines[0], self.peers, raw([*PEER_HEAD, peer()]))
            put(lines[1], self.interfaces, raw([*IF_HEAD, link()]))
            put(lines[2], self.interfaces, raw([*IF_HEAD, link()]))
            put(lines[3], self.groups, raw([*IGMP_HEAD, *MEMBERSHIP]))
            put(lines[4], self.groups, raw(IGMP_HEAD))

        self.change_log(1, edit)
        model = self.build(before=False)
        neighbor, a, b, group, header = model["sources"][0]["devices"][1]["events"]
        self.assertEqual(
            a["peer_check"]["neighbor_rows_sha256"], neighbor["rows_sha256"]
        )
        self.assertEqual(a["peer_check"]["neighbor_event"], 1)
        self.assertEqual(a["peer_check"]["remote_dr_matches"], 1)
        self.assertEqual(b["status"], "pim_neighbors_unavailable")
        self.assertNotIn("peer_check", b)
        self.assertEqual(header["status"], "multicast_heading_only")
        self.assertNotIn("empty_summary", header)
        self.assertNotIn(b"232.0.0.1", encoded(model))
        dest = self.base / "detail"
        archive_bundle.table(
            self.report, self.source, dest, expected=self.pin, device=2, event=4
        )
        data = decode((dest / "table.json").read_bytes())
        self.assertEqual(len(data["recorded_context"][0]["source"]), 2)
        self.assertEqual(
            sha(encoded(data["recorded_context"])), group["context_sha256"]
        )

    def test_omitted_or_inconsistent_peers_prevent_interface_rows(self):
        def edit(lines):
            put(lines[0], self.peers, raw([*PEER_HEAD, peer()]))
            put(lines[1], self.interfaces, raw([*IF_HEAD, link(count=2)]))
            put(lines[2], self.peers, raw([*PEER_HEAD, peer()]))
            put(lines[3], " " * 40, b"")
            put(lines[4], self.interfaces, raw([*IF_HEAD, link()]))

        self.change_log(1, edit)
        _, wrong, _, later = self.review()["devices"][1]["events"]
        self.assertEqual(wrong["status"], "pim_neighbor_count_mismatch")
        self.assertEqual(later["status"], "pim_neighbors_unavailable")
        self.assertNotIn("rows_sha256", later)
