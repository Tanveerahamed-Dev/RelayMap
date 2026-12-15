"""End-to-end status checks and per-log agreement of independent forwarding roles."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from relaymap import (
    archive_bundle,
    archive_cisco,
    archive_match,
    archive_prior,
    archive_review,
    recorded_ldp,
    recorded_mpls,
    recorded_udld,
)
from relaymap import recorded_dhcp_stats as dhcp
from relaymap.archive_reader import decode, encoded, sha
from relaymap.catalog import COMMANDS
from tests import test_recorded_dhcp_stats as snooping
from tests import test_recorded_udld as udld
from tests.test_archive_cisco_evidence import put
from tests.test_archive_ldp_check import example
from tests.test_archives import Local
from tests.test_recorded_udld_inventory import inventory

IOS = "cisco_ios"


def complete(entry, name, raw):
    # Keep the printed terminal blank inside the verified response frame.
    put(entry, name, raw)
    command = entry["command"]
    command["responseRaw"] = name + "\r\n" + raw.decode("ascii") + command["prompt"]


class Status(Local):
    def test_counters_are_populated_even_at_zero_and_do_not_assert_enabled(self):
        counters, status = " " * 33, " " * 38
        self.enterContext(
            patch.dict(
                dhcp._REQUESTS,
                {sha(counters.encode()): dhcp.STATS, sha(status.encode()): dhcp.STATUS},
            )
        )
        for marker, role in ((status, dhcp.STATUS), (counters, dhcp.STATS)):
            self.assertEqual(
                archive_match.classify("cisco@ios", marker),
                (archive_cisco.FORM, role, ()),
            )
            for mode in (True, None, 0, 1):
                self.assertIsNone(
                    archive_match.classify("cisco@ios", marker, legacy=mode)[1]
                )
            self.assertIsNone(archive_match.classify("cisco@ios-xe", marker)[1])

        def inject(lines):
            panel = snooping.body(snooping.panel())
            values = snooping.body(snooping.counters())
            complete(lines[0], status, panel)
            complete(lines[1], counters, values)
            complete(lines[2], counters, values[:-2])
            complete(lines[3], status, panel)
            lines[3]["error"] = {}
            complete(lines[4], counters, values)
            lines[4]["command"]["responseRaw"] = "broken"

        self.change_log(1, inject)
        doc = self.build(before=False)
        device = doc["sources"][0]["devices"][1]
        state, counts, partial, error, echo = device["events"]
        self.assertEqual(state["context"], {"disabled": 1})
        self.assertEqual(counts["context"], {"counters_displayed": 1})
        self.assertEqual(
            [
                device["counts"][k]
                for k in ("parsed", "rows", "verified_empty", "verified_absence")
            ],
            [2, 2, 0, 0],
        )
        self.assertEqual(
            [r["status"] for r in (partial, error, echo)],
            ["incomplete_dhcp_snooping_display", "reported_error", "missing_echo"],
        )
        for rec in (state, counts):
            self.assertIsNone(rec["request"])
            out = self.base / str(rec["event"])
            archive_bundle.table(
                self.report,
                self.source,
                out,
                device=2,
                event=rec["event"],
                expected=self.pin,
            )
            (row,) = decode((out / "table.json").read_bytes())["rows"]
            if rec is state:
                self.assertIs(row["enabled"], False)
            else:
                self.assertEqual(row, dict.fromkeys(dhcp.COLUMNS[dhcp.STATS], "0"))
        for file in self.report.iterdir():
            self.assertNotIn(snooping.ADDRESS.encode(), file.read_bytes())

    def test_udld_needs_unique_prior_and_preserves_mentions_only_in_private_table(self):
        marker = " " * 17
        self.enterContext(patch.object(recorded_udld, "_REQUEST", sha(marker.encode())))
        original = udld.body(udld.panel(), udld.panel(2, True), eol="\r\n")
        rows = recorded_udld.parse(original)
        mentions = recorded_udld.subblock_mentions(original, rows)
        self.assertEqual((len(rows), len(mentions)), (30, 30))
        first = (
            (
                Path(__file__).resolve().parents[1]
                / "examples/switching/responses/core-01/switchports.txt"
            )
            .read_text(encoding="ascii")
            .split("Name: Gi1/0/2")[0]
        )
        labels = [r["interface"] for r in rows] + mentions
        switches = "".join(first.replace("Gi1/0/1", s) for s in labels).encode("ascii")

        def inject(lines):
            for index in (0, 2, 4):
                complete(lines[index], marker, original)
            for index in (1, 3):
                put(lines[index], COMMANDS[IOS]["switchports"], switches)
            lines[3]["error"] = {}

        self.change_log(1, inject)
        result = self.build(before=False)
        first, inventory_event, good, failed, last = result["sources"][0]["devices"][1][
            "events"
        ]
        self.assertNotEqual(first["status"], "parsed")
        self.assertEqual(failed["status"], "reported_error")
        self.assertEqual(last["status"], "udld_inventory_ambiguous")
        self.assertEqual(good["status"], "parsed")
        self.assertEqual(
            good["udld_check"]["inventory_sha256"], inventory_event["rows_sha256"]
        )
        self.assertEqual(good["udld_check"]["subblock_rows"], 30)
        self.assertEqual(good["subblock_mentions_sha256"], sha(encoded(mentions)))
        self.assertNotIn("udld_check", last)
        for f in self.report.iterdir():
            self.assertNotIn(mentions[0].encode(), f.read_bytes())
        out = self.base / "private-udld"

        def export(*, verify):
            return archive_bundle.table(
                self.report,
                self.source,
                out,
                device=2,
                event=3,
                expected=self.pin,
                verify_output=verify,
            )

        original_export = export(verify=False)
        self.assertEqual(export(verify=True), original_export)
        selected = decode((out / "table.json").read_bytes())
        self.assertEqual(selected["subblock_mentions"], mentions)
        self.assertEqual(selected["rows"], rows)
        altered = encoded({**selected, "subblock_mentions": mentions[::-1]})
        (out / "table.json").write_bytes(altered)
        (out / "table.sha256").write_text(sha(altered) + "\n", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "differs from source evidence"):
            export(verify=True)
        old = {"events": [good]}
        changed = {
            "events": [
                {**good, "subblock_mentions_sha256": sha(encoded(mentions[::-1]))}
            ]
        }
        self.assertEqual(
            archive_review._compare_results(old, changed)[0]["state"], "context_changed"
        )

    def test_dual_frame_udld_rejects_unspecified_and_truthy_frame_markers(self):
        marker = " " * 17
        self.enterContext(patch.object(recorded_udld, "_REQUEST", sha(marker.encode())))
        for legacy in (True, False):
            self.assertEqual(
                archive_match.classify("cisco@ios", marker, legacy=legacy),
                (archive_cisco.FORM, recorded_udld.DATASET, ()),
            )
        for invalid in (None, 0, 1, "legacy", (), []):
            self.assertIsNone(
                archive_cisco.identify("cisco@ios", marker, legacy=invalid)
            )
            self.assertEqual(
                archive_match.classify("cisco@ios", marker, legacy=invalid),
                ("unknown", None, ()),
            )

    def test_short_but_structurally_valid_udld_fails_against_complete_prior(self):
        prior = archive_prior.Earlier({"family": "cisco@ios", "profile": IOS})
        record = inventory([f"Ethernet{i}/{j}" for i in range(2) for j in range(4)])
        prior.update(
            SimpleNamespace(dataset="ip_interfaces", match="exact"),
            {**record, "status": "parsed"},
            record["rows"],
            None,
        )
        item = SimpleNamespace(dataset=recorded_udld.DATASET, body=udld.body())
        rows = recorded_udld.parse(item.body)
        self.assertEqual(len(rows), 4)
        self.assertEqual(
            prior.confirm(item, {"event": 5}, rows), "udld_inventory_mismatch"
        )

    def test_three_way_comparison_lives_only_for_unique_accepted_log_roles(self):
        values = example()
        subjects = ("cef_detail", recorded_ldp.DATASET, recorded_mpls.DATASET)

        def build(omit=None, repeat=None, bad=False, family="cisco@ios", scope=False):
            prior = archive_prior.Earlier({"family": family, "profile": IOS})

            def attach(key, r, match):
                role = SimpleNamespace(dataset=key, match=match)
                record = {**r, "status": "parsed"}
                if key == "cef_detail":
                    record["route_check"] = {}
                prior.update(role, record, r["rows"], r.get("notes"))

            for key, r in zip(subjects, values, strict=True):
                if key != omit:
                    attach(
                        key,
                        r,
                        "recorded" if key == "cef_detail" else archive_cisco.FORM,
                    )
            if repeat:
                record = {
                    **values[subjects.index(repeat)],
                    "event": values[-1]["event"] + 1,
                }
                if bad:
                    prior.update(
                        SimpleNamespace(dataset=repeat, match="recorded"),
                        {"event": record["event"], "status": "reported_error"},
                        None,
                        None,
                    )
                else:
                    attach(repeat, record, "scoped_recording" if scope else "recorded")
            device = {}
            prior.finish(device)
            return device.get("ldp_check")

        check = build()
        self.assertEqual(check["ldp_sources"], 2)
        self.assertEqual(check["sources_in_all_three"], 2)
        self.assertEqual(build(repeat="cef_detail", scope=True), check)
        self.assertIsNone(build(family="cisco@ios-xe"))
        for role in subjects:
            self.assertIsNone(build(omit=role))
            self.assertIsNone(build(repeat=role))
            self.assertIsNone(build(repeat=role, bad=True))
