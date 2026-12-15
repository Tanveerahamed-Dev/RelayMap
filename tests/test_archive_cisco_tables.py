"""The offline registry cannot select live jobs or fabricate zero rows."""

from unittest.mock import patch

from relaymap import (
    archive_bundle,
    archive_cisco,
    archive_match,
    archive_review,
    recorded_stp,
    recorded_vrf,
)
from relaymap.archive_reader import decode, encoded, sha
from relaymap.catalog import COMMANDS, command_for, profile_commands
from tests.test_archive_cisco_evidence import put
from tests.test_archives import Local
from tests.test_recorded_stp import CLASSIC, DIVIDER, ONE, START, VLAN, ZERO, body
from tests.test_recorded_tables import GROUP, ROUTE
from tests.test_recorded_tables import body as policy_body
from tests.test_recorded_vrf import EDGE, IOS, ROUTES


class SavedOnly(Local):
    def test_zero_differentiated_from_failure_blank_and_partial(self):
        # Synthetic test padding, used with a patched fingerprint only.
        name = "show spanning-tree summary" + " " * 8
        self.enterContext(
            patch.object(recorded_stp, "_FINGERPRINT", sha(name.encode()))
        )
        self.assertNotIn(recorded_stp.DATASET, profile_commands(IOS))
        self.assertEqual(
            archive_match.classify("cisco@ios", name),
            (archive_cisco.FORM, "stp_summary", ()),
        )
        self.assertIsNone(archive_match.classify("cisco@nx-os", name)[1])

        def example(lines):
            put(lines[0], name, body(CLASSIC))
            put(lines[1], name, body([*START, VLAN, DIVIDER, ONE]))
            put(lines[2], name, b"")
            put(lines[3], name, body([*START, VLAN]))
            put(lines[4], name, body(CLASSIC))
            lines[4]["error"] = {}

        self.change_log(1, example)
        model = self.build(before=False)
        self.assertIn("cisco_ios/stp_summary", model["readers"])
        device = model["sources"][0]["devices"][1]
        zero, data, blank, partial, error = device["events"]
        self.assertEqual(
            zero["empty_summary"], {"state": "explicit_zero", "mode": None}
        )
        self.assertEqual(zero["status"], "parsed")
        self.assertEqual(data["context"], {"vlan_instance": 1})
        self.assertEqual(data["rows"], 1)
        self.assertEqual(blank["status"], "empty_output")
        self.assertNotEqual(partial["status"], "parsed")
        self.assertEqual(error["status"], "reported_error")
        for record in (error, partial, blank):
            self.assertNotIn("rows_sha256", record)
            self.assertNotIn("empty_summary", record)
        for key, value in {
            "matched": 5,
            "verified_empty": 1,
            "parsed": 2,
            "rows": 1,
            "withheld": 3,
        }.items():
            self.assertEqual(device["counts"][key], value)
        dest = self.base / "zero"
        archive_bundle.table(
            self.report, self.source, dest, expected=self.pin, device=2, event=1
        )
        table = decode((dest / "table.json").read_bytes())
        self.assertEqual(table["rows"], [])
        self.assertEqual(table["empty_summary"], zero["empty_summary"])
        self.assertEqual(sha(encoded(table["empty_summary"])), zero["context_sha256"])
        with self.assertRaisesRegex(ValueError, "select one parsed event"):
            archive_bundle.table(
                self.report,
                self.source,
                self.base / "blank",
                expected=self.pin,
                device=2,
                event=3,
            )

    def test_mode_change_on_an_explicit_zero_is_visible(self):
        name = "show spanning-tree summary" + " " * 8
        self.enterContext(
            patch.object(recorded_stp, "_FINGERPRINT", sha(name.encode()))
        )

        def once(lines):
            self.change_log(1, lambda entries: put(entries[0], name, body(lines)))
            return self.review()["devices"][1]

        before = once([*START, ZERO])
        after = once(["Switch is in pvst mode", *START[1:], ZERO])
        first, second = before["events"][0], after["events"][0]
        self.assertEqual(first["rows_sha256"], second["rows_sha256"])
        self.assertNotEqual(first["context_sha256"], second["context_sha256"])
        result = archive_review._compare_results(before, after)
        self.assertEqual(
            [v["state"] for v in result if v["dataset"] == "stp_summary"],
            ["context_changed"],
        )

    def test_policy_and_standby_remain_separate_without_a_live_selection(self):
        def sample(lines):
            put(lines[0], "show route-map", policy_body(ROUTE))
            put(lines[1], "show standby", policy_body(GROUP))
            put(lines[2], "show route-map", policy_body(GROUP))
            put(lines[3], "show standby", policy_body(ROUTE))
            put(lines[4], "show standby", policy_body(GROUP[:-1]))

        self.change_log(1, sample)
        report = self.build(before=False)
        records = report["sources"][0]["devices"][1]["events"]
        self.assertEqual(
            [x["status"] == "parsed" for x in records],
            [True, True, False, False, False],
        )
        for number, key in enumerate(("route_map", "standby_detail")):
            record = records[number]
            self.assertEqual(record["match"], archive_cisco.FORM)
            self.assertNotIn(key, profile_commands(IOS))
            self.assertEqual(record["dataset"], key)
            dest = self.base / key
            archive_bundle.table(
                self.report,
                self.source,
                dest,
                expected=self.pin,
                device=2,
                event=number + 1,
            )
            doc = decode((dest / "table.json").read_bytes())
            self.assertEqual(
                sha(encoded(doc["recorded_context"])), record["context_sha256"]
            )
            self.assertEqual(
                set(doc["rows"][0]),
                set(report["readers"]["cisco_ios/" + key]["fields"]),
            )
            if number == 0:
                self.assertEqual(doc["recorded_context"][0]["packets"], "144")
            else:
                self.assertEqual(doc["rows"][0]["state_changes"], "14")
                self.assertNotIn("authentication", doc["rows"][0])

    def test_ospf_interface_is_never_a_neighbor_or_a_brief_table(self):
        from relaymap import recorded_ospf
        from tests.test_recorded_ospf import BROADCAST, LOOP

        name = " " * 16
        self.enterContext(patch.object(recorded_ospf, "_RECORDED", sha(name.encode())))

        def sample(lines):
            put(lines[0], name, BROADCAST + LOOP)
            put(lines[1], name, BROADCAST + LOOP.splitlines()[0])
            put(lines[2], name, body(CLASSIC))

        self.change_log(1, sample)
        model = self.build(before=False)
        valid, clipped, wrong = model["sources"][0]["devices"][1]["events"][:3]
        self.assertEqual(valid["dataset"], "ospf_interfaces")
        self.assertEqual(valid["rows"], 2)
        self.assertEqual(valid["context"], {"adjacency_table": 1, "loopback": 1})
        for item in (clipped, wrong):
            self.assertEqual(item["rows"], 0)
            self.assertNotIn("rows_sha256", item)
        self.assertNotIn(valid["dataset"], profile_commands(IOS))

    def test_only_reordered_evidence_can_be_called_order_only(self):
        from tests.test_recorded_stp import BOTH, SECOND

        marker = " " * 19
        self.enterContext(
            patch.object(recorded_stp, "_FINGERPRINT", sha(marker.encode()))
        )

        def sample(entries):
            self.change_log(
                1, lambda rows: put(rows[0], marker, body([*entries, DIVIDER, BOTH]))
            )
            return self.review()["devices"][1]

        first = sample([*START, VLAN, SECOND])
        same_mode = sample([*START, SECOND, VLAN])
        different = sample(["Switch is in pvst mode", *START[1:], SECOND, VLAN])
        for item, state in (
            (first, "same_rows"),
            (same_mode, "order_only"),
            (different, "context_changed"),
        ):
            with self.subTest(state=state):
                result = archive_review._compare_results(first, item)
                self.assertEqual(
                    [v["state"] for v in result if v["dataset"] == "stp_summary"],
                    [state],
                )

    def test_cef_paths_require_a_single_earlier_eligible_route_table(self):
        from relaymap import recorded_cef
        from tests.test_recorded_cef import example, report

        entries, prior = example(paths=4)
        rows = prior[0]["rows"]
        marker = " " * 25
        digest = sha(marker.encode())
        # Simulate the recorded form and the accepted route results independently.
        self.enterContext(
            patch.dict(
                archive_match._RECORDED, {digest: ("cef_detail", ("cisco@ios",))}
            )
        )
        self.enterContext(patch.object(recorded_cef, "_SAVED", digest))
        original = archive_review.parse

        def bind(profile, key, value):
            if key == "routes" and value.strip() == b"example":
                return rows
            return original(profile, key, value)

        self.enterContext(patch.object(archive_review, "parse", side_effect=bind))

        def sample(lines):
            put(lines[0], marker, report(entries))
            put(lines[1], COMMANDS[IOS]["routes"], b"example")
            put(lines[2], marker, report(entries))
            put(lines[3], COMMANDS[IOS]["routes"], b"")
            put(lines[4], marker, report(entries))

        self.change_log(1, sample)
        model = self.build(before=False)
        first, route, linked, _, after = model["sources"][0]["devices"][1]["events"]
        self.assertEqual(linked["status"], "parsed")
        self.assertEqual(
            linked["route_check"]["route_rows_sha256"], route["rows_sha256"]
        )
        self.assertEqual(linked["route_check"]["route_event"], 2)
        self.assertEqual(linked["route_check"]["route_paths"], 5)
        for invalid in (first, after):
            self.assertNotIn("route_check", invalid)
            self.assertNotIn("rows_sha256", invalid)
        dest = self.base / "forwarding"
        archive_bundle.table(
            self.report, self.source, dest, expected=self.pin, device=2, event=3
        )
        saved = decode((dest / "table.json").read_bytes())
        self.assertEqual(len(saved["rows"]), len(saved["cef_context"]))
        self.assertEqual(sha(encoded(saved["cef_context"])), linked["context_sha256"])

    def test_later_tree_summary_checks_counts_without_authorizing_detail(self):
        from relaymap import recorded_tree
        from tests.test_recorded_stp import row
        from tests.test_recorded_tree import (
            AWAY,
            BROKEN,
            LEAD,
            REMOTE,
            ROOT,
            TIMERS,
            raw,
        )

        detail, summary = " " * 34, " " * 35
        self.enterContext(patch.object(recorded_tree, "_REQUEST", sha(detail.encode())))
        self.enterContext(
            patch.object(recorded_stp, "_FINGERPRINT", sha(summary.encode()))
        )
        counts = body(
            [
                *START,
                row("VLAN0007", 1, 0, 0, 1, 2),
                DIVIDER,
                row("1 vlan", 1, 0, 0, 1, 2),
            ]
        )

        def sample(lines):
            put(lines[0], detail, raw(AWAY))
            put(lines[3], summary, counts)

        self.change_log(1, sample)
        self.change_log(2, sample)
        self.change_log(
            2,
            lambda lines: put(
                lines[0], detail, raw(LEAD + REMOTE + TIMERS + ROOT + BROKEN)
            ),
        )
        current = self.review()["devices"]
        self.assertEqual(current[1]["tree_check"]["state"], "agreement")
        self.assertEqual(current[1]["tree_check"]["summary_event"], 4)
        self.assertEqual(current[2]["tree_check"]["state"], "unknown")
        self.assertEqual(current[2]["tree_check"]["unclassified_instances"], 1)
        self.assertEqual(current[2]["events"][0]["status"], "parsed")
        self.change_log(2, lambda lines: put(lines[4], summary, counts))
        model = self.build(before=False)
        self.assertNotIn("tree_check", model["sources"][0]["devices"][2])
        self.assertNotIn(b"VLAN0007", encoded(model))
        for event in (1, 4):
            dest = self.base / ("tree-" + str(event))
            archive_bundle.table(
                self.report, self.source, dest, expected=self.pin, device=2, event=event
            )
            data = decode((dest / "table.json").read_bytes())
            self.assertEqual(data["tree_check"], current[1]["tree_check"])

    def test_peer_statistics_are_independent_of_the_peer_fields(self):
        from relaymap import recorded_bgp
        from tests.test_recorded_bgp import ACTIVE
        from tests.test_recorded_bgp import body as bgp_body

        marker = " " * 13
        self.enterContext(patch.object(recorded_bgp, "_MAPPED", sha(marker.encode())))
        original = bgp_body(ACTIVE)
        unknown = original.replace(b"7          6", b"9          6")

        def reading(data):
            self.change_log(1, lambda lines: put(lines[0], marker, data))
            return self.review()["devices"][1]

        before = reading(original)
        after = reading(unknown)
        self.assertEqual(before["events"][0]["message_totals"], {"balanced": 1})
        self.assertEqual(after["events"][0]["message_totals"], {"unreconciled": 1})
        self.assertEqual(
            before["events"][0]["rows_sha256"], after["events"][0]["rows_sha256"]
        )
        delta = archive_review._compare_results(before, after)
        self.assertEqual(
            [e["state"] for e in delta if e["dataset"] == "bgp_peer_detail"],
            ["context_changed"],
        )
        self.assertNotIn("bgp_peer_detail", profile_commands(IOS))

    def test_later_failed_inventory_disqualifies_earlier_membership(self):
        padding = " " * 8
        self.enterContext(patch.object(recorded_vrf, "_SUFFIX", sha(padding.encode())))
        vrfs = COMMANDS[IOS]["vrfs"]
        request = command_for(IOS, "routes.BLUE") + padding

        def sample(lines):
            put(lines[0], vrfs, (EDGE / "vrfs.txt").read_bytes())
            put(lines[1], request, ROUTES)
            put(lines[2], vrfs, b"")
            put(lines[3], request, ROUTES)

        self.change_log(1, sample)
        events = self.review()["devices"][1]["events"]
        self.assertEqual(events[1]["status"], "parsed")
        self.assertEqual(events[3]["status"], "vrf_inventory_unavailable")
        self.assertNotIn("rows_sha256", events[3])
