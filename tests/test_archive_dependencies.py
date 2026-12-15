"""Exercise full device attribution. No real terminal requests or device labels."""

from types import SimpleNamespace
from unittest.mock import patch

from relaymap import (
    archive_bundle,
    archive_match,
    archive_prior,
    archive_review,
    recorded_mpls,
    recorded_vrf,
)
from relaymap.archive_reader import decode, encoded, sha
from relaymap.catalog import COMMANDS, command_for
from tests.test_archive_cisco_evidence import put
from tests.test_archives import Local
from tests.test_recorded_mpls import HEAD, SINGLE, pair, prior, raw
from tests.test_recorded_scoped_cef import IOS, display, evidence, prefix_rows


class EarlierInputs(Local):
    def setUp(self):
        super().setUp()
        self.padding = " " * 8
        self.enterContext(
            patch.object(recorded_vrf, "_SUFFIX", sha(self.padding.encode()))
        )
        self.cef = SimpleNamespace(
            dataset="cef_detail",
            match="scoped_recording",
            name="show ip cef vrf BLUE detail" + self.padding,
            body=display(prefix_rows()),
        )
        self.named = SimpleNamespace(
            dataset="routes",
            match="scoped_recording",
            name=command_for(IOS, "routes.BLUE") + self.padding,
        )
        self.base_routes = SimpleNamespace(dataset="routes", match="exact")
        self.vrfs = SimpleNamespace(dataset="vrfs", match="exact")
        self.device = {"profile": IOS, "family": "cisco@ios"}

    def populated(self):
        recent = archive_prior.Earlier(self.device)
        (inv,), (named,), (base,) = evidence()
        for item, receipt in (
            (self.vrfs, inv),
            (self.base_routes, base),
            (self.named, named),
        ):
            recent.update(item, {**receipt, "status": "parsed"}, receipt["rows"], None)
        return recent

    def test_scoped_receipts_do_not_cross_devices_or_failed_refreshes(self):
        self.assertEqual(
            archive_match.classify("cisco@ios", self.cef.name),
            ("scoped_recording", "cef_detail", ()),
        )
        rows, context, error = self.populated().scoped(self.cef, 17)
        self.assertIsNone(error)
        self.assertEqual(len(rows), len(prefix_rows()))
        self.assertEqual(context["basis"], "named_cef_and_route_paths")
        self.assertNotIn(b"BLUE", encoded(context))
        self.assertFalse(archive_prior.Earlier(self.device).scoped(self.cef, 17)[0])
        for item in (self.named, self.base_routes, self.vrfs):
            with self.subTest(dataset=item.dataset, match=item.match):
                recent = self.populated()
                recent.update(
                    item, {"event": 9, "status": "reported_error"}, None, None
                )
                self.assertIsNone(recent.scoped(self.cef, 17)[0])
        recent = self.populated()
        unconnected = SimpleNamespace(
            dataset="routes",
            match="scoped_recording",
            name=command_for(IOS, "routes.RED") + self.padding,
        )
        recent.update(unconnected, {"event": 9, "status": "empty_output"}, None, None)
        self.assertEqual(recent.scoped(self.cef, 17)[0], rows)
        self.assertIsNone(recent.scoped(self.cef, 8)[0])

    def test_private_named_forwarding_selection_and_no_unscoped_overlap(self):
        # Use the actual VRF detail reader, with prequalified route rows.
        from tests.test_recorded_vrf_detail import section

        _, (named,), (base,) = evidence()
        listing = section(ports=("Et0/2.10",), v4=((), ())).encode("ascii")
        standard = archive_review.parse
        validate = recorded_vrf.validate

        def source(profile, key, data):
            if data.strip() == b"fixture":
                return {"routes": base["rows"]}[key]
            return standard(profile, key, data)

        def scope(profile, selection, body, previous):
            if selection.dataset == "routes" and body.strip() == b"fixture":
                return (
                    named["rows"],
                    {
                        **named["scope"],
                        "inventory_event": 1,
                        "inventory_sha256": previous[0]["rows_sha256"],
                    },
                    None,
                )
            return validate(profile, selection, body, previous)

        self.enterContext(patch.object(archive_review, "parse", side_effect=source))
        self.enterContext(patch.object(recorded_vrf, "validate", side_effect=scope))

        def sequence(lines):
            put(lines[0], COMMANDS[IOS]["vrfs"], listing)
            put(lines[1], COMMANDS[IOS]["routes"], b"fixture")
            put(lines[2], self.named.name, b"fixture")
            put(lines[3], self.cef.name, self.cef.body)
            put(lines[4], self.cef.name, self.cef.body)
            lines[4]["error"] = {}

        self.change_log(1, sequence)
        result = self.build(before=False)
        records = result["sources"][0]["devices"][1]["events"]
        record = records[3]
        self.assertEqual(record["status"], "parsed")
        self.assertEqual(record["scope"]["route_event"], 3)
        self.assertEqual(record["scope"]["base_route_event"], 2)
        self.assertIsNone(record["request"])
        self.assertNotIn("overlap", record)
        self.assertNotIn("context_sha256", records[4])
        for f in self.report.iterdir():
            self.assertNotIn(b"BLUE", f.read_bytes())
        out = self.base / "private-table"
        archive_bundle.table(
            self.report, self.source, out, device=2, event=4, expected=self.pin
        )
        selected = decode((out / "table.json").read_bytes())
        self.assertNotIn("positions", selected)
        self.assertEqual(
            sha(encoded(selected["cef_context"])), record["context_sha256"]
        )

    def test_igmp_qualifiers_do_not_confuse_vlans_or_dhcp_bindings(self):
        from relaymap import recorded_snooping
        from tests.test_recorded_snooping import OFF, body, classic

        name = " " * 23
        self.enterContext(
            patch.object(recorded_snooping, "_REQUEST", sha(name.encode()))
        )
        self.assertEqual(
            archive_match.classify("cisco@ios", name)[:2],
            ("recorded_table", "igmp_snooping"),
        )
        self.assertEqual(
            archive_match.classify("cisco@ios", COMMANDS[IOS]["snooping"])[1],
            "snooping",
        )
        self.change_log(
            1, lambda items: put(items[0], name, body(OFF + classic(1) + classic(2)))
        )
        before = self.review()["devices"][1]
        self.change_log(
            1, lambda items: put(items[0], name, body(OFF + classic(2) + classic(1)))
        )
        after = self.review()["devices"][1]
        change = archive_review._compare_results(before, after)
        self.assertEqual(
            [c["state"] for c in change if c["dataset"] == "igmp_snooping"],
            ["order_only"],
        )
        self.assertEqual(after["events"][0]["rows"], 2)

    def test_protocol_sources_remain_in_their_own_display(self):
        from relaymap import recorded_protocols as protocols
        from tests.test_recorded_protocols import APP, BGP, OSPF, body

        name = " " * 37
        self.enterContext(patch.object(protocols, "_NORMAL", sha(name.encode())))

        def sample(lines):
            put(lines[0], name, body(APP + OSPF + BGP))
            put(lines[1], name, body([]))

        self.change_log(1, sample)
        model = self.build(before=False)
        r, banner = model["sources"][0]["devices"][1]["events"][:2]
        self.assertEqual(r["rows"], 3)
        self.assertEqual(banner["status"], "routing_protocol_banner_only")
        self.assertNotIn("routing_source_rows", banner)
        self.assertNotIn("routing_information_sources", str(model))
        dest = self.base / "processes"
        archive_bundle.table(
            self.report, self.source, dest, device=2, event=1, expected=self.pin
        )
        raw = decode((dest / "table.json").read_bytes())
        notes = raw["recorded_context"]
        self.assertEqual(
            r["routing_source_rows"],
            sum(len(n["routing_information_sources"]) for n in notes),
        )
        self.assertEqual(
            notes[1]["routing_information_sources"][0]["gateway"], "192.0.2.2"
        )
        self.assertEqual(
            notes[2]["routing_information_sources"][0]["gateway"], "192.0.2.3"
        )

    def test_bgp_summary_needs_its_peer_immediately_before_it(self):
        from relaymap import recorded_bgp
        from tests.test_recorded_bgp import IDLE
        from tests.test_recorded_bgp import body as detail
        from tests.test_recorded_bgp_summary import body as summary
        from tests.test_recorded_bgp_summary import peer

        name = "!" * 21
        self.enterContext(patch.object(recorded_bgp, "_MAPPED", sha(name.encode())))

        def sample(entries):
            put(entries[0], name, detail(IDLE))
            put(entries[1], "show bgp all summary", summary(peer(value="Idle")))
            put(entries[2], "show bgp all summary", summary(peer(value="Idle")))
            put(entries[3], name, detail(IDLE))
            put(entries[4], "show bgp all summary", summary(peer(value="Active")))

        self.change_log(1, sample)
        doc = self.build(before=False)
        ref, ok, stale, _, conflict = doc["sources"][0]["devices"][1]["events"]
        self.assertEqual(ok["status"], "parsed")
        self.assertEqual(ok["bgp_check"]["detail_rows_sha256"], ref["rows_sha256"])
        self.assertEqual(ok["bgp_check"]["state_agreements"], 1)
        self.assertFalse(ok["bgp_check"]["prefix_counts_verified"])
        self.assertEqual(stale["status"], "bgp_detail_unavailable")
        self.assertEqual(conflict["status"], "bgp_summary_state_mismatch")
        self.assertNotIn("bgp_check", conflict)

    def test_corrected_vrf_inventory_precedes_scope_evidence_and_cannot_restore(self):
        from relaymap import archive_jobs
        from tests.test_recorded_vrf_detail import V6, section

        original = section(ports=("Lo1", "Gi1/2.8"), v6=V6).encode()
        native = archive_review.parse(IOS, "vrfs", original)
        self.assertEqual(native[0]["interfaces"], [])
        self.change_log(1, lambda lines: put(lines[0], COMMANDS[IOS]["vrfs"], original))
        model = self.build(before=False)
        device = model["sources"][0]["devices"][1]
        first = device["events"][0]
        self.assertEqual(first["status"], "parsed")
        self.assertNotIn("archive_recovery", first)
        self.assertEqual(device["counts"]["archive_corrected"], 1)
        receipt = first["detail_correction"]
        self.assertEqual(receipt["original_rows_sha256"], sha(encoded(native)))
        self.assertEqual(receipt["added_interfaces"], 2)
        self.assertNotEqual(first["rows_sha256"], receipt["original_rows_sha256"])
        self.assertEqual(
            archive_jobs._decision(SimpleNamespace(platform=IOS), "vrfs", [first]),
            "withheld",
        )
        for value in (b"Gi1/2.8", b"BLUE"):
            self.assertNotIn(value, encoded(model))
        dest = self.base / "repaired"
        archive_bundle.table(
            self.report, self.source, dest, expected=self.pin, device=2, event=1
        )
        selected = decode((dest / "table.json").read_bytes())
        self.assertEqual(sha(encoded(selected["rows"])), first["rows_sha256"])
        self.assertEqual(selected["rows"][0]["interfaces"], ["Lo1", "Gi1/2.8"])
        self.assertEqual(selected["entry"]["detail_correction"], receipt)

    def test_mpls_only_with_a_unique_previous_confirmed_global_table(self):
        detail = SimpleNamespace(dataset="cef_detail", match="recorded")
        mpls = SimpleNamespace(
            dataset=recorded_mpls.DATASET,
            match="recorded_table",
            body=raw(HEAD + SINGLE),
        )
        rows = recorded_mpls.parse(mpls.body)
        refs = prior(pair())

        def accepted(obj, scope=False):
            old = self.cef if scope else detail
            obj.update(
                old,
                {**refs, "route_check": {}, "status": "parsed"},
                refs["rows"],
                refs["notes"],
            )

        earlier = archive_prior.Earlier(self.device)
        self.assertEqual(
            earlier.confirm(mpls, {"event": 9}, rows), "cef_evidence_unavailable"
        )
        accepted(earlier, True)
        self.assertEqual(
            earlier.confirm(mpls, {"event": 9}, rows), "cef_evidence_unavailable"
        )
        accepted(earlier)
        self.assertEqual(
            earlier.confirm(mpls, {"event": 4}, rows), "cef_evidence_unavailable"
        )
        target = {"event": 9}
        self.assertIsNone(earlier.confirm(mpls, target, rows))
        self.assertEqual(target["cef_check"]["global_paths"], 1)
        self.assertNotIn(b"198.51.100.", encoded(target))
        accepted(earlier)
        self.assertEqual(
            earlier.confirm(mpls, {"event": 9}, rows), "cef_evidence_unavailable"
        )
        earlier.update(detail, {"event": 10, "status": "reported_error"}, None, None)
        self.assertFalse(earlier.cef)
