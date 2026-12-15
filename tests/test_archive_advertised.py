"""Saved BGP advertisements need a unique chain, with no identifying text in reports."""

import csv
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from relaymap import (
    archive_bundle,
    archive_cisco,
    archive_jobs,
    archive_match,
    archive_prior,
    recorded_advertised,
    recorded_bgp,
    recorded_bgp_summary,
    recorded_vrf,
)
from relaymap.archive_reader import decode, encoded, sha
from relaymap.catalog import COMMANDS
from tests.test_archive_cisco_evidence import put
from tests.test_archives import Local
from tests.test_recorded_advertised import (
    BASE,
    NAMED,
    PADDING,
    ZERO,
    display,
    evidence,
    route,
)
from tests.test_recorded_bgp import IDLE
from tests.test_recorded_bgp import body as detail_body
from tests.test_recorded_bgp_summary import PREFIX, body, detail, peer
from tests.test_recorded_vrf_detail import IOS, section


class Advertisements(Local):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(recorded_vrf, "_SUFFIX", sha(PADDING.encode())))
        self.name = "!" * 21
        self.enterContext(
            patch.object(recorded_bgp, "_MAPPED", sha(self.name.encode()))
        )
        self.device = {"family": "cisco@ios", "format": "structured", "profile": IOS}

    def test_no_legacy_dispatch_or_live_restore(self):
        for request in (BASE, NAMED):
            name = request + PADDING
            self.assertEqual(
                archive_match.classify("cisco@ios", name),
                (archive_match.PEER, recorded_advertised.DATASET, ()),
            )
            for mode in (True, None, 0, 1):
                self.assertIsNone(
                    archive_match.classify("cisco@ios", name, legacy=mode)[1]
                )
        self.assertEqual(
            archive_jobs._decision(
                SimpleNamespace(platform=IOS), recorded_advertised.DATASET, []
            ),
            "special_selection",
        )

    def test_missing_ambiguous_and_failed_predecessors(self):
        e = evidence()
        capture = SimpleNamespace(
            dataset=recorded_advertised.DATASET,
            name=BASE + PADDING,
            frame="echo_prompt",
            body=display(route()),
        )
        first = SimpleNamespace(dataset=recorded_bgp.DATASET, match=archive_cisco.FORM)
        second = SimpleNamespace(
            dataset=recorded_bgp_summary.DATASET, match=archive_cisco.FORM
        )
        check = {"detail_event": 7, "detail_rows_sha256": e["prior"]["rows_sha256"]}

        def accept(chain, role, record):
            chain.update(role, {**record, "status": "parsed"}, record["rows"], None)

        def populate(chain, proof=check):
            accept(chain, first, e["prior"])
            accept(chain, second, {**e["prior_summary"], "bgp_check": proof})

        for bad in (
            {"format": "legacy"},
            {"profile": "cisco_nxos"},
            {"family": "cisco@nx-os"},
        ):
            prior = archive_prior.Earlier({**self.device, **bad})
            populate(prior)
            self.assertIsNone(prior.advertised(capture, 12)[0])
        for stale in (
            {},
            {**check, "detail_rows_sha256": "0" * 64},
            {**check, "detail_event": 6},
        ):
            prior = archive_prior.Earlier(self.device)
            populate(prior, stale)
            self.assertIsNone(prior.advertised(capture, 12)[0])
        for role in (first, second):
            prior = archive_prior.Earlier(self.device)
            populate(prior)
            self.assertEqual(len(prior.advertised(capture, 12)[0]), 1)
            prior.update(role, {"status": "reported_error", "event": 9}, None, None)
            self.assertIsNone(prior.advertised(capture, 12)[0])
        prior = archive_prior.Earlier(self.device)
        accept(prior, first, {**e["prior"], "event": 4})
        populate(prior)
        self.assertEqual(prior.advertised(capture, 12)[2], "ambiguous_bgp_detail")

    def test_new_inventory_cannot_reuse_peer_receipts_from_a_previous_rd(self):
        e = evidence("BLUE")
        prior = archive_prior.Earlier(self.device)
        (inventory,) = e["inventory"]

        def accept(dataset, receipt, **extra):
            prior.update(
                SimpleNamespace(dataset=dataset, match=archive_cisco.FORM),
                {**receipt, **extra, "status": "parsed"},
                receipt["rows"],
                None,
            )

        accept("vrfs", inventory)
        accept(recorded_bgp.DATASET, e["prior"])
        accept(
            recorded_bgp_summary.DATASET,
            e["prior_summary"],
            bgp_check={
                "detail_event": 7,
                "detail_rows_sha256": e["prior"]["rows_sha256"],
            },
        )
        prior.update(
            SimpleNamespace(dataset="vrfs", match="exact"),
            {"event": 9, "status": "reported_error"},
            None,
            None,
        )
        changed = [{**inventory["rows"][0], "rd": "64512:10"}]
        accept(
            "vrfs", {"event": 10, "rows": changed, "rows_sha256": sha(encoded(changed))}
        )
        for raw in (
            ZERO,
            display(route(), named=True).replace(b"64512:9", b"64512:10"),
        ):
            capture = SimpleNamespace(
                dataset=recorded_advertised.DATASET,
                frame="echo_prompt",
                name=NAMED + PADDING,
                body=raw,
            )
            self.assertEqual(
                prior.advertised(capture, 12), (None, {}, "bgp_advertised_event_order")
            )

    def test_real_inactive_and_malformed_frames_do_not_establish_zero(self):
        def inject(lines):
            put(lines[0], self.name, detail_body(IDLE))
            put(lines[1], "show bgp all summary", body(peer(value="Idle")))
            for line in lines[2:5]:
                put(line, BASE + PADDING, ZERO)
            lines[3]["command"]["responseRaw"] = (
                "bad" + lines[3]["command"]["responseRaw"]
            )
            lines[4]["error"] = {}

        self.change_log(1, inject)
        events = self.review()["devices"][1]["events"]
        self.assertEqual(
            [e["status"] for e in events],
            [
                "parsed",
                "parsed",
                "bgp_advertised_peer_inactive",
                "echo_mismatch",
                "reported_error",
            ],
        )
        for e in events[2:]:
            self.assertIsNone(e["request"])
            self.assertNotIn("empty_summary", e)
            self.assertNotIn("peer_advertisement", e)

    def test_masked_named_table_zero_and_prior_links_survive_reconstruction(self):
        # Supply one already-projected established peer. Framing, VRF parsing,
        # summary parsing, all joins and the advertisement reader run normally.
        role = recorded_bgp.DATASET
        prior = replace(
            archive_cisco._READERS[role],
            parse=lambda raw: [detail(scope="BLUE")],
            annotate=lambda raw, rows: [
                {"state": "established", "statistics": "not_displayed"}
            ],
        )
        self.enterContext(patch.dict(archive_cisco._READERS, {role: prior}))
        listing = section().replace("default RD 65000:1", "default RD 64512:9").encode()

        def inject(lines):
            put(lines[0], COMMANDS[IOS]["vrfs"], listing)
            put(lines[1], self.name, b"simulated detail")
            put(
                lines[2],
                "show bgp all summary",
                body(
                    peer(value="3"),
                    top=["For address family: VPNv4 Unicast", *PREFIX[1:]],
                ),
            )
            put(lines[3], NAMED + PADDING, display(route(), named=True))
            put(lines[4], NAMED + PADDING, ZERO)

        self.change_log(1, inject)
        self.change_log(2, lambda lines: put(lines[1], NAMED + PADDING, ZERO))
        doc = self.build(before=False)
        devices = doc["sources"][0]["devices"]
        vrf, peers, summary, full, empty = devices[1]["events"]
        foreign = next(r for r in devices[2]["events"] if r["event"] == 2)
        self.assertEqual(foreign["status"], "bgp_detail_unavailable")
        for e in (full, empty):
            self.assertEqual(e["status"], "parsed")
            self.assertIsNone(e["request"])
            self.assertNotIn("overlap", e)
            q = e["peer_advertisement"]
            self.assertEqual(q["inventory_sha256"], vrf["rows_sha256"])
            self.assertEqual(q["detail_rows_sha256"], peers["rows_sha256"])
            self.assertEqual(q["summary_rows_sha256"], summary["rows_sha256"])
            self.assertEqual(q["printed_prefixes"], e["rows"])
            self.assertEqual(q["rd_confirmed"], bool(e["rows"]))
        self.assertEqual((full["rows"], empty["empty_summary"]["prefixes"]), (1, 0))
        for f in self.report.iterdir():
            payload = f.read_bytes()
            for needle in (b"BLUE", b"192.0.2.1", b"64512:9", b"203.0.113.0/24"):
                self.assertNotIn(needle, payload)
        with (self.report / "events.csv").open(
            encoding="utf-8-sig", newline=""
        ) as stream:
            rows = [
                r for r in csv.DictReader(stream) if r["match"] == archive_match.PEER
            ]
        self.assertEqual([r["printed_prefixes"] for r in rows], ["1", "0", ""])
        self.assertEqual(
            [
                rows[0][k]
                for k in ("inventory_event", "bgp_detail_event", "bgp_summary_event")
            ],
            ["1", "2", "3"],
        )
        for e in (full, empty):
            dest = self.base / str(e["event"])
            archive_bundle.table(
                self.report,
                self.source,
                dest,
                device=2,
                event=e["event"],
                expected=self.pin,
            )
            data = decode((dest / "table.json").read_bytes())
            self.assertEqual(sha(encoded(data["rows"])), e["rows_sha256"])
            self.assertNotIn("positions", data)
            if e["rows"]:
                self.assertEqual(data["rows"][0]["default_vrf"], "BLUE")
            else:
                self.assertEqual(data["empty_summary"], e["empty_summary"])
