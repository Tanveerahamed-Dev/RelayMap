"""Legacy digest stand-ins prove the boundary without authoring any abbreviation."""

from types import SimpleNamespace
from unittest.mock import patch

from relaymap import (
    archive_events,
    archive_match,
    archive_prior,
    archive_review,
    recorded_vrf,
)
from relaymap import recorded_legacy_vrf as short
from relaymap.archive_reader import encoded, sha
from tests.test_archives import Local
from tests.test_recorded_legacy_vrf import ARP_ENTRY, IOS, body, inventory, receipt


class CompactMembership(Local):
    def setUp(self):
        super().setUp()
        self.compact = "!" * 9
        self.full = "!" * 14
        tail = "@" * 8
        left, right = "!" * 11, "!"
        self.scoped = left + "BLUE" + right + tail
        self.enterContext(patch.object(short, "_SHORT", sha(self.compact.encode())))
        self.enterContext(patch.object(short, "_FULL", sha(self.full.encode())))
        self.enterContext(
            patch.object(
                short,
                "_FORMS",
                (("arp", len(left), len(right), sha((left + "\0" + right).encode())),),
            )
        )
        self.enterContext(patch.object(recorded_vrf, "_SUFFIX", sha(tail.encode())))
        self.device = {
            "state": "tracked",
            "format": "legacy",
            "family": "cisco@ios",
            "profile": IOS,
        }

    def log(self, values, close=True):
        def marker(name):
            return b"test#\x07" + name.encode("ascii") + b"\r\n"

        raw = b"".join(marker(name) + reply for name, reply in values)
        if close:
            raw += marker("!")
        ev = archive_events.events(raw, "legacy", {}, "cisco@ios", IOS)
        item = dict(self.device)
        archive_review._process(item, ev, {}, {}, None, None)
        self.assertNotIn(b"BLUE", encoded(item))
        return item

    def test_abbreviated_inventory_and_scoped_calls_need_legacy_format(self):
        self.assertEqual(
            archive_match.classify("cisco@ios", self.full)[1], "vrf_membership"
        )
        for name in (self.compact, self.scoped):
            self.assertIsNone(archive_match.classify("cisco@ios", name)[1])
            self.assertIsNone(
                archive_match.classify("cisco@ios-xe", name, legacy=True)[1]
            )
            self.assertIsNotNone(
                archive_match.classify("cisco@ios", name, legacy=True)[1]
            )
        good = self.log([(self.compact, body(inventory())), (self.scoped, ARP_ENTRY)])
        listing, arp = good["events"]
        self.assertEqual((arp["rows"], arp["status"]), (1, "parsed"))
        self.assertEqual(arp["scope"]["inventory_sha256"], listing["rows_sha256"])
        self.assertEqual(arp["scope"]["inventory_kind"], "compact")
        self.assertEqual(arp["scope"]["inventory_event"], 1)
        self.assertEqual(arp["scope"]["basis"], "interface_membership")
        self.assertIsNone(arp["request"])
        self.assertNotIn("overlap", arp)

    def test_unconfirmed_duplicate_failed_or_future_do_not_bind(self):
        first = (self.compact, body(inventory()))
        query = (self.scoped, ARP_ENTRY)
        for seq, closed in (
            ([query, first], True),
            ([first, first, query], True),
            ([first, (self.compact, b"\r\n"), query], True),
            ([first, query], False),
        ):
            result = self.log(seq, closed)
            (only,) = [v for v in result["events"] if v["dataset"] == "arp"]
            self.assertNotIn("rows_sha256", only)
            self.assertNotEqual(only["status"], "parsed")

    def test_detailed_inventory_cannot_substitute_for_compact(self):
        prior = archive_prior.Earlier(self.device)
        (doc,) = receipt()
        prior.update(
            SimpleNamespace(match="recorded", dataset="vrfs"),
            dict(doc, status="parsed"),
            doc["rows"],
            None,
        )
        candidate = SimpleNamespace(
            name=self.scoped, dataset="arp", frame="paired_markers", body=ARP_ENTRY
        )
        self.assertIsNone(prior.scoped(candidate, 7)[0])
        self.assertTrue(prior.inventory)
        self.assertEqual(prior.compact, [])
