"""Cross-provider snapshots cannot share an inventory or acquire device login rights."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import history, sites
from relaymap.catalyst_capture import collect
from relaymap.catalyst_input import Responses
from relaymap.changes import changes
from relaymap.engine import digest, encode, verify
from relaymap.report import workspace
from relaymap.workspace import (
    build_catalyst_demo,
    build_manager_demo,
    build_routeros_demo,
)
from tests.catalyst_samples import SCOPE, alter, bodies, pages
from tests.test_scheduling import cli


class Interoperability(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        cls.root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.sources = cls.root / "inputs"
        cls.center = build_catalyst_demo(cls.sources / "Campus")
        cls.manager = build_manager_demo(cls.sources / "Overlay")
        cls.routers = build_routeros_demo(cls.sources / "Routers")
        cli("meraki", "demo", "--out", cls.sources / "Dashboard")
        cls.dashboard = verify(cls.sources / "Dashboard")

    def test_every_other_provider_is_a_separate_comparison_domain(self):
        for other in (self.manager, self.dashboard, self.routers):
            with self.subTest(kind=other["source"]):
                for before, after in ((self.center, other), (other, self.center)):
                    self.assertEqual(
                        changes(before, after)["caveats"], ["controller_source_changed"]
                    )
                    report = workspace(after, before)
                    self.assertIn("centerLinkDetail", report)
                    self.assertIn("controller_source_changed", report)

    def test_older_controller_generations_keep_their_original_detail_handlers(self):
        latest = workspace(self.manager)
        self.assertIn("addEventListener('click',()=>snapshotInfo())", latest)
        prior = workspace({**self.manager, "collector": "0.22.0"})
        self.assertIn("addEventListener('click',snapshotInfo)", prior)

    def test_named_reports_keep_controller_review_in_the_partial_bucket(self):
        out = self.root / "group"
        named = [
            (key, self.sources / key)
            for key in ("Campus", "Overlay", "Routers", "Dashboard")
        ]
        record = sites.build(out, named=named)
        self.assertEqual(
            sites.verify_sites(out, named=named, expected=record["sha256"]), record
        )
        content = json.loads((out / "sites.json").read_bytes())
        campus = [d for d in content["devices"] if d["site"] == "Campus"]
        self.assertEqual(len(campus), 3)
        self.assertTrue(all(d["login_ip"] is None for d in campus))
        self.assertTrue(
            all(d["snapshot_sha256"] == digest(encode(self.center)) for d in campus)
        )
        self.assertEqual(
            next(row for row in content["sites"] if row["site"] == "Campus")["state"],
            "partial",
        )

    def test_history_replays_a_mixed_controller_source_set(self):
        output = self.root / "history"
        book = history.build(self.sources, output)
        self.assertEqual(len(book["runs"]), 4)
        self.assertFalse(book["issues"])
        self.assertEqual(history.verify_history(output, source=self.sources), book)
        track = history.trace(book, "atrium-01")["series"]
        self.assertEqual(len(track), 1)
        self.assertEqual(track[0]["family"], "catalyst_files")
        self.assertEqual(len(track[0]["observations"]), 1)

    def test_native_markup_remains_text_and_does_not_become_a_url(self):
        sample = pages()
        hostile = "</script><b>untrusted</b>"
        alter(sample, "devices-1.json", lambda rows: rows[0].update(hostname=hostile))
        output = self.root / "filtered"
        record = collect(SCOPE, Responses(bodies(self.root / "files", sample)), output)
        self.assertEqual(verify(output), record)
        self.assertIn(hostile.encode(), (output / "snapshot.json").read_bytes())
        html = (output / "report.html").read_text("utf8")
        self.assertNotIn(hostile, html)
        self.assertIn(r"\u003c/script\u003e\u003cb\u003euntrusted", html)
        self.assertIn("default-src 'none'", html)
