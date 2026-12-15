"""Test the two frame gates and the selected private table without a live request."""

from unittest.mock import patch

from relaymap import archive_bundle, archive_cisco, archive_match, recorded_ldp
from relaymap.archive_reader import decode, encoded, sha
from tests.test_archive_cisco_evidence import put
from tests.test_archives import Local
from tests.test_recorded_ldp import body, peer


class LdpFrames(Local):
    def test_saved_fingerprints_are_frame_specific(self):
        for key, legacy in (("_LEGACY", True), ("_MAPPED", False)):
            name = " " * 47
            with patch.object(recorded_ldp, key, sha(name.encode())):
                self.assertEqual(
                    archive_match.classify("cisco@ios", name, legacy=legacy),
                    (archive_cisco.FORM, recorded_ldp.DATASET, ()),
                )
                for invalid in (not legacy, None, 1):
                    self.assertIsNone(
                        archive_cisco.identify("cisco@ios", name, legacy=invalid)
                    )
                self.assertIsNone(
                    archive_cisco.identify("cisco@ios-xe", name, legacy=legacy)
                )

    def test_peer_data_requires_a_valid_frame_and_selected_export(self):
        name = " " * 47
        self.enterContext(patch.object(recorded_ldp, "_MAPPED", sha(name.encode())))

        def inject(lines):
            for item in lines[:5]:
                put(item, name, body(peer()))
            lines[1]["command"]["responseRaw"] = "broken"
            lines[2]["error"] = {}
            put(lines[3], name, body(peer()[:-1]))
            lines[4]["command"]["responseRaw"] = (
                "broken" + lines[4]["command"]["responseRaw"]
            )

        self.change_log(1, inject)
        model = self.build(before=False)
        records = model["sources"][0]["devices"][1]["events"]
        accepted, echo, error, partial, mismatch = records[:5]
        self.assertEqual((accepted["status"], accepted["rows"]), ("parsed", 1))
        self.assertEqual(accepted["context"], {"oper_estab_displayed": 1})
        self.assertEqual(echo["status"], "missing_echo")
        self.assertEqual(mismatch["status"], "echo_mismatch")
        self.assertEqual(error["status"], "reported_error")
        self.assertNotEqual(partial["status"], "parsed")
        for record in (echo, error, partial, mismatch):
            self.assertNotIn("rows_sha256", record)
        for f in self.report.iterdir():
            self.assertNotIn(b"198.51.100.10", f.read_bytes())
        out = self.base / "private-peers"
        options = {"device": 2, "event": 1, "expected": self.pin}
        first = archive_bundle.table(self.report, self.source, out, **options)
        self.assertEqual(
            archive_bundle.table(
                self.report, self.source, out, verify_output=True, **options
            ),
            first,
        )
        table = decode((out / "table.json").read_bytes())
        self.assertEqual(table["rows"], recorded_ldp.parse(body(peer())))
        self.assertEqual(
            sha(encoded(table["recorded_context"])), accepted["context_sha256"]
        )
