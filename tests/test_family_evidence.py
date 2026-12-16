"""Offline family label tests with independently authored miniature replies."""

import io
import json
import hashlib
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from relaymap.cli import main
from relaymap.family_evidence import classify_with_family_evidence
from relaymap.identification import VERSION_PROFILES
from relaymap.inventory import DETECTABLE, classify


ROOT = Path(__file__).resolve().parents[1] / "examples" / "identification" / "responses"
UPTIME = b"fixture-access-41 uptime is 3 days, 6 hours\n"
HEADER = b"Cisco IOS XE Software, Version 17.09.04a\n"
NOTICE = b"Cisco IOS-XE software, Copyright (c) 2011-2024 by cisco Systems, Inc.\n"


def ios_release(version=b"17.9.4a", *, inline=False):
    title = b"Cisco IOS Software, IOS-XE Software" if inline else b"Cisco IOS Software [Lab]"
    return title + b", Example Network Software (LAB_EXAMPLE), Version " + version + b", RELEASE SOFTWARE (lab1)\n"


def review(body, candidates=DETECTABLE):
    return classify_with_family_evidence(body, candidates)


def identify_cli(path, *args):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr), patch(
        "socket.socket", side_effect=AssertionError("saved-response path must not open a socket")
    ):
        code = main(["identify", str(path), *args])
    return code, json.loads(stdout.getvalue())


class FamilyEvidenceTests(unittest.TestCase):
    def assert_withheld(self, body, reason, profile="cisco_ios"):
        old, report = review(body)
        self.assertEqual(old, classify(body))
        self.assertEqual(old["matched_profile"], profile)
        self.assertEqual(report["state"], "withheld")
        self.assertIsNone(report["family"])
        self.assertEqual(report["reason"], reason)
        return report

    def test_paired_release_and_line_numbers(self):
        content = b"\n" + HEADER + b"\n" + ios_release() + UPTIME
        for nl in (b"\n", b"\r\n", b"\r\r\n"):
            with self.subTest(line_end=nl):
                old, report = review(content.replace(b"\n", nl))
                self.assertEqual(old["matched_profile"], "cisco_ios")
                self.assertEqual(report, {
                    "state": "observed",
                    "vendor": "cisco",
                    "family": "ios-xe",
                    "reason": None,
                    "evidence": [
                        {"kind": "profile_heading", "line": 4},
                        {"kind": "dedicated_xe_heading", "line": 2},
                    ],
                })

    def test_inline_heading_and_existing_example(self):
        for data in (ios_release(inline=True) + UPTIME, (ROOT / "floor-01/version.txt").read_bytes()):
            with self.subTest(digest=hashlib.sha256(data).hexdigest()):
                old, report = review(data)
                self.assertEqual(old["matched_profile"], "cisco_ios")
                self.assertEqual(report["family"], "ios-xe")
                self.assertIn({"kind": "inline_xe_heading", "line": 1}, report["evidence"])

    def test_never_infer_classic_or_xe_from_image_or_description(self):
        base = ios_release(b"15.2(4)M9").replace(b"LAB_EXAMPLE", b"LAB_IOS-XE") + UPTIME
        decoys = (
            b"",
            b"Description: Cisco IOS XE Software, Version 15.2\n",
            b"fixture-access-41# echo Cisco IOS XE Software, Version 15.2\n",
            "Cisco İOS XE Software, Version 15.2\n".encode(),
        )
        for decoy in decoys:
            with self.subTest(decoy=decoy):
                old, report = review(decoy + base)
                self.assertEqual(old["matched_profile"], "cisco_ios")
                self.assertEqual(report["state"], "family_only")
                self.assertEqual(report["family"], "ios-family")
                self.assertEqual(report["reason"], "ios_variant_not_established")

    def test_release_mismatch_or_unsupported_grammar(self):
        common = ios_release() + UPTIME
        bad_headers = (
            (HEADER.replace(b"04a", b"04b"), "xe_release_mismatch"),
            (HEADER.replace(b"04a", b"05a"), "xe_release_mismatch"),
            (HEADER.replace(b"17.09.04a", b"invalid"), "xe_releases_not_comparable"),
            (HEADER.rstrip() + b", Version 17.09.04a\n", "xe_releases_not_comparable"),
            (HEADER.rstrip() + b", unrelated details\n", "xe_releases_not_comparable"),
            (b"Cisco IOS XE Software !!\n", "xe_releases_not_comparable"),
        )
        for head, reason in bad_headers:
            with self.subTest(head=head):
                self.assert_withheld(head + common, reason)
        self.assert_withheld(
            ios_release(b"pasted text", inline=True) + UPTIME, "unsupported_primary_release_format"
        )
        self.assert_withheld(
            ios_release(b"17..04a", inline=True) + UPTIME, "unsupported_primary_release_format"
        )
        self.assert_withheld(
            ios_release(b"not-a-version, Version 17.9.4a", inline=True) + UPTIME,
            "missing_primary_version_value",
        )

    def test_copyright_notice_is_not_identity_or_duplicate_evidence(self):
        for data in (HEADER + ios_release(), ios_release(inline=True)):
            with self.subTest(head=data.splitlines()[0]):
                old, report = review(data + NOTICE + UPTIME)
                self.assertEqual(old["matched_profile"], "cisco_ios")
                self.assertEqual(report["family"], "ios-xe")
                self.assertNotIn(
                    len(data.splitlines()) + 1, [x["line"] for x in report["evidence"]]
                )
        old, report = review(ios_release() + NOTICE + UPTIME)
        self.assertEqual(old["matched_profile"], "cisco_ios")
        self.assertEqual(report["state"], "family_only")
        self.assert_withheld(
            HEADER + ios_release() + NOTICE + UPTIME + HEADER, "multiple_xe_headings"
        )
        self.assert_withheld(
            HEADER + ios_release() + NOTICE.replace(b"Systems", b"Unofficial") + UPTIME,
            "multiple_xe_headings",
        )

    def test_repeated_mixed_or_misplaced_xe_heading(self):
        common = ios_release() + UPTIME
        self.assert_withheld(HEADER + HEADER + common, "multiple_xe_headings")
        self.assert_withheld(HEADER + common + b"Cisco IOS XE Software !!\n", "multiple_xe_headings")
        self.assert_withheld(HEADER + ios_release(inline=True) + UPTIME, "multiple_xe_headings")
        self.assert_withheld(common + HEADER, "xe_heading_outside_version_block")
        self.assert_withheld(
            HEADER + b"An unrelated banner separates the lines\n" + common,
            "xe_heading_outside_version_block",
        )
        self.assert_withheld(UPTIME + HEADER + ios_release(), "unexpected_version_record_order")
        self.assert_withheld(
            HEADER + common + "an extra line separator\u2028ended the block\n".encode(),
            "nonstandard_version_line_break",
        )

    def test_ambiguous_software_records_refuse_xe_even_when_version_matches(self):
        intact = HEADER + ios_release() + UPTIME
        for version in (b"16.4.2", b"17.9.4a"):
            donor = b"Training Software (DUMMY), Version " + version + b", RELEASE SOFTWARE (example)\n"
            for candidate in (donor + intact, intact + donor):
                with self.subTest(version=version, before=candidate.startswith(donor)):
                    w = self.assert_withheld(candidate, "multiple_software_version_records")
                    self.assertTrue(any(x["kind"] == "software_version_record" for x in w["evidence"]))
        donor = b"Training Software (DUMMY), Version 17.9.4a, RELEASE SOFTWARE (example)\n"
        self.assert_withheld(
            HEADER + b"Cisco IOS Software\n" + UPTIME + donor, "missing_primary_version_value"
        )

    def test_known_profiles_and_no_classification(self):
        expected = {
            "core-01": ("cisco_nxos", "nx-os"),
            "border-01": ("arista_eos", "eos"),
            "lab-01": ("juniper_junos", "junos"),
            "closet-01": ("brocade_fastiron", "fastiron"),
            "firewall-01": ("cisco_asa", "asa"),
            "metro-01": ("cisco_xr", "ios-xr"),
        }
        for target, (profile, family) in expected.items():
            with self.subTest(target=target):
                old, report = review((ROOT / target / "version.txt").read_bytes(), VERSION_PROFILES)
                self.assertEqual(old["matched_profile"], profile)
                self.assertEqual((report["state"], report["family"]), ("observed", family))
        xr = (ROOT / "metro-01/version.txt").read_bytes()
        old, report = review(HEADER + xr, ("cisco_xr",))
        self.assertEqual(old["matched_profile"], "cisco_xr")
        self.assertEqual(report["reason"], "xe_heading_conflicts_with_profile")
        self.assertIsNone(report["family"])
        old, report = review((ROOT / "edge-west/version.txt").read_bytes(), ("cisco_s300",))
        self.assertEqual(old["matched_profile"], "cisco_s300")
        self.assertEqual(report["state"], "profile_only")
        self.assertIsNone(report["family"])
        eos = (ROOT / "border-01/version.txt").read_bytes()
        for body in (b"", b"\xff", b"% Invalid input\n",
                     (ROOT / "mixed-01/version.txt").read_bytes(), HEADER + eos):
            with self.subTest(digest=hashlib.sha256(body).hexdigest()):
                old, report = review(body)
                self.assertIsNone(old["matched_profile"])
                self.assertEqual(report["state"], "withheld")
                self.assertEqual(report["reason"], old["error"])
                self.assertEqual(report["evidence"], [])


    def test_cli_opt_in_keeps_legacy_outputs_original_byte_digest_and_input(self):
        with tempfile.TemporaryDirectory() as scratch:
            file = Path(scratch) / "saved.txt"
            for original, expected_state, expected_code in (
                (HEADER + ios_release() + UPTIME, "observed", 0),
                (ios_release() + UPTIME, "family_only", 2),
                (HEADER + HEADER + ios_release() + UPTIME, "withheld", 2),
            ):
                with self.subTest(state=expected_state):
                    body = original.replace(b"\n", b"\r\n")
                    file.write_bytes(body)
                    mtime = file.stat().st_mtime_ns
                    plain, old_match = identify_cli(file)
                    explained, old_view = identify_cli(file, "--explain")
                    enriched, new_view = identify_cli(file, "--family-evidence")
                    self.assertEqual((plain, old_match), (0, {"matched_profile": "cisco_ios"}))
                    self.assertEqual(explained, 0)
                    self.assertEqual(enriched, expected_code)
                    addon = new_view.pop("family_evidence")
                    self.assertEqual(addon["state"], expected_state)
                    self.assertEqual(new_view, old_view)
                    self.assertEqual(new_view["sha256"], hashlib.sha256(body).hexdigest())
                    self.assertEqual(file.read_bytes(), body)
                    self.assertEqual(file.stat().st_mtime_ns, mtime)
                    self.assertEqual(list(file.parent.iterdir()), [file])
