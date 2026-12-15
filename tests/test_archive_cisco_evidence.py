"""Exercise full archive identification, segmentation, replay and separation from jobs."""

import csv
import io
from unittest.mock import patch

from relaymap import (
    archive_bundle,
    archive_match,
    archive_signals,
    ios_health,
    recorded_vrf,
)
from relaymap.archive_reader import decode, encoded, sha
from relaymap.catalog import COMMANDS, command_for
from relaymap.inventory import PAGING
from tests.test_archives import Local
from tests.test_ios_health import SAMPLES
from tests.test_recorded_vrf import EDGE, IOS, ROUTES


def put(entry, name, body):
    """Reuse the simulated envelope. The request comes from an existing binding."""
    command = entry["command"]
    command["name"] = name
    command["responseRaw"] = (
        name + "\r\n" + body.decode().rstrip("\r\n") + "\r\n" + command["prompt"]
    )


class Evidence(Local):
    def padded(self):
        # Synthetic test padding exercises the digest gate without treating
        # any invented request as an actual supported command.
        padding = " " * 8
        self.enterContext(patch.object(recorded_vrf, "_SUFFIX", sha(padding.encode())))
        return padding

    def test_disjoint_response_screen(self):
        args = ("cisco@ios", IOS, "")
        for body, expected in (
            (None, "unconfirmed_frame"),
            (b"", "blank"),
            (b" \r\n", "blank"),
            (b"123\n\x1b[K", "terminal_control"),
            (b"body\r% error", "terminal_control"),
            (b"\r", "terminal_control"),
            (b"abc\r\r\r\n", "terminal_control"),
            (b"\r\r\n\t ", "blank"),
            (b"abc\r\r\n% error", "diagnostic_marker"),
            ("word\x85next".encode(), "terminal_control"),
            ("word\u2028next".encode(), "terminal_control"),
            ("word\u2029next".encode(), "terminal_control"),
            (b"--More--", "terminal_control"),
            (b"header\n% problem\n", "diagnostic_marker"),
            (b"\xff", "terminal_control"),
            (b"header", "nonempty"),
        ):
            self.assertEqual(archive_signals.screen(*args, None, body), expected)
            for error in ("reported_error", "delivery_unknown"):
                self.assertEqual(archive_signals.screen(*args, error, body), error)
            self.assertEqual(
                archive_signals.screen(*args, "echo_mismatch", body),
                "unconfirmed_frame",
            )
        blank = ("cisco@ios", IOS, PAGING[IOS], "empty_output", b"")
        self.assertEqual(archive_signals.screen(*blank), "session_setup")
        probe = COMMANDS[IOS]["version"]
        with patch.object(archive_signals, "_PROBE", sha(probe.encode())):
            self.assertEqual(
                archive_signals.screen("cisco@ios", IOS, probe, None, b""),
                "capability_probe",
            )
            self.assertEqual(
                archive_signals.screen("cisco@nx-os", "cisco_nxos", probe, None, b""),
                "blank",
            )

    def test_filtered_base_cannot_qualify_a_reader_or_reveal_an_unknown_value(self):
        padding = self.padded()
        request = ios_health.COMMANDS["memory"]
        name = request + padding
        self.assertEqual(
            archive_match.classify("cisco@ios", name), ("filtered", None, ())
        )
        self.assertFalse(archive_match.filtered_reference("cisco@nx-os", name))
        self.assertFalse(archive_match.filtered_reference("cisco@ios", name[:-1]))

        def example(lines):
            for line in lines[:4]:
                put(line, name, b"private response marker")
            lines[1]["error"] = {"message": "private error marker"}
            put(lines[2], name, b"")
            lines[3]["command"]["responseRaw"] = "private frame marker"
            put(lines[4], command_for(IOS, "routes.REDACTED"), b"private body marker")

        self.change_log(1, example)
        model = self.build(before=False)
        source = model["sources"][0]
        (reference,) = source["filtered"]
        self.assertEqual(reference["request"], request)
        self.assertEqual(reference["sha256"], sha(name.encode()))
        self.assertEqual(reference["matrix"], [40])
        self.assertEqual(
            reference["gaps"],
            {
                "nonempty": 1,
                "reported_error": 1,
                "blank": 1,
                "unconfirmed_frame": 1,
            },
        )
        device = source["devices"][1]
        self.assertFalse(device["events"])
        self.assertEqual(device["counts"]["filtered"], 4)
        self.assertEqual(device["counts"]["unknown"], 1)
        stats = source["summary"]
        self.assertEqual(
            sum(stats["gaps"].values()) + stats["matched"], stats["events"]
        )
        for file in self.report.iterdir():
            for value in (
                b"private response marker",
                b"private error marker",
                b"private body marker",
                b"REDACTED",
            ):
                self.assertNotIn(value, file.read_bytes())
        rows = list(
            csv.DictReader(
                io.StringIO((self.report / "coverage.csv").read_text("utf-8-sig"))
            )
        )
        self.assertEqual(rows[0]["relation"], "filtered")
        self.assertEqual(rows[0]["nonempty"], "1")

    def test_scope_requires_earlier_same_device_evidence(self):
        request = command_for(IOS, "routes.BLUE") + self.padded()
        vrfs = COMMANDS[IOS]["vrfs"]
        inventory = (EDGE / "vrfs.txt").read_bytes()

        def example(lines):
            put(lines[0], request, ROUTES)
            put(lines[1], vrfs, inventory)
            put(lines[2], request, ROUTES)
            put(lines[3], vrfs, inventory)
            put(lines[4], request, ROUTES)

        self.change_log(1, example)
        self.change_log(2, lambda lines: put(lines[0], request, ROUTES))
        source = self.build(before=False)["sources"][0]
        device = source["devices"][1]
        a, vrf, b, _, c = device["events"]
        self.assertEqual(a["status"], "vrf_inventory_unavailable")
        self.assertEqual(c["status"], "vrf_inventory_ambiguous")
        self.assertEqual(source["devices"][2]["events"][0]["status"], a["status"])
        self.assertEqual((b["status"], b["match"]), ("parsed", "scoped_recording"))
        self.assertEqual(b["scope"]["inventory_event"], 2)
        self.assertEqual(b["scope"]["inventory_sha256"], vrf["rows_sha256"])
        self.assertEqual(b["scope"]["basis"], "native_heading")
        self.assertIsNone(b["request"])
        self.assertNotIn("overlap", b)
        for file in self.report.iterdir():
            self.assertNotIn(b"BLUE", file.read_bytes())
        dest = self.base / "table"
        archive_bundle.table(
            self.report, self.source, dest, expected=self.pin, device=2, event=3
        )
        table = decode((dest / "table.json").read_bytes())
        self.assertEqual(sha(encoded(table["rows"])), b["rows_sha256"])
        self.assertNotIn("positions", table)
        self.assertIsNone(table["entry"]["request"])

    def test_health_context_is_available_only_after_validation(self):
        def example(lines):
            for row, (key, content) in zip(lines, SAMPLES.items()):
                put(row, ios_health.COMMANDS[key], "\n".join(content).encode())
            put(lines[3], ios_health.COMMANDS["clock"], b"")
            put(lines[4], ios_health.COMMANDS["ntp"], b"")
            lines[4]["error"] = {}

        self.change_log(1, example)
        model = self.build(before=False)
        device = model["sources"][0]["devices"][1]
        self.assertEqual(
            [r["status"] for r in device["events"]],
            ["parsed"] * 3 + ["empty_output", "reported_error"],
        )
        self.assertEqual(device["events"][1]["context"], {"asterisk": 1})
        self.assertNotIn("context", device["events"][4])
        self.assertEqual(
            model["readers"]["cisco_ios/ntp"]["fields"], list(ios_health.COLUMNS["ntp"])
        )
        dest = self.base / "table"
        archive_bundle.table(
            self.report, self.source, dest, expected=self.pin, device=2, event=3
        )
        saved = decode((dest / "table.json").read_bytes())
        self.assertEqual(saved["health_context"][1]["state"], "reach_zero")
        self.assertEqual(
            saved["entry"]["context_sha256"], sha(encoded(saved["health_context"]))
        )
