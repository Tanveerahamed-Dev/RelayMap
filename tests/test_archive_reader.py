"""Boundaries of the saved file reader. Only inert, generated test data."""

import copy
import gzip
import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import archive_demo as demo
from relaymap import archive_events, archive_match, archive_reader, archive_review
from relaymap.archive_reader import (
    Contents,
    Source,
    decode,
    encoded,
    inflate,
    log_key,
    sha,
)
from relaymap.catalog import COMMANDS, profile_commands
from relaymap.transport import _APPROVED


class ArchiveContainers(unittest.TestCase):
    def test_regular_files_and_long_name_round_trip_without_extraction(self):
        name = "cli/" + ("a" * 162) + "/evidence.json.gz"
        raw = demo._tar([("meta/first", b""), (name, b"long")])
        a = Contents(raw)
        self.assertEqual(a.get(name), b"long")
        self.assertEqual(a.count, 2)
        self.assertEqual(a.files[name].index, 2)
        with tarfile.open(fileobj=io.BytesIO(raw)) as t:
            self.assertEqual(t.getmember(name).offset_data, a.files[name].offset)
        with self.assertRaisesRegex(ValueError, "too large"):
            a.get(name, 3)

    def test_paths_for_lookup_only(self):
        self.assertEqual(
            log_key("/snapshots/example/cli/one/structured-0.json.gz", "example"),
            "cli/one/structured-0.json.gz",
        )
        for path in (
            "../example/cli/x.gz",
            "/example/cli/../x.gz",
            "/other/cli/x.gz",
            "/example/cli/a//x.gz",
            "/example/cli/cli/x.gz",
            "/example/cli/a\\x.gz",
            "/example/cli/x.json",
            "/example/cli/./x.gz",
            "/example/cli/x\n.gz",
            None,
            {},
        ):
            with self.subTest(path=path):
                self.assertIsNone(log_key(path, "example"))

    def test_duplicate_and_nonportable_member_names(self):
        for name in (
            "same",
            "../first",
            "/absolute",
            "drive:\\file",
            "X:/folder",
            "a//b",
            "a/./b",
            "tab\tinside",
            "a/b/../c",
        ):
            raw = demo._tar([("same", b"x"), (name, b"y")])
            with self.subTest(name=name), self.assertRaises(ValueError):
                Contents(raw)

    def test_damaged_tar_and_gzip(self):
        tar = demo._tar([("example", b"abc")])
        damaged = bytearray(tar)
        damaged[1] ^= 1
        padding = bytearray(tar)
        padding[518] = 5
        for raw in (
            tar[:-1],
            tar[:1024],
            tar[:1536],
            bytes(damaged),
            bytes(padding),
            tar + tar,
        ):
            with self.assertRaises(ValueError):
                Contents(raw)
        payload = demo._gzip(tar)
        self.assertEqual(inflate(payload, len(tar)), tar)
        for broken, limit in (
            (payload, len(tar) - 1),
            (payload[:-2], len(tar)),
            (tar, len(tar)),
        ):
            with self.assertRaises(ValueError):
                inflate(broken, limit)

    def test_unsupported_member_types_are_not_followed(self):
        for typ in (tarfile.LNKTYPE, tarfile.SYMTYPE, tarfile.FIFOTYPE):
            obj = tarfile.TarInfo("member")
            obj.type = typ
            obj.linkname = "destination"
            with self.assertRaisesRegex(ValueError, "member type"):
                Contents(obj.tobuf() + bytes(1024))

    def test_ambiguous_json_values(self):
        for raw in (
            b'{"ip":"a","ip":"b"}',
            b'{"times":[1e10000]}',
            b"[NaN]",
            b"{} {}",
            b"\xff",
        ):
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                decode(raw)

    def test_counts_limits_and_abort_are_independent(self):
        data = demo._tar([("one", b""), ("two", b"")])
        with (
            patch.object(archive_reader, "MAX_MEMBERS", 1),
            self.assertRaisesRegex(ValueError, "too many"),
        ):
            Contents(data)
        with self.assertRaises(InterruptedError):
            Contents(data, stop=unittest.mock.Mock(side_effect=InterruptedError))

    def test_unrecognized_or_ambiguous_collection(self):
        raw = demo._inputs(False)
        data = demo._pack(*raw[:3])
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            Source(data, expected="0" * 64)
        example = Source(data, expected=sha(data))
        self.assertEqual(len(example.devices), 3)
        self.assertEqual(len(example.tasks), 3)
        example.remaining = 10
        with self.assertRaisesRegex(ValueError, "expanded archive"):
            example.log(next(iter(example.logs)))
        with self.assertRaisesRegex(ValueError, "ambiguous or foreign collection task"):
            Source(demo._pack(raw[0], raw[1], raw[2] + raw[2][:1]))

    def test_unavailable_log_is_not_an_empty_table(self):
        collection, payload, tasks, _ = demo._inputs(True)
        data = demo._pack(
            collection, [p for p in payload if p[0].startswith("devices/")], tasks
        )
        with tempfile.TemporaryDirectory() as root:
            source = Path(root) / "records.tar"
            source.write_bytes(data)
            result = archive_review.review(source)
        self.assertEqual(result.data["summary"]["states"], {"log_missing": 4})
        self.assertEqual(result.data["summary"]["events"], 0)


class EventFixtures(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("network")))
        _, docs, _, _ = demo._inputs(True)
        self.device = decode(docs[3][1])
        self.row = decode(gzip.decompress(docs[2][1]).splitlines()[0])
        self.name = self.row["command"]["name"]
        self.assertEqual(self.name, COMMANDS["cisco_ios"]["interfaces"])

    def session(self, *rows):
        return archive_events.events(
            b"".join(encoded(v) for v in rows),
            "structured",
            self.device,
            "cisco@ios",
            "cisco_ios",
        )

    def test_ui_and_internal_messages_never_replace_a_session(self):
        for label in ("cliUi", "cliInternal", "unknown", None):
            self.assertEqual(self.session({**self.row, "messageSubType": label}), [])
        (event,) = self.session({"messageSubType": "cliUi"}, self.row)
        self.assertEqual(
            (event.line, event.last, event.match, event.dataset),
            (2, 2, "exact", "interfaces"),
        )
        self.assertEqual(event.digest, sha(encoded(self.row).rstrip(b"\n")))
        self.assertIsNotNone(event.body)
        self.assertEqual(event.elapsed, 12)

    def test_error_or_missing_status_never_recovers_text(self):
        (event,) = self.session({**self.row, "error": {"message": "local-test-only"}})
        self.assertEqual(event.error, "reported_error")
        self.assertIsNone(event.body)
        del self.row["error"]
        (other,) = self.session(self.row)
        self.assertEqual(other.error, "delivery_unknown")
        self.assertIsNone(other.body)

    def test_log_identity_is_a_unit(self):
        for key, value in (
            ("host", "192.0.2.99"),
            ("protocol", "Telnet"),
            ("messageType", "unknown"),
            ("vTaskId", "different"),
        ):
            with (
                self.subTest(key=key),
                self.assertRaisesRegex(ValueError, "session_identity"),
            ):
                self.session(self.row, {**self.row, key: value})
        with self.assertRaisesRegex(ValueError, "ambiguous_command_identity"):
            self.session(self.row, self.row)

    def test_strict_duplicate_keys_invalid_ids_and_limits(self):
        bad = copy.deepcopy(self.row)
        bad["command"]["id"] = ""
        with self.assertRaises(ValueError):
            self.session(bad)
        with (
            patch.object(archive_events, "MAX_LINE", 3),
            self.assertRaisesRegex(ValueError, "too large"),
        ):
            self.session(self.row)
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            archive_events.events(
                b'{"messageType":1,"messageType":2}\n',
                "structured",
                self.device,
                "cisco@ios",
                "cisco_ios",
            )

    def test_wrong_echo_prompt_and_nested_prompt(self):
        for mode in ("echo", "end", "two", "inside", "missing"):
            c = copy.deepcopy(self.row)
            d = c["command"]
            raw = d["responseRaw"]
            if mode == "echo":
                d["responseRaw"] = raw.replace(
                    self.name, COMMANDS["cisco_ios"]["arp"], 1
                )
            elif mode == "end":
                d["responseRaw"] = raw[:-1]
            elif mode == "two":
                d["responseRaw"] = raw + "\r\n" + raw
            elif mode == "inside":
                d["responseRaw"] = raw + "\r\n" + d["prompt"]
            else:
                del d["prompt"]
            with self.subTest(mode=mode):
                (record,) = self.session(c)
                self.assertTrue(record.error)
                self.assertIsNone(record.body)

    def test_complete_recorded_spellings_cannot_cross_families(self):
        # Two spaces before the recorded IOS filter. Archive-only match.
        name = COMMANDS["cisco_ios"]["arp"] + "  | e #^$"
        self.assertNotIn(name, _APPROVED)
        self.assertEqual(
            archive_match.classify("cisco@ios", name)[:2], ("recorded", "arp")
        )
        for candidate in (
            name.rstrip("$"),
            name.upper(),
            name + " ",
            name.replace("  ", " "),
        ):
            self.assertIsNone(archive_match.classify("cisco@ios", candidate)[1])
        self.assertIsNone(archive_match.classify("cisco@nx-os", name)[1])
        self.assertEqual(len(archive_match._RECORDED), 21)
        for key, families in archive_match._RECORDED.values():
            self.assertTrue(set(families) <= {"cisco@ios", "cisco@ios-xe"})
            self.assertIn(key, profile_commands("cisco_ios"))

    def test_legacy_requires_paired_same_prompt(self):
        prefix = b"sample#\x07"
        first = prefix + self.name.encode() + b"\r\n"
        next_line = prefix + COMMANDS["cisco_ios"]["arp"].encode() + b"\r\n"
        body = b"Observation\r\n"

        def parse(raw):
            return archive_events.events(
                raw, "legacy", self.device, "cisco@ios", "cisco_ios"
            )

        r, last = parse(first + body + next_line)
        self.assertEqual(
            (r.line, r.last, r.body, r.frame), (1, 2, body, "paired_markers")
        )
        self.assertEqual(last.error, "unconfirmed_boundary")
        self.assertIsNone(last.body)
        for raw in (
            first + body,
            first + body + next_line.replace(b"sample#", b"different#"),
            first + body + b"sample#\r\n" + next_line,
            first + b"\x07\r\n" + body + next_line,
        ):
            self.assertIsNone(parse(raw)[0].body)
        self.assertFalse(
            archive_events.events(
                first + body + next_line,
                "legacy",
                self.device,
                "arista@eos",
                "arista_eos",
            )
        )

    def test_eos_paired_mode_changes_and_xr_leading_cr(self):
        eos = COMMANDS["arista_eos"]["version"]
        cr = "\r\n"
        a = "\x1b[?1h\x1b=\r"
        z = "\r\x1b[K\x1b[?1l\x1b>"
        raw = eos + cr + a + "text" + cr + z + "lab#"
        frame = archive_events._frame(raw, "lab#", eos, "arista_eos", "version")
        self.assertEqual(frame, (None, "paired_terminal_modes", b"text\r\n"))
        with_bad_start = archive_events._frame(
            raw.replace(a, ""), "lab#", eos, "arista_eos", "version"
        )
        self.assertEqual(with_bad_start[0], "unpaired_terminal_modes")
        self.assertEqual(
            archive_events._frame(raw, "lab#", eos, "cisco_ios", "version")[0],
            "prompt_mismatch",
        )
        command = COMMANDS["cisco_xr"]["version"]
        raw = command + cr + "\rtext" + cr + "\r\x1b[Klab#"
        self.assertEqual(
            archive_events._frame(raw, "lab#", command, "cisco_xr", "version")[2],
            b"text\r\n",
        )
