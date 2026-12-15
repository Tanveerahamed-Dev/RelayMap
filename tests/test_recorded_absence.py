"""Offline paired fingerprints. Inert placeholders stand in for private lines."""

import unittest
from unittest.mock import patch

from relaymap import recorded_absence as reader
from relaymap.archive_reader import sha
from relaymap.catalog import profile_commands


def variants(data):
    yield b""
    yield data * 2
    yield data.rstrip()
    yield data + b"\n"
    for pos in range(len(data)):
        yield data[:pos] + data[pos + 1 :]
        yield data[:pos] + b"?" + data[pos + 1 :]
        yield data[:pos] + b" " + data[pos:]


class ExplicitAbsence(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )
        self.roles = (reader.TEMPLATES, reader.SPAN)

    def test_no_row_schema_and_no_live_or_bare_requests(self):
        self.assertEqual(reader.COLUMNS, ())
        self.assertEqual(set(reader._REQUESTS), set(self.roles))
        self.assertEqual(set(reader._REPLIES), set(self.roles))
        pins = [*reader._REQUESTS.values(), *reader._REPLIES.values()]
        self.assertEqual(len(set(pins)), 4)
        for pin in pins:
            self.assertRegex(pin, r"^[0-9a-f]{64}$")
        for role in self.roles:
            self.assertNotIn(role, profile_commands("cisco_ios"))
        for family in ("cisco@ios", "cisco@ios-xe"):
            for base in (
                "show ip bgp template peer-policy",
                "show monitor session all",
            ):
                self.assertIsNone(reader.identify(family, base))

    def test_exact_family_request_and_unambiguous_role(self):
        name = "!" * 29
        for role in self.roles:
            with patch.dict(reader._REQUESTS, {role: sha(name.encode())}):
                for family in ("cisco@ios", "cisco@ios-xe"):
                    self.assertEqual(reader.identify(family, name), role)
                    for bad in variants(name.encode()):
                        if bad != name.encode():
                            self.assertIsNone(reader.identify(family, bad.decode()))
                    for bad in (
                        name.encode(),
                        None,
                        1,
                        name + "\N{NO-BREAK SPACE}",
                        "!" * 129,
                    ):
                        self.assertIsNone(reader.identify(family, bad))
                for family in (
                    "cisco@nx-os",
                    "cisco@ios-xr",
                    "ios",
                    "",
                    None,
                    b"cisco@ios",
                ):
                    self.assertIsNone(reader.identify(family, name))
        collision = {role: sha(name.encode()) for role in self.roles}
        with patch.dict(reader._REQUESTS, collision):
            self.assertIsNone(reader.identify("cisco@ios", name))

    def test_explicit_absence_creates_no_count_or_row(self):
        # Even line endings and whitespace are part of each observed statement.
        for i, role in enumerate(self.roles):
            raw = b" " * i + b"!" * 23 + b"\r\n\r\n"
            with patch.dict(reader._REPLIES, {role: sha(raw)}):
                self.assertEqual(reader.parse(role, raw), [])
                self.assertEqual(reader.annotations(role, raw, []), [])
                self.assertEqual(
                    reader.empty_summary(role, raw), {"state": "explicit_absence"}
                )
                for invalid in (None, (), [{}], [1]):
                    with self.assertRaisesRegex(
                        ValueError, "^recorded_projection_mismatch$"
                    ):
                        reader.annotations(role, raw, invalid)
                for bad in (self.roles[1 - i], "", None, [], 5):
                    with self.assertRaises(ValueError):
                        reader.parse(bad, raw)
                for bad in (
                    *variants(raw),
                    raw.decode(),
                    bytearray(raw),
                    None,
                    b"!" * 129,
                ):
                    with self.assertRaisesRegex(ValueError, "^absence_unconfirmed$"):
                        reader.parse(role, bad)
                    with self.assertRaisesRegex(ValueError, "^absence_unconfirmed$"):
                        reader.empty_summary(role, bad)
                    with self.assertRaisesRegex(ValueError, "^absence_unconfirmed$"):
                        reader.annotations(role, bad, [])

    def test_unrecognized_bodies_never_count_as_empty(self):
        for role in self.roles:
            for body in (
                b"",
                b"\r\n",
                b"0\r\n",
                b"--More--\n",
                b"Session 10\n",
                b"Template:\n",
            ):
                with self.assertRaisesRegex(ValueError, "^absence_unconfirmed$"):
                    reader.parse(role, body)
