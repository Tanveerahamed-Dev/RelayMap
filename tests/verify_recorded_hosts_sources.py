"""Verify pinned public Cisco Genie source and fixture bytes offline.

The input path is the IOS XE parser directory. Pass --fixtures if the three
ShowHosts raw and expected pairs are held in a separate folder.
"""

import argparse
import ast
import hashlib
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import recorded_hosts as reader

REVISION = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
BLOBS = {
    1: (
        "c0fa803149cca799203e202b3ee06ef01358c264",
        "bb588b21801524c8fbf96c4b0a3cf8aee713fe43",
    ),
    2: (
        "ddcbfbd1ac4d7679dc24f64b04d046cd89bbb3f6",
        "4d881a9f98dfbf4a3586c5c29d5921dbed12cae6",
    ),
    3: (
        "b9a6951a4a382c2717f05dedb6fcdf7b220c8c5a",
        "ec8ebfb58e7a8e5e40b3ebb1af0ec28290aed6d5",
    ),
}


def pinned(path, expected):
    with path.open("rb") as stream:
        blob = stream.read(65537)
    actual = hashlib.sha1(b"blob " + str(len(blob)).encode() + b"\0" + blob).hexdigest()
    if len(blob) > 65536 or actual != expected:
        raise ValueError("public Genie file identity changed")
    return blob


def verify(iosxe, fixtures=None):
    checks = unittest.TestCase()
    fixtures = fixtures or iosxe / "tests" / "ShowHosts" / "cli" / "equal"
    raw = pinned(iosxe / "show_hosts.py", "97530499423ac6c26b82e1da75ec268ecf01bcda")
    classes = {
        entry.name: entry
        for entry in ast.parse(raw).body
        if isinstance(entry, ast.ClassDef)
    }
    (command,) = [
        ast.literal_eval(node.value)
        for node in classes["ShowHosts"].body
        if isinstance(node, ast.Assign) and node.targets[0].id == "cli_command"
    ]
    checks.assertEqual(command, "show hosts")
    checks.assertFalse(reader.identify("cisco@ios", command))
    schema = ast.unparse(classes["ShowHostsSchema"])
    for name in ("default_domain", "name_servers", "ttl", "class", "type", "data"):
        checks.assertIn(repr(name), schema)
        checks.assertIn(name, reader.COLUMNS)
    checks.assertIn(b"(?P<name>", raw)

    total = 0
    with (
        patch("socket.socket", side_effect=AssertionError("offline")),
        patch("socket.getaddrinfo", side_effect=AssertionError("offline")),
    ):
        for number, (raw_id, expected_id) in BLOBS.items():
            filename = f"golden_output_{number}"
            source = pinned(fixtures / (filename + "_output.txt"), raw_id)
            answer = pinned(fixtures / (filename + "_expected.py"), expected_id)
            (assign,) = ast.parse(answer).body
            checks.assertIsInstance(assign, ast.Assign)
            reference = ast.literal_eval(assign.value)
            rows = reader.parse(source)
            labels = reader.annotations(source, rows)
            checks.assertEqual(
                rows[0]["default_domain"], reference.get("default_domain", "")
            )
            checks.assertEqual(
                rows[0]["name_servers"].splitlines(), reference["name_servers"]
            )
            checks.assertEqual(
                labels[0]["state"],
                "resolver_settings"
                if "default_domain" in reference
                else "resolver_domain_unset",
            )
            checks.assertEqual(len(rows), 1 + len(reference.get("hosts", {})))
            for actual, note, (name, wanted) in zip(
                rows[1:], labels[1:], reference.get("hosts", {}).items(), strict=True
            ):
                checks.assertEqual(actual["name"], name)
                for key in ("class", "type", "ttl", "data"):
                    checks.assertEqual(actual[key], str(wanted[key]))
                checks.assertEqual(
                    note["state"],
                    "address_record" if wanted["type"] == "A" else "pointer_record",
                )
                total += 1
            checks.assertEqual(reader.parse(source.replace(b"\n", b"\r\n")), rows)
            with checks.assertRaises(ValueError):
                reader.parse(source + b"\n" + source)
            with checks.assertRaises(ValueError):
                reader.parse(source.replace(b"\n", b"\r\r\r\n", 1))
    checks.assertEqual(total, 6)
    print(
        "Verified one pinned Genie parser and three original input and expectation pairs."
    )
    print(
        "Three resolver observations and six address or pointer records. No name resolution."
    )


if __name__ == "__main__":
    options = argparse.ArgumentParser()
    options.add_argument("iosxe", type=Path)
    options.add_argument("--fixtures", type=Path)
    arguments = options.parse_args()
    verify(arguments.iosxe, arguments.fixtures)
