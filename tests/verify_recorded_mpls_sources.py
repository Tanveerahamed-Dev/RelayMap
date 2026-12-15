"""Public field and boundary checks for the saved IOS label reader.

The three upstream bodies use additional forms outside this strict reader.
Verify the common cells separately and require whole-body refusals.
"""

import argparse
import ast
import hashlib
import re
import unittest
from collections import deque
from pathlib import Path

from relaymap import recorded_mpls as reader
from relaymap.operation_sources import catalog

GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
PARSER = "50553e0211cd3689e12e2e76ead9e0c53168eb8a"
PAIRS = {
    "golden_output": (
        "49e71858385fe8e567c10836d28ec83014b7a948",
        "3b262c40ab4fa0b814dd9e58eaeb451e0b69d8d3",
    ),
    "golden_output_2": (
        "98acc948050b7cf5291add777f7154a0d180f147",
        "1b197b9bc62ae4cd429b753030af576bbba5d3a0",
    ),
    "golden_output_3": (
        "2913b5637bc9ac8980e4d1e320fdab06e70ecc52",
        "c0cbcd015cc222e4426af57e03443c1f51d6f456",
    ),
}


def _read(path, expected):
    with path.open("rb") as f:
        data = f.read(1_000_001)
    digest = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
    if len(data) > 1_000_000 or digest != expected:
        raise ValueError("public MPLS evidence identity mismatch")
    return data


def verify(iosxe, directory=None):
    check = unittest.TestCase()
    directory = directory or iosxe / "tests/ShowMplsForwardingTableDetail/cli/equal"
    module = ast.parse(_read(iosxe / "show_mpls.py", PARSER))
    classes = {c.name: c for c in module.body if isinstance(c, ast.ClassDef)}
    detail = classes["ShowMplsForwardingTableDetail"]
    check.assertEqual(detail.bases[0].id, "ShowMplsForwardingTable")
    (commands,) = [
        ast.literal_eval(item.value)
        for item in detail.body
        if isinstance(item, ast.Assign) and item.targets[0].id == "cli_command"
    ]
    check.assertEqual(commands[0], "show mpls forwarding-table detail")
    check.assertFalse(reader.identify("cisco@ios", commands[0]))
    digest = hashlib.sha256(commands[0].encode()).hexdigest()
    matrix = catalog()["family_positions"]
    for family, positions in (("cisco@ios", [110]), ("cisco@ios-xe", [123])):
        (entry,) = [r for r in matrix[family]["cli"] if r["sha256"] == digest]
        check.assertEqual(entry["rows"], positions)
    captures = set()
    for node in ast.walk(classes["ShowMplsForwardingTable"]):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            captures.update(re.findall(r"\(\?P<([a-z0-9_]+)>", node.value))
    check.assertLessEqual(set(reader.COLUMNS), captures)
    for name, (raw_pin, expected_pin) in PAIRS.items():
        data = _read(directory / (name + "_output.txt"), raw_pin)
        answer = _read(directory / (name + "_expected.py"), expected_pin)
        (assignment,) = ast.parse(answer).body
        check.assertIsInstance(assignment, ast.Assign)
        expected = ast.literal_eval(assignment.value)
        check.assertIn("vrf", expected)
        echo, separator, body = data.partition(b"\n")
        check.assertTrue(separator)
        check.assertIn(b"show mpls forwarding-table", echo)
        # No scoped request, selected-label request or unsupported prefix
        # format can inherit a successful archive table.
        for sample in (data, body):
            with check.assertRaises(ValueError):
                reader.parse(sample)
        if name == "golden_output_2":
            check.assertEqual(echo.strip().decode(), commands[0])
            lines = body.decode("ascii").splitlines()
            check.assertEqual(lines[:2], [reader._TOP, reader._SUB])
            label = lines[2][:11].strip()
            action = lines[2][11:22].strip()
            prefix = lines[2][22:39].rstrip()
            size = lines[2][39:53].strip()
            short = lines[2][53:64].strip()
            address = lines[2][64:].strip()
            section = expected["vrf"]["default"]["local_label"][int(label)][
                "outgoing_label_or_vc"
            ][action]["prefix_or_tunnel_id"][prefix]
            (interface,) = section["outgoing_interface"]
            check.assertEqual(short, "Et1/0")
            check.assertEqual(interface, "Ethernet1/0")
            fields = section["outgoing_interface"][interface]
            check.assertEqual(fields["bytes_label_switched"], int(size))
            check.assertEqual(fields["next_hop"], address)
            check.assertTrue(fields["broadcast"])
            check.assertEqual(lines[6].strip(), "Broadcast")
            # Isolate the three complete printed metadata lines. Only the
            # indentation is changed to the reviewed tab-delimited layout.
            projected = deque("\t" + line.lstrip(" ") for line in lines[3:6])
            sample = {
                "outgoing_label": action,
                "prefix_or_tunnel_id": prefix,
                "interface": short,
            }
            reader._details(projected, sample, 0)
            check.assertFalse(projected)
            for field in ("mac", "encaps", "mru", "label_stack"):
                check.assertEqual(sample[field], str(fields[field]))
            check.assertEqual(lines[4].split(), [fields["macstr"], fields["lstack"]])
            check.assertNotIn("macstr", reader.COLUMNS)
            check.assertNotIn("lstack", reader.COLUMNS)
    print("One pinned Genie parser, 13 capture names and two base-text matrix checks.")
    print(
        "Three public input pairs withheld as full replies. One separate metadata section corroborated."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("iosxe", type=Path)
    parser.add_argument("--fixtures", type=Path)
    args = parser.parse_args()
    verify(args.iosxe, args.fixtures)
