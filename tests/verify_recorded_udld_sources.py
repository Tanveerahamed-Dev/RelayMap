"""Verify public field names and example pairs without importing any vendor code."""

import argparse
import ast
import hashlib
import re
import unittest
from pathlib import Path

from relaymap import recorded_udld as reader
from relaymap.operation_sources import catalog
from tests.test_recorded_udld import bank, body, panel

GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
SOURCE = "2ef7e62c891e2ff1b3a61b2bf9b30b9d173c2749"
SAMPLES = Path("iosxe/tests/ShowUdldInterface/cli/equal")
PAIRS = {
    "golden_output": (
        "0097600eabff4e47f4ebacd3a181d87b50145b14",
        "5e4b1a1e6abaed8cf095dcb1545f718af285ef8f",
    ),
    "golden_output_1": (
        "3501029f90dd2e9768ee11c5c72591fda002d013",
        "3e6a23737a0d1a9a20bd1b2e76b438868d00c27a",
    ),
    "golden_output_2": (
        "a41ff85e647798e8a215f1a1e53d8b7a1f971ccf",
        "a09c2835f28b2ee06c6b5d1ee10c5a02c01046a1",
    ),
}
CHECK = unittest.TestCase()


def read(path, pin):
    with path.open("rb") as stream:
        data = stream.read(1_000_001)
    blob = b"blob " + str(len(data)).encode() + b"\0" + data
    if len(data) > 1_000_000 or hashlib.sha1(blob).hexdigest() != pin:
        raise ValueError("unverified UDLD source")
    return data


def authority(root):
    public = "show udld"
    positions = catalog()["family_positions"]["cisco@ios"]["cli"]
    digest = hashlib.sha256(public.encode()).hexdigest()
    CHECK.assertEqual([r["rows"] for r in positions if r["sha256"] == digest], [[240]])
    CHECK.assertFalse(reader.identify("cisco@ios", public))
    module = ast.parse(read(root / "iosxe" / "show_udld.py", SOURCE))
    classes = {
        node.name: node for node in module.body if isinstance(node, ast.ClassDef)
    }
    detail = classes["ShowUdldInterface"]
    schema = classes["ShowUdldInterfaceSchema"]
    CHECK.assertEqual(detail.bases[0].id, schema.name)
    fields = {
        n.value
        for n in ast.walk(schema)
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    }
    CHECK.assertEqual(set(reader.COLUMNS) - fields, {"interface"})
    (binding,) = [
        ast.literal_eval(n.value)
        for n in detail.body
        if isinstance(n, ast.Assign) and n.targets[0].id == "cli_command"
    ]
    CHECK.assertEqual(binding, ["show udld {interface}"])
    CHECK.assertNotIn(public, binding)
    wanted = {"p1", "p2", "p3", "p4", "p5", "p6"}
    patterns = {}
    for node in ast.walk(detail):
        if not isinstance(node, ast.Assign) or not isinstance(
            node.targets[0], ast.Name
        ):
            continue
        key = node.targets[0].id
        if key in wanted:
            CHECK.assertEqual(ast.unparse(node.value.func), "re.compile")
            patterns[key] = re.compile(ast.literal_eval(node.value.args[0]))
    CHECK.assertEqual(set(patterns), wanted)
    CHECK.assertEqual(
        {key for p in patterns.values() for key in p.groupindex}, set(reader.COLUMNS)
    )
    return patterns


def projected(lines, patterns):
    """Named captures only. Preserve the interface abbreviation printed on screen."""
    CHECK.assertEqual(lines[1], "---")
    row = {}
    for line, keys in (
        (lines[0], ("p1",)),
        (lines[2], ("p2", "p5")),
        (lines[3], ("p3", "p6")),
        (lines[4], ("p4",)),
    ):
        for key in keys:
            found = patterns[key].fullmatch(line)
            if found:
                row.update(found.groupdict())
                break
        else:
            raise ValueError("UDLD capture outside pinned fields")
    CHECK.assertEqual(tuple(row), reader.COLUMNS)
    return row


def verify(root):
    patterns = authority(root)
    for key, (source, expected) in PAIRS.items():
        raw = read(root / SAMPLES / (key + "_output.txt"), source)
        expected_data = read(root / SAMPLES / (key + "_expected.py"), expected)
        (assignment,) = ast.parse(expected_data).body
        CHECK.assertEqual(assignment.targets[0].id, "expected_output")
        interfaces = ast.literal_eval(assignment.value)["interfaces"]
        ((full_name, fields),) = interfaces.items()
        common = projected(raw.decode("ascii").splitlines(), patterns)
        CHECK.assertEqual(
            (common["interface"], full_name), ("Gi1/0/7", "GigabitEthernet1/0/7")
        )
        CHECK.assertEqual(
            {k: fields[k] for k in reader.COLUMNS[1:]},
            {k: common[k] for k in reader.COLUMNS[1:]},
        )
        # The public examples all describe enabled UDLD on one selected port.
        with CHECK.assertRaises(ValueError):
            reader.parse(raw)

    for data in (body(bank()), body(panel())):
        lines = [line for line in data.decode("ascii").splitlines() if line]
        captured = [
            projected(lines[pos : pos + 5], patterns) for pos in range(0, len(lines), 5)
        ]
        CHECK.assertEqual(reader.parse(data), captured)
    print(
        "Verified IOS row 240, four Genie captures, three public pairs and 34 simulated sections."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help=f"src/genie/libs/parser at {GENIE}")
    verify(parser.parse_args().root)
