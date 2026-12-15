"""Offline source verification for the saved detail reader.

Read pinned IOS and IOS XE files as inert data. Never import upstream code.
A single display that omits its announced root port is deliberately held.
"""

import argparse
import ast
import hashlib
import re
import subprocess
import unittest
from pathlib import Path

from relaymap import recorded_tree as detail
from relaymap.operation_sources import catalog

NTC = "e60dae39a28d148253e751176bd3ff15e35bfd56"
GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
PARSERS = {
    "ios": "0fa3e0c5df38a73479bced0463d5c2563a9537a1",
    "xe": "73fe9381f9713c05009d0e6e98141841de61a4af",
}
CASES = (
    (
        "xe",
        "golden_output_1",
        "23cbfb09461d102a034751a8f52de1ec2fce75a3",
        "2968a3a21618fef94e22896a90ee8ce0a0dae88b",
    ),
    (
        "xe",
        "golden_output_mstp",
        "fdc4cb94f35158ecd375439bbae190d22d008bf3",
        "6c3fc1695e0d2e739900842c4f62bf666e3799bc",
    ),
    (
        "xe",
        "golden_output_pvst",
        "89d6e7b2fcabc7d1bce6a46a052950bbb0f1a630",
        "80df3efd93f6ef9f695b317220f9d849c7a1b66c",
    ),
    (
        "xe",
        "golden_output_pvst2",
        "1c946bdbbb2c33b8fb68411386287de65b709d21",
        "29ff9943f577841cc5eee87e8c1b28278f44a3e9",
    ),
    (
        "xe",
        "golden_output_2",
        "0f05d9ffe5fdd0f2b1d5356f021e8a39832aa0d1",
        "d669890f15e262e8f9f19fe0d19c827b719c7688",
    ),
    (
        "xe",
        "golden_output_rapid_pvst",
        "22f56c119ee03fc02c6b7e33b3f48e682bc5bde6",
        "ee4817f4f1408c152bac1eebf6977c0c6495d8fb",
    ),
    (
        "ios",
        "golden_output_1",
        "23cbfb09461d102a034751a8f52de1ec2fce75a3",
        "2968a3a21618fef94e22896a90ee8ce0a0dae88b",
    ),
    (
        "ios",
        "golden_output_mstp",
        "fdc4cb94f35158ecd375439bbae190d22d008bf3",
        "6c3fc1695e0d2e739900842c4f62bf666e3799bc",
    ),
    (
        "ios",
        "golden_output_pvst",
        "89d6e7b2fcabc7d1bce6a46a052950bbb0f1a630",
        "80df3efd93f6ef9f695b317220f9d849c7a1b66c",
    ),
    (
        "ios",
        "golden_output_rapid_pvst",
        "22f56c119ee03fc02c6b7e33b3f48e682bc5bde6",
        "ee4817f4f1408c152bac1eebf6977c0c6495d8fb",
    ),
)


def _blob(source, digest):
    data = source.read_bytes() if isinstance(source, Path) else source
    identity = hashlib.sha1(
        b"blob " + str(len(data)).encode() + b"\0" + data
    ).hexdigest()
    if identity != digest:
        raise ValueError("public fixture pin mismatch")
    return data


def _fields(ntc, folder, checks):
    source = subprocess.check_output(
        [
            "git",
            "--no-lazy-fetch",
            "-C",
            str(ntc),
            "cat-file",
            "blob",
            NTC + ":ntc_templates/templates/cisco_ios_show_spanning-tree_root.textfsm",
        ]
    )
    template = _blob(source, "48fe79e501283f896b24adf6a92620614939289c")
    root_fields = {
        s.split()[1].lower()
        for s in template.decode().splitlines()
        if s.startswith("Value ")
    }
    roots = {"priority", "root_id", "root_cost", "root_port"}
    checks.assertLessEqual(roots, root_fields)
    classes = {}
    for family, digest in PARSERS.items():
        raw = _blob(folder(family) / "show_spanning_tree.py", digest)
        classes[family] = {
            stmt.name: stmt
            for stmt in ast.parse(raw).body
            if isinstance(stmt, ast.ClassDef)
        }
    checks.assertEqual(
        classes["ios"]["ShowSpanningTreeDetail"].bases[0].id,
        "ShowSpanningTreeDetail_iosxe",
    )
    direct = classes["xe"]["ShowSpanningTreeDetail"]
    (command,) = [
        ast.literal_eval(stmt.value)
        for stmt in direct.body
        if isinstance(stmt, ast.Assign) and stmt.targets[0].id == "cli_command"
    ]
    checks.assertEqual(command, "show spanning-tree detail")
    check = hashlib.sha256(command.encode()).hexdigest()
    matrix = catalog()["family_positions"]
    for family, expected in (
        ("cisco@ios", [43, 221, 226]),
        ("cisco@ios-xe", [45, 231, 236]),
    ):
        (item,) = [r for r in matrix[family]["cli"] if r["sha256"] == check]
        checks.assertEqual(item["rows"], expected)
        checks.assertFalse(detail.identify(family, command))
    groups = set()
    for value in ast.walk(direct):
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            groups.update(re.findall(r"\(\?P<([a-z0-9_]+)>", value.value))
    checks.assertIn(
        "'root_of_spanning_tree'",
        ast.unparse(classes["xe"]["ShowSpanningTreeDetailSchema"]),
    )
    checks.assertFalse(set(detail.COLUMNS) - groups - roots - {"root_of_spanning_tree"})


def _compare(case, source, expected, checks):
    (assignment,) = ast.parse(expected).body
    checks.assertIsInstance(assignment, ast.Assign)
    answer = ast.literal_eval(assignment.value)
    (mode,) = list(answer)
    groups = answer[mode]["mst_instances" if mode == "mstp" else "vlans"]
    if case == "golden_output_rapid_pvst":
        # The second instance names a root port not included in its port
        # sections. Neither instance may be promoted from the partial body.
        checks.assertIn(b"Root port is 2390 (Port-channel14)", source)
        checks.assertNotIn(b"Port 2390 (Port-channel14) of", source)
        with checks.assertRaisesRegex(ValueError, "^tree_root_unconfirmed$"):
            detail.parse(source)
        return 0
    rows = detail.parse(source)
    checks.assertEqual(
        len(rows), sum(len(section["interfaces"]) for section in groups.values())
    )
    checks.assertEqual(len(rows), len(detail.annotations(source, rows)))
    checks.assertEqual(rows, detail.parse(source.replace(b"\n", b"\r\r\n")))
    checked = set()
    for row in rows:
        key = int(row["bridge_sysid"])
        expected_key = (
            "MST0"
            if mode == "mstp"
            else ("G0:" if case == "golden_output_pvst2" else "") + f"VLAN{key:04d}"
        )
        checks.assertEqual(row["inst"], expected_key)
        checks.assertEqual(
            row["mode"], {"mstp": "mstp", "pvst": "ieee", "rapid_pvst": "rstp"}[mode]
        )
        section = groups[key]
        checks.assertTrue(section["root_of_spanning_tree"])
        checks.assertEqual(
            row["root_of_spanning_tree"], "We are the root of the spanning tree"
        )
        for name in ("priority", "root_id", "root_cost", "root_port"):
            checks.assertEqual(row[name], "")
        port = section["interfaces"][row["name"]]
        checks.assertNotIn((key, row["name"]), checked)
        checked.add((key, row["name"]))
        for name in detail.COLUMNS:
            if name in (
                "inst",
                "mode",
                "priority",
                "root_id",
                "root_cost",
                "root_port",
                "root_of_spanning_tree",
            ):
                continue
            cell = port.get(
                name, port.get("counters", {}).get(name, section.get(name, ""))
            )
            if type(cell) is bool:
                if name in ("topology_change_flag", "topology_detected_flag"):
                    cell = "set" if cell else "not set"
                elif name == "internal":
                    checks.assertEqual(
                        cell, row[name] in ("Internal", "Internal Pre-STD")
                    )
                    continue
                elif name == "loop_guard":
                    cell = "enabled" if cell else ""
            checks.assertEqual(row[name], str(cell))
    return len(rows)


def verify(repo, ntc, *, flat=False):
    checks = unittest.TestCase()

    def folder(family):
        return (
            repo / family
            if flat
            else repo
            / "src/genie/libs/parser"
            / ("ios" if family == "ios" else "iosxe")
        )

    _fields(ntc, folder, checks)
    hits = []
    for family, name, source_id, expected_id in CASES:
        path = folder(family)
        if not flat:
            path = path / "tests/ShowSpanningTreeDetail/cli/equal"
        body = _blob(path / (name + "_output.txt"), source_id)
        answer = _blob(path / (name + "_expected.py"), expected_id)
        hits.append(_compare(name, body, answer, checks))
    checks.assertEqual((len(CASES), len({r[2] for r in CASES})), (10, 6))
    checks.assertEqual((sum(v > 0 for v in hits), sum(hits)), (8, 21))
    print(
        "Two pinned Genie parsers, one NTC field reference and ten raw/expected pairs across six distinct display blobs."
    )
    print(
        "Eight accepted fixture paths and 21 port positions. Two paths share one held display with missing root-port evidence."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("genie", type=Path)
    parser.add_argument("ntc", type=Path)
    parser.add_argument(
        "--flat",
        action="store_true",
        help="Read the selected source and fixture files under ios/ and xe/",
    )
    args = parser.parse_args()
    verify(args.genie, args.ntc, flat=args.flat)
