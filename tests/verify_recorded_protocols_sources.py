"""Read known public Genie fixture and parser blobs as offline literal data."""

import argparse
import ast
import hashlib
import re
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import recorded_protocols as reader
from relaymap.operation_sources import catalog

REVISION = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
PAIRS = {
    1: (
        "64e98b24ed77ea9a37eee54b463c6df6203fd325",
        "884292fe067206bf2e5015766de3c00410082258",
    ),
    3: (
        "f9ed86287888f194b443d46b1d1e488e4e126c9b",
        "7315485ff805f40f5868361f84e12b24520492a0",
    ),
    4: (
        "caaa6b2fb82e280b0d4fc54d4a7a59718a53fa2a",
        "7de318ae91242de4b945cb554ae869c872655c25",
    ),
    5: (
        "d2904d16dc4a1dca5392fdc23234bc46faa63207",
        "593e2cb03b164587762245b2c97e730a6c54f2fa",
    ),
    6: (
        "77f5ecf00fdcff96c825286ee9dd46b163f666be",
        "07770f439ae5fa6165a647af8b5a06992ab8fb6c",
    ),
    7: (
        "8c00da6005df676c6cd00b1b6cbd376f807d4079",
        "71fef49b6d723dbfa79028649605db887258f711",
    ),
}
# One-based body start, after the exact fixture-specific prompt and echo.
# Example 6 is scoped and intentionally cannot verify this unscoped reader.
BODY = {1: 1, 3: 3, 4: 3, 5: 2, 7: 3}


def _pin(path, sha):
    with path.open("rb") as f:
        value = f.read(262145)
    actual = hashlib.sha1(
        b"blob " + str(len(value)).encode() + b"\0" + value
    ).hexdigest()
    if len(value) > 262144 or actual != sha:
        raise ValueError("unverified public source")
    return value


def _selectors(directory, check):
    src = _pin(
        directory / "show_protocols.py", "2bd7c9c82a80f8ad6de71ae46e070b3e0855f468"
    )
    classes = {
        entry.name: entry
        for entry in ast.parse(src).body
        if isinstance(entry, ast.ClassDef)
    }
    owner = classes["ShowIpProtocols"]
    (commands,) = [
        ast.literal_eval(x.value)
        for x in owner.body
        if isinstance(x, ast.Assign) and x.targets[0].id == "cli_command"
    ]
    check.assertEqual(commands[0], "show ip protocols")
    fields = set()
    for n in ast.walk(owner):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            fields.update(re.findall(r"\(\?P<(\w+)>", n.value))
    check.assertLessEqual(set(reader.COLUMNS + reader.SOURCE_COLUMNS), fields)
    check.assertIn(
        "'routing_information_sources'", ast.unparse(classes["ShowIpProtocolsSchema"])
    )
    digest = hashlib.sha256(commands[0].encode()).hexdigest()
    matrix = catalog()["family_positions"]
    for family, indices in (("cisco@ios", [171]), ("cisco@ios-xe", [188])):
        (found,) = [r for r in matrix[family]["cli"] if r["sha256"] == digest]
        check.assertEqual(found["rows"], indices)
        check.assertFalse(reader.identify(family, commands[0]))


def _accepted(raw, expected, check):
    tables = expected["protocols"]
    rows = reader.parse(raw)
    notes = reader.annotations(raw, rows)
    check.assertEqual([r["protocol"] for r in rows], ["application", "ospf", "bgp"])
    application, ospf, bgp = rows
    service = tables["application"]
    check.assertEqual(
        int(application["num"]), service["preference"]["single_value"]["all"]
    )
    check.assertEqual(int(application["max"]), service["maximum_path"])
    (pid,) = tables["ospf"]["vrf"]["default"]["address_family"]["ipv4"]["instance"]
    process = tables["ospf"]["vrf"]["default"]["address_family"]["ipv4"]["instance"][
        pid
    ]
    check.assertEqual(ospf["pid"], pid)
    check.assertEqual(ospf["router_id"], process["router_id"])
    check.assertEqual(int(ospf["max"]), process["spf_control"]["paths"])
    check.assertEqual(int(ospf["num"]), process["preference"]["single_value"]["all"])
    for key, field in (
        ("areas", "total_areas"),
        ("normal", "total_normal_area"),
        ("stub", "total_stub_area"),
        ("nssa", "total_nssa_area"),
    ):
        check.assertEqual(int(ospf[key]), process[field])
    border = tables["bgp"]["instance"]["default"]
    check.assertEqual(int(bgp["pid"]), border["bgp_id"])
    block = border["vrf"]["default"]["address_family"]["ipv4"]
    check.assertEqual(int(bgp["max"]), block["maximum_path"])
    for name in ("external", "internal", "local"):
        check.assertEqual(int(bgp[name]), block["preference"]["multi_values"][name])
    check.assertEqual(notes[0]["routing_information_sources"], [])
    seen = 0
    for note, section in zip(
        notes[1:],
        (
            process["routing_information_sources"]["gateway"],
            block["routing_information_sources"],
        ),
        strict=True,
    ):
        entries = note["routing_information_sources"]
        check.assertEqual(len(entries), len(section))
        check.assertEqual({r["gateway"] for r in entries}, set(section))
        for row in entries:
            truth = section[row["gateway"]]
            check.assertEqual(int(row["distance"]), truth["distance"])
            check.assertEqual(row["last_update"], truth["last_update"])
            seen += 1
    check.assertEqual(seen, 6)


def verify(iosxe, fixtures=None):
    check = unittest.TestCase()
    _selectors(iosxe, check)
    directory = fixtures or iosxe / "tests/ShowIpProtocols/cli/equal"
    for case, (raw_id, expected_id) in PAIRS.items():
        group = f"golden_output_{case}"
        full = _pin(directory / (group + "_output.txt"), raw_id)
        data = _pin(directory / (group + "_expected.py"), expected_id)
        (assignment,) = ast.parse(data).body
        check.assertIsInstance(assignment, ast.Assign)
        expected = ast.literal_eval(assignment.value)
        if case not in BODY:
            with check.assertRaises(ValueError):
                reader.parse(full)
            continue
        if BODY[case] > 1:
            with check.assertRaises(ValueError):
                reader.parse(full)
        body = b"".join(full.splitlines(keepends=True)[BODY[case] - 1 :])
        check.assertTrue(body.startswith(b"*** IP Routing is NSF aware ***"))
        if case == 7:
            _accepted(body, expected, check)
        else:
            with check.assertRaises(ValueError):
                reader.parse(body)
    print(
        "Pinned Genie parser, two family references and six original input and expectation pairs."
    )
    print(
        "One accepted body after removing the public echo, three processes and six information sources. Five unsupported full layouts withheld."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("iosxe", type=Path)
    parser.add_argument("--fixtures", type=Path)
    args = parser.parse_args()
    with patch("socket.socket", side_effect=AssertionError("offline")):
        verify(args.iosxe, args.fixtures)
