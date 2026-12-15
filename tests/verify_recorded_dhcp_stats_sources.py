"""Verify public matrix and Cisco counter evidence offline without importing vendor code."""

import argparse
import ast
import hashlib
import re
from pathlib import Path

from relaymap import recorded_dhcp_stats as reader
from tests.verify_operation_sources import Matrix

REVISION = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
ROOT = Path("src/genie/libs/parser/iosxe")
CASE = ROOT / "tests/ShowIpDhcpSnoopingStatistics/cli/equal"
STATUS = "show ip dhcp snooping"
COUNTERS = "show ip dhcp snooping statistics"
PAGES = {
    "200121752": (
        52,
        "c6230f8fff04d0d46333fad6ac752db693472cf64a60892ac75bd014be9059bc",
    ),
    "200121755": (
        54,
        "96e5db38b806fb40e754b9b92567ca82fa09a8cf37286954004f88ee1ebf18ee",
    ),
}


def pinned(path, digest):
    with path.open("rb") as stream:
        data = stream.read(1_000_001)
    if len(data) > 1_000_000 or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("unverified reference")
    return data


def check(genie, matrix):
    for name, (pos, pin) in PAGES.items():
        page = Matrix()
        page.feed(pinned(matrix / f"{name}.html", pin).decode("utf-8"))
        page.close()
        assert [
            i
            for i, (cmd, badges) in enumerate(page.rows, 1)
            if cmd in (STATUS, COUNTERS) and "CLI" in badges
        ] == [pos]
        assert page.rows[pos - 1][0] == STATUS
    for family in ("cisco@ios", "cisco@ios-xe"):
        for command in (STATUS, COUNTERS, "show ip dhcp snooping binding"):
            assert reader.identify(family, command) is None

    tree = ast.parse(
        pinned(
            genie / ROOT / "show_dhcp.py",
            "42e274aa86454d7b96406055a40a4006fc3dca5ae957150079a467c4de2dc108",
        )
    )
    classes = {c.name: c for c in tree.body if isinstance(c, ast.ClassDef)}
    group = "ShowIpDhcpSnoopingStatistics"
    (schema,) = [
        s.value for s in classes[group + "Schema"].body if isinstance(s, ast.Assign)
    ]
    assert isinstance(schema, ast.Dict)
    assert tuple(map(ast.literal_eval, schema.keys)) == reader.COLUMNS[reader.STATS]
    assert all(isinstance(t, ast.Name) and t.id == "int" for t in schema.values)
    (command,) = [s for s in classes[group].body if isinstance(s, ast.Assign)]
    assert ast.unparse(command.targets[0]) == "cli_command"
    assert ast.literal_eval(command.value) == COUNTERS
    (method,) = [
        f
        for f in classes[group].body
        if isinstance(f, ast.FunctionDef) and f.name == "cli"
    ]
    (expression,) = [
        s.value
        for s in method.body
        if isinstance(s, ast.Assign)
        and isinstance(s.value, ast.Call)
        and ast.unparse(s.value.func) == "re.compile"
    ]
    capture = re.compile(ast.literal_eval(expression.args[0]))
    raw = pinned(
        genie / CASE / "golden_output_output.txt",
        "169d0f1b5cdcbb2d7c1bd83b44e332b7c1de0701eebd30cee78fc05d15378362",
    )
    (assignment,) = ast.parse(
        pinned(
            genie / CASE / "golden_output_expected.py",
            "552690b98486a7c68cb5013cd3cc2e3c128e9b45dbfabbe6516a2d2dc67d0216",
        )
    ).body
    assert (
        isinstance(assignment, ast.Assign)
        and assignment.targets[0].id == "expected_output"
    )
    golden = ast.literal_eval(assignment.value)
    independent = {}
    for line in raw.decode("ascii").splitlines():
        match = capture.fullmatch(line.strip())
        assert match
        name = match["pattern"].strip().replace(" ", "_").lower()
        assert name not in independent
        independent[name] = int(match["value"])
    assert golden == independent and set(golden) == set(reader.COLUMNS[reader.STATS])

    # The literal public fixture lacks the saved IOS terminal blank. Require
    # refusal unchanged, then reproduce the printed fields with test framing.
    try:
        reader.parse(reader.STATS, raw)
    except ValueError as error:
        assert str(error) == "incomplete_dhcp_snooping_display"
    else:
        raise AssertionError("accepted unconfirmed ending")
    (observed,) = reader.parse(reader.STATS, raw + b"\n")
    assert observed == {key: str(value) for key, value in golden.items()}
    print("Verified two matrix positions and three Cisco Genie fields at", REVISION)
    print(
        "Original public ending withheld. With synthetic terminal blank all cells agree."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Use a Python interpreter with assertions enabled.")
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("genie", type=Path)
    args.add_argument("matrix", type=Path)
    paths = args.parse_args()
    check(paths.genie, paths.matrix)
