"""Verify offline OSPF field names, literals and public fixture sections.

Supply a checkout at REVISION and two unedited matrix HTML files. No downloaded
module is imported. The SHA-256 pins cover exact bytes before interpretation.
"""

import argparse
import ast
import hashlib
import ipaddress
import re
from pathlib import Path

from relaymap import recorded_ospf as reader
from tests.verify_operation_sources import Matrix

REVISION = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
ROOT = Path("src/genie/libs/parser")
EXAMPLES = ROOT / "iosxe/tests/ShowIpOspfInterface2/cli/equal"
SCHEMA = ROOT / "iosxe/show_ospf.py"
IOS = ROOT / "ios/show_ospf.py"
PINS = {
    SCHEMA: "770351a60cad51935c2ff3c04ff191a63453b998a62c07ca77dd663c6b72bd69",
    IOS: "d3a99210868a9b48d543045606933fd53fcecbd84c74089695cec5fe540a5e4b",
    EXAMPLES
    / "golden_output1_output.txt": "4faf393b3d1a8369ebba26af06deef305107f7c3544d97f81009a431f71b4ab8",
    EXAMPLES
    / "golden_output1_expected.py": "a9e7da3b8220d95d55a0331a034cc88f94a436ebf15167222261944d331722bb",
    EXAMPLES
    / "golden_output2_output.txt": "dee6a8d1df78ea1e8504cb7c05bcbfd657bd68622e136b28a8167005dc772536",
    EXAMPLES
    / "golden_output2_expected.py": "a1b049f131be5636979723a9245cf2f9329af67cab7bba2b00dfecc2b2671fc2",
}
MATRIX = {
    "200121752": (
        124,
        "c6230f8fff04d0d46333fad6ac752db693472cf64a60892ac75bd014be9059bc",
    ),
    "200121755": (
        137,
        "96e5db38b806fb40e754b9b92567ca82fa09a8cf37286954004f88ee1ebf18ee",
    ),
}
BASE = "show ip ospf interface"
# One-based lines inclusive. A complete input is never salvaged by skipping
# unsupported sections in the reader. These are separate tests of excerpts.
EXCERPTS = {
    1: [(1, 8), (94, 119)],
    2: [
        (1, 7),
        (8, 29),
        (55, 76),
        (77, 87),
        (88, 98),
        (99, 121),
        (122, 144),
        (145, 167),
    ],
}


def pinned(path, expected):
    with path.open("rb") as stream:
        raw = stream.read(1_000_001)
    if len(raw) > 1_000_000 or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("source bytes do not match the pinned revision")
    return raw


def authority(genie):
    """Independent public regular expressions for the 24 raw cells."""
    body = ast.parse(pinned(genie / SCHEMA, PINS[SCHEMA]))
    (cls,) = [
        node
        for node in body.body
        if isinstance(node, ast.ClassDef) and node.name == "ShowIpOspfInterface"
    ]
    (requests,) = [
        ast.literal_eval(node.value)
        for node in cls.body
        if isinstance(node, ast.Assign) and node.targets[0].id == "cli_command"
    ]
    assert requests[1] == BASE
    ios = ast.parse(pinned(genie / IOS, PINS[IOS]))
    assert any(
        isinstance(node, ast.ClassDef)
        and node.name == cls.name
        and node.bases[0].id == "ShowIpOspfInterface_iosxe"
        for node in ios.body
    )
    (method,) = [
        node
        for node in cls.body
        if isinstance(node, ast.FunctionDef) and node.name == "cli"
    ]
    patterns = []
    names = []
    for node in method.body:
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Call):
            continue
        if not isinstance(node.targets[0], ast.Name) or node.targets[0].id not in {
            "p1",
            "p2",
            "p3",
            "p9",
            "p10",
            "p11",
            "p12",
            "p19",
            "p21",
        }:
            continue
        assert ast.unparse(node.value.func) == "re.compile"
        pat = re.compile(ast.literal_eval(node.value.args[0]))
        patterns.append(pat)
        names.extend(
            key for key in pat.groupindex if key not in ("attach", "vrf", "bfd")
        )
    assert tuple(names) == reader.COLUMNS and len(names) == 24
    return patterns


def matrix(root):
    for page, (number, fingerprint) in MATRIX.items():
        raw = pinned(root / (page + ".html"), fingerprint)
        doc = Matrix()
        doc.feed(raw.decode("utf8"))
        doc.close()
        assert [
            i
            for i, (line, kinds) in enumerate(doc.rows, 1)
            if line == BASE and "CLI" in kinds
        ] == [number]


def capture(patterns, lines):
    """Read named groups independently from one already delimited section."""
    row = {}
    for raw in lines:
        raw = raw.strip()
        for pattern in patterns:
            found = pattern.fullmatch(raw)
            if found:
                for key, value in found.groupdict().items():
                    if key in reader.COLUMNS:
                        assert key not in row
                        row[key] = value or ""
    assert row["interface"] and row["pid"]
    return {key: row.get(key, "") for key in reader.COLUMNS}


def expected(section, pid, area):
    """Undo documented changes of shape for the paired *2 fixture."""
    stats = section.get("statistics", {})
    result = {name: "" for name in reader.COLUMNS}
    result["pid"] = pid
    result["area"] = str(int(ipaddress.IPv4Address(area)))
    for key, original in (
        ("interface", "name"),
        ("address", "ip_address"),
        ("intf_id", "interface_id"),
        ("cost", "cost"),
        ("delay", "transmit_delay"),
        ("priority", "priority"),
        *(
            (k, k)
            for k in (
                "router_id",
                "dr_router_id",
                "dr_ip_addr",
                "bdr_router_id",
                "bdr_ip_addr",
            )
        ),
        *((k, k + "_interval") for k in ("hello", "dead", "wait", "retransmit")),
    ):
        result[key] = str(section.get(original, ""))
    for key in ("state", "interface_type"):
        result[key] = section.get(key, "").upper().replace("-", "_")
    for key in ("enable", "line_protocol"):
        assert type(section[key]) is bool
        result[key] = "up" if section[key] else "down"
    result["nbr_count"] = str(stats.get("nbr_count", ""))
    result["adj_nbr_count"] = str(stats.get("adj_nbr_count", ""))
    result["sup"] = str(stats.get("num_nbrs_suppress_hello", ""))
    return result


def check(genie, pages):
    matrix(pages)
    patterns = authority(genie)
    seen = set()
    stages = []
    for index, excerpts in EXCERPTS.items():
        source = EXAMPLES / f"golden_output{index}_output.txt"
        raw = pinned(genie / source, PINS[source])
        lines = raw.splitlines(keepends=True)
        output = EXAMPLES / f"golden_output{index}_expected.py"
        (node,) = ast.parse(pinned(genie / output, PINS[output])).body
        assert isinstance(node, ast.Assign) and node.targets[0].id == "expected_output"
        target = ast.literal_eval(node.value)["address_family"]["ipv4"]["instance"]
        try:
            reader.parse(raw)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "unexpected acceptance of unsupported complete fixture"
            )
        for first, last in excerpts:
            assert 1 <= first <= last <= len(lines)
            assert last == len(lines) or b"line protocol is" in lines[last]
            piece = b"".join(lines[first - 1 : last])
            (row,) = reader.parse(piece)
            assert row == capture(patterns, piece.decode("utf8").splitlines())
            pid, area = row["pid"], str(ipaddress.IPv4Address(int(row["area"])))
            name = row["interface"]
            section = target[pid]["areas"][area]["interfaces"][name]
            assert row == expected(section, pid, area), (index, first)
            assert (index, name) not in seen
            seen.add((index, name))
            stages.append(piece)
    assert len(seen) == 10
    for piece in stages:
        for other in stages:
            if piece == other:
                continue
            try:
                reader.annotations(piece, reader.parse(other))
            except ValueError as exc:
                assert str(exc) == "recorded_cell_mismatch"
            else:
                raise AssertionError("stale section accepted")
    print(f"Cisco Genie {REVISION}. Two family rows, six pinned public files.")
    print("10 supported complete sections, 240 cells independently checked twice.")
    print("2 unsupported whole inputs withheld, 90 stale annotation pairings refused.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("genie", type=Path)
    parser.add_argument("matrix", type=Path)
    args = parser.parse_args()
    check(args.genie, args.matrix)
