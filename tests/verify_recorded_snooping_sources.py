"""Check the public IOS XE parser and public matrix rows as offline data."""

import argparse
import ast
import hashlib
import re
from pathlib import Path

from relaymap import recorded_snooping as reader
from tests.verify_operation_sources import Matrix

REVISION = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
ROOT = Path("src/genie/libs/parser/iosxe")
CASE = ROOT / "tests/ShowIpIgmpSnooping/cli/equal"
COMMAND = "show ip igmp snooping"
PINS = {
    ROOT
    / "show_igmp.py": "39954427c35d18fc3a9ca3c8045dfc03a7764adc3d25facf3093ff345fafe722",
    CASE
    / "golden_output_output.txt": "dfeeff872298c9212d3b43333d921f781026e44629c36c4cd5a747cb617c97a4",
    CASE
    / "golden_output_expected.py": "cb3d75438c4b8c3dca91af798417a9733c22fbfad8afff90a10691d291bbc652",
}
PAGES = {
    "200121752": (
        69,
        "c6230f8fff04d0d46333fad6ac752db693472cf64a60892ac75bd014be9059bc",
    ),
    "200121755": (
        71,
        "96e5db38b806fb40e754b9b92567ca82fa09a8cf37286954004f88ee1ebf18ee",
    ),
}


def pinned(path, digest):
    with path.open("rb") as q:
        data = q.read(1_000_001)
    if len(data) > 1_000_000 or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("unverified reference")
    return data


def definitions(genie):
    source = ROOT / "show_igmp.py"
    module = ast.parse(pinned(genie / source, PINS[source]))
    (cls,) = [
        s
        for s in module.body
        if isinstance(s, ast.ClassDef) and s.name == "ShowIpIgmpSnooping"
    ]
    (cmd,) = [
        ast.literal_eval(s.value)
        for s in cls.body
        if isinstance(s, ast.Assign) and s.targets[0].id == "cli_command"
    ]
    assert cmd == COMMAND
    (method,) = [
        s for s in cls.body if isinstance(s, ast.FunctionDef) and s.name == "cli"
    ]
    patterns = {}
    for n in method.body:
        if not isinstance(n, ast.Assign) or not isinstance(n.value, ast.Call):
            continue
        if ast.unparse(n.value.func) == "re.compile":
            patterns[n.targets[0].id] = re.compile(ast.literal_eval(n.value.args[0]))
    assert len(patterns) == 21
    keys = {k for v in patterns.values() for k in v.groupindex}
    assert set(reader.COLUMNS) <= keys
    return patterns


def check(genie, root):
    for name, (position, digest) in PAGES.items():
        page = Matrix()
        page.feed(pinned(root / (name + ".html"), digest).decode("utf-8"))
        page.close()
        assert [
            i
            for i, (value, transports) in enumerate(page.rows, 1)
            if value == COMMAND and "CLI" in transports
        ] == [position]
    patterns = definitions(genie)
    raw = CASE / "golden_output_output.txt"
    pair = CASE / "golden_output_expected.py"
    source = pinned(genie / raw, PINS[raw])
    (assign,) = ast.parse(pinned(genie / pair, PINS[pair])).body
    assert isinstance(assign, ast.Assign) and assign.targets[0].id == "expected_output"
    expected = ast.literal_eval(assign.value)
    # The pinned public file, and only this fixture, contains two prompt
    # boundaries outside the response. Never strip the body in production.
    lines = source.decode("ascii").strip("\n").splitlines()
    assert lines[0] == lines[-1] + COMMAND and lines[-1].endswith("#")
    data = "\n".join(lines[1:-1]).encode()
    (row,) = reader.parse(data)
    (note,) = reader.annotations(data, [row])
    (vlan,) = expected.pop("vlan").items()
    assert row["vlan"] == vlan[0]
    assert note["global_settings"] == {k: str(v) for k, v in expected.items()}
    assert {k: v for k, v in row.items() if v and k != "vlan"} == {
        k: str(v) for k, v in vlan[1].items()
    }
    captured = {}
    groups = [captured]
    for line in lines[1:-1]:
        if (
            not line.strip()
            or set(line.strip()) == {"-"}
            or line.startswith("Global IGMP")
        ):
            continue
        (record,) = [r for p in patterns.values() if (r := p.fullmatch(line.strip()))]
        if "vlan" in record.groupdict():
            captured = {}
            groups.append(captured)
        for key, cell in record.groupdict().items():
            assert key not in captured
            captured[key] = cell
    assert groups == [note["global_settings"], {k: v for k, v in row.items() if v}]
    assert [len(v) for v in groups] == [12, 13]
    assert note["version3_label"] == "IGMPv3 snooping" and note["state"] == "enabled"
    rejected = 0
    short = 0
    logical = [s for s in lines[1:-1] if s.strip()]
    for i, line in enumerate(logical):
        for replacement in ([], [line, line]):
            candidate = "\n".join(logical[:i] + replacement + logical[i + 1 :]).encode()
            if line.startswith("TCN flood query count ") and not replacement:
                # This precise deletion creates the other independently
                # observed profile. Require the missing field to stay missing.
                assert reader.parse(candidate) == [row]
                (other,) = reader.annotations(candidate, [row])
                assert other["global_settings"] == {
                    k: v
                    for k, v in note["global_settings"].items()
                    if k != "tcn_flood_query_count"
                }
                short += 1
                continue
            try:
                reader.parse(candidate)
            except ValueError:
                rejected += 1
            else:
                raise AssertionError((i, len(replacement)))
    print("Verified two public matrix rows and three pinned Cisco Genie files.")
    assert short == 1 and rejected == 2 * len(logical) - 1
    print(
        "One public IOS XE display, 25 named values including the VLAN ID, two independent projections."
    )
    print("One shorter verified profile retained with the absent flood count omitted.")
    print(f"{rejected} omitted and repeated public lines refused.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled.")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("genie", type=Path)
    ap.add_argument("matrix", type=Path)
    args = ap.parse_args()
    check(args.genie, args.matrix)
