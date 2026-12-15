"""Offline Cisco IOS and IOS XE evidence for the all-family summary reader."""

import argparse
import ast
import hashlib
import re
from pathlib import Path

from relaymap import recorded_bgp_summary as reader
from tests.verify_operation_sources import Matrix

GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
ROOT = Path("src/genie/libs/parser")
SAMPLES = Path("tests/ShowBgpAllSummary/cli/equal")
COMMAND = "show bgp all summary"
PINS = {
    "ios": (
        "d1483a7bdf8d57cd6c6b2a714356b43e0ab4546974d0fb1c31b207e2f4ac2ef9",
        "7fe4038d33908a8fe1a839eac30d9b982361f15f0be31b7476ab8450480c620f",
        "80a247fe19ab52dd254ae1d03fef0f82740bc8fc1cdc4fbc00a9679a074dead5",
    ),
    "iosxe": (
        "c3dda5cfa43e8284071a574cfb3179ce82534901c252e7403ffe92bd238d4e2f",
        "308823712f4483e642f58c8585cb8ff1c9f2d7a539ef3e22817f916158742b5a",
        "3d8451b74f00aaeeff7f2d5a03e468a92cccb192972e7c1578100ea86f442206",
    ),
}
# The corresponding expected fixtures are byte-identical between families.
EXPECTED = (
    "f79ddee5ec904a76bb63c45b95ec945c5936c4382ec30c329c8efe5620cf267e",
    "5340362119a94404c110beb4ab77a314cbb10af2eb7fc6ee1846303a86d7fa97",
)
PAGES = {
    "200121752": "c6230f8fff04d0d46333fad6ac752db693472cf64a60892ac75bd014be9059bc",
    "200121755": "96e5db38b806fb40e754b9b92567ca82fa09a8cf37286954004f88ee1ebf18ee",
}


def read(path, digest):
    with path.open("rb") as stream:
        raw = stream.read(1_000_001)
    if len(raw) > 1_000_000 or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("unverified public source")
    return raw


def authority(genie):
    classes = {}
    for family, values in PINS.items():
        tree = ast.parse(read(genie / ROOT / family / "show_bgp.py", values[0]))
        classes[family] = {c.name: c for c in tree.body if isinstance(c, ast.ClassDef)}
    assert classes["ios"]["ShowBgpAllSummary"].bases[0].id == "ShowBgpAllSummary_iosxe"
    binding = classes["iosxe"]["ShowBgpAllSummary"]
    assert binding.bases[0].id == "ShowBgpSummarySuperParser"
    (commands,) = [
        ast.literal_eval(n.value)
        for n in binding.body
        if isinstance(n, ast.Assign) and n.targets[0].id == "cli_command"
    ]
    assert commands[1] == COMMAND
    patterns = {}
    for node in ast.walk(classes["iosxe"]["ShowBgpSummarySuperParser"]):
        if not isinstance(node, ast.Assign) or not isinstance(
            node.targets[0], ast.Name
        ):
            continue
        name = node.targets[0].id
        if name in ("p1", "p2", "p3", "p9", "p10", "p11"):
            assert (
                isinstance(node.value, ast.Call)
                and ast.unparse(node.value.func) == "re.compile"
            )
            patterns[name] = re.compile(ast.literal_eval(node.value.args[0]))
    assert len(patterns) == 6
    assert (
        tuple(
            k for label in ("p1", "p2", "p3", "p9") for k in patterns[label].groupindex
        )
        == reader.COLUMNS
    )
    return patterns


def projected(body, patterns):
    """Independent named groups, including the two-line neighbor case."""
    head = {}
    peer = None
    result = []
    for line in body.decode("ascii").splitlines():
        text = line.strip()
        if not text or text in ("Neighbor",):
            continue
        for label in ("p1", "p2", "p3", "p9", "p10", "p11"):
            match = patterns[label].fullmatch(text)
            if not match:
                continue
            data = {k: v or "" for k, v in match.groupdict().items()}
            if label == "p1":
                assert peer is None
                head = data
            elif label in ("p2", "p3"):
                head.update(data)
            elif label == "p10":
                assert peer is None
                peer = data
            else:
                if label == "p11":
                    assert peer is not None
                    data = {**peer, **data}
                else:
                    assert peer is None
                result.append({**head, **data})
                peer = None
            break
    assert peer is None
    return result


def paired(entries, document):
    # Access the public fixture by its own fixed dictionary. The output
    # reader never assigns a default VRF or joins observed scope names.
    (sample,) = document["vrf"].values()
    lookup = sample["neighbor"]
    checked = 0
    for row in entries:
        expected = lookup[row["neighbor"]]["address_family"][
            row["address_family"].lower()
        ]
        for key, raw in row.items():
            if key in ("neighbor", "address_family", "our_entry"):
                continue
            label = {
                "inq": "input_queue",
                "outq": "output_queue",
                "state": "state_pfxrcd",
            }.get(key, key)
            assert str(expected[label]) == raw
            checked += 1
    return checked


def check(genie, pages):
    for page, pin in PAGES.items():
        doc = Matrix()
        doc.feed(read(pages / (page + ".html"), pin).decode())
        doc.close()
        assert [
            i
            for i, (line, modes) in enumerate(doc.rows, 1)
            if line == COMMAND and "CLI" in modes
        ] == [27]
    patterns = authority(genie)
    corpora = {}
    total = paired_count = 0
    for family, values in PINS.items():
        for number, expected in enumerate(EXPECTED, 1):
            samples = genie / ROOT / family / SAMPLES
            raw = read(samples / f"golden_output{number}_output.txt", values[number])
            # Only the pinned source exhibit contains this explicit line.
            # Production callers must independently establish a framed body.
            echo, sep, body = raw.strip().partition(b"\n")
            assert sep and echo.decode().partition("#")[2].strip() == COMMAND
            (node,) = ast.parse(
                read(samples / f"golden_output{number}_expected.py", expected)
            ).body
            assert (
                isinstance(node, ast.Assign) and node.targets[0].id == "expected_output"
            )
            rows = reader.parse(body)
            assert len(rows) == (11 if number == 1 else 8)
            assert rows == projected(body, patterns)
            assert corpora.setdefault(number, rows) == rows
            paired_count += paired(rows, ast.literal_eval(node.value))
            total += len(rows)
            try:
                reader.confirm_detail(body, rows, 2, None)
            except ValueError as error:
                assert str(error) == "bgp_detail_unavailable"
            else:
                raise AssertionError("missing detail witness was accepted")
    assert total == 38 and paired_count == 494
    print(
        "IOS and IOS XE summary references match, including four input files and two distinct projected result sets."
    )
    print(
        "38 physical rows, 608 raw cells, 494 paired scalar checks. All four lack a preceding detail and are withheld by the archive gate."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("genie", type=Path)
    parser.add_argument("pages", type=Path)
    args = parser.parse_args()
    check(args.genie, args.pages)
