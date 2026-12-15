"""Check pinned Cisco Genie source and public IOS XE exhibits without network I/O."""

import argparse
import ast
import hashlib
import re
from pathlib import Path

from relaymap import recorded_bgp as reader
from tests.verify_operation_sources import Matrix

PIN = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
ROOT = Path("src/genie/libs/parser")
SAMPLES = ROOT / "iosxe/tests/ShowBgpAllNeighbors/cli/equal"
PINS = {
    ROOT
    / "iosxe/show_bgp.py": "c3dda5cfa43e8284071a574cfb3179ce82534901c252e7403ffe92bd238d4e2f",
    ROOT
    / "ios/show_bgp.py": "d1483a7bdf8d57cd6c6b2a714356b43e0ab4546974d0fb1c31b207e2f4ac2ef9",
    SAMPLES
    / "golden_output6_expected.py": "c52878f1b67bf7eb867a949ee119f909d958aa83551cb1b204544ca598b2b6dd",
    SAMPLES
    / "golden_output6_output.txt": "9430d800bbf74d4aa916842e8ac3eb9b2f49b418fcd6c5500b099678744299b2",
    SAMPLES
    / "golden_output7_expected.py": "22a67d76444a29fd532843f4b9575bde8e5610fd31e298f8935b33733728a6b9",
    SAMPLES
    / "golden_output7_output.txt": "456b9a4b4f1434c45123aa82e9e2d7c1b651029b51cfcde7759d2a2d7efaa7b9",
}
MATRIX = {
    "200121752": (
        [19, 26],
        "c6230f8fff04d0d46333fad6ac752db693472cf64a60892ac75bd014be9059bc",
    ),
    "200121755": (
        [19, 26],
        "96e5db38b806fb40e754b9b92567ca82fa09a8cf37286954004f88ee1ebf18ee",
    ),
}
BASE = "show bgp all neighbors"


def read(path, pin):
    with path.open("rb") as stream:
        raw = stream.read(1_000_001)
    if len(raw) > 1_000_000 or hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("unverified public source")
    return raw


def authority(genie):
    """Read literal regular expressions from the source tree as data."""
    definitions = {}
    for family in ("ios", "iosxe"):
        path = ROOT / family / "show_bgp.py"
        tree = ast.parse(read(genie / path, PINS[path]))
        definitions[family] = {
            n.name: n for n in tree.body if isinstance(n, ast.ClassDef)
        }
    assert (
        definitions["ios"]["ShowBgpAllNeighbors"].bases[0].id
        == "ShowBgpAllNeighbors_iosxe"
    )
    consumer = definitions["iosxe"]["ShowBgpAllNeighbors"]
    assert consumer.bases[0].id == "ShowBgpNeighborSuperParser"
    (commands,) = [
        ast.literal_eval(n.value)
        for n in consumer.body
        if isinstance(n, ast.Assign) and n.targets[0].id == "cli_command"
    ]
    assert BASE == commands[0]
    parser = definitions["iosxe"]["ShowBgpNeighborSuperParser"]
    (method,) = [
        n for n in parser.body if isinstance(n, ast.FunctionDef) and n.name == "cli"
    ]
    patterns = {}
    for item in method.body:
        if not isinstance(item, ast.Assign) or not isinstance(
            item.targets[0], ast.Name
        ):
            continue
        name = item.targets[0].id
        if name in ("p1", "p2_3", "p5", "p6", "p7_1", "p8", "p25", "p26", "p31"):
            assert ast.unparse(item.value.func) == "re.compile"
            patterns[name] = re.compile(ast.literal_eval(item.value.args[0]))
    assert len(patterns) == 9
    names = tuple(
        k
        for regex in patterns.values()
        for k in regex.groupindex
        if k not in ("reason", "local_port")
    )
    assert names == reader.COLUMNS and len(names) == 22
    return patterns


def projected(lines, patterns):
    """Independent, line-based extraction for already validated sections."""
    current = None
    family = None
    entries = []
    for raw in lines:
        line = raw.strip()
        for label, pattern in patterns.items():
            match = pattern.fullmatch(line)
            if match is None:
                continue
            if label == "p1":
                family = match["af"]
                current = None
                break
            if label == "p2_3":
                assert family
                current = {"af": family}
                entries.append(current)
            assert current is not None
            for key, value in match.groupdict().items():
                if key in reader.COLUMNS:
                    assert key not in current
                    current[key] = (value or "").strip()
            break
    return [{k: row.get(k, "") for k in reader.COLUMNS} for row in entries]


def compare(section, row):
    """Compare named cells also represented by the public paired result."""
    (vrf,) = section["vrf"]
    (neighbor,) = section["list_of_neighbors"]
    full = section["vrf"][vrf]["neighbor"][neighbor]
    assert neighbor == row["neighbor"]
    assert row["vrf"] == ("" if vrf == "default" else vrf)
    (af,) = [k for k, v in full["address_family"].items() if v]
    assert af == row["af"].lower()
    active = full["address_family"][af]
    assert row["time"] == active["up_time"]
    for key in ("last_read", "last_write", "session_state"):
        assert active[key] == row[key]
    for key in (
        "remote_as",
        "local_as",
        "link",
        "router_id",
        "bgp_version",
        "session_state",
    ):
        assert str(full.get(key, "")) == row[key]
    for key in ("no_prepend", "replace_as"):
        assert full.get(key, False) == bool(row[key])
    timers = full["bgp_negotiated_keepalive_timers"]
    assert str(timers["hold_time"]) == row["hold_time"]
    assert str(timers["keepalive_interval"]) == row["keepalive"]
    assert str(full["bgp_neighbor_session"]["sessions"]) == row["sessions"]
    details = full["bgp_session_transport"]
    for k in ("established", "dropped"):
        assert str(details["connection"][k]) == row[k]
    assert details["connection"]["last_reset"] == row["reset"]
    assert details["transport"]["local_host"] == row["local_host"]


def _reject(raw):
    try:
        reader.parse(raw)
    except ValueError:
        return
    raise AssertionError("damaged public input was accepted")


def damaged(body, row):
    # Mutate the checked public examples locally. Neither the old nor the
    # changed values are used to construct a network request.
    edits = [
        (rb"Outgoing TTL [0-9]+", b"Outgoing TTL 0"),
        (rb"hold time is [0-9]+", b"hold time is 2"),
        (rb"Interface associated: \S+", b"Interface associated: Vlan4095"),
        (rb"Connection state is ESTAB", b"Connection state is Idle"),
        (rb"Foreign host: \S+,", b"Foreign host: " + row["local_host"].encode() + b","),
        (rb"Local host: \S+,", b"Local host: " + row["neighbor"].encode() + b","),
        (rb"remote router ID \S+", b"remote router ID 224.0.0.5"),
        (
            rb"Connection tableid \(VRF\): [0-9]+",
            b"Connection tableid (VRF): " + (b"0" if row["vrf"] else b"1"),
        ),
    ]
    if row["vrf"]:
        edits.extend(
            [
                (rb" +vrf +\S+,", b""),
                (rb"VRF id set, ", b""),
                (rb"local AS [0-9]+", b"local AS " + row["remote_as"].encode()),
                (
                    b"For address family: VPNv4 Unicast",
                    b"For address family: L2VPN Vpls",
                ),
                (b"Status Flags: active open", b"Status Flags: passive open, gen tcbs"),
            ]
        )
    else:
        edits.extend(
            [
                (b"Option Flags: nagle", b"Option Flags: VRF id set, nagle"),
                (b"Status Flags: passive open, gen tcbs", b"Status Flags: active open"),
                (
                    b"For address family: IPv4 Unicast",
                    b"For address family: IPv6 Unicast",
                ),
            ]
        )
    for pattern, alternate in edits:
        test, n = re.subn(pattern, alternate, body, count=1)
        assert n == 1 and test != body
        _reject(test)
    _reject(body.rstrip()[:-1])
    _reject(body + body)
    return len(edits) + 2


def check(genie, root):
    for name, (positions, pin) in MATRIX.items():
        table = Matrix()
        table.feed(read(root / (name + ".html"), pin).decode())
        table.close()
        assert [
            i
            for i, (s, badges) in enumerate(table.rows, 1)
            if s == BASE and "CLI" in badges
        ] == positions
    patterns = authority(genie)
    total = 0
    for i in (6, 7):
        sample = SAMPLES / f"golden_output{i}_output.txt"
        target = SAMPLES / f"golden_output{i}_expected.py"
        source = read(genie / sample, PINS[sample])
        # Both examples include a public prompt and command on the first
        # physical line. Never strip any line from a real archive body here.
        echo, sep, body = source.partition(b"\n")
        assert sep and echo.decode().partition("#")[2].strip() == BASE
        (row,) = reader.parse(body)
        assert [row] == projected(body.decode().splitlines(), patterns)
        (node,) = ast.parse(read(genie / target, PINS[target])).body
        assert isinstance(node, ast.Assign) and node.targets[0].id == "expected_output"
        compare(ast.literal_eval(node.value), row)
        _reject(source)
        total += damaged(body, row)
    print("Verified six public Cisco Genie files and four exact family row positions.")
    print(
        "Two post-echo displays, 44 independently captured cells, paired results and two withheld unframed examples."
    )
    print(f"{total} altered public inputs rejected.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("genie", type=Path)
    parser.add_argument("pages", type=Path)
    args = parser.parse_args()
    check(args.genie, args.pages)
