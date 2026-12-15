"""Check the pinned Cisco IOS/IOS XE field sources locally without importing them."""

import argparse
import ast
import hashlib
import re
import unittest
from pathlib import Path

from relaymap import recorded_ldp as reader
from relaymap.operation_sources import catalog
from tests.test_recorded_ldp import body, peer

GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
SOURCE = {
    "ios": "a33b80cef130d771ff1fe8df4b6a020f8bf624cc",
    "iosxe": "50553e0211cd3689e12e2e76ead9e0c53168eb8a",
}
SAMPLES = Path("tests/ShowMplsLdpNeighborDetail/cli/equal")
PAIRS = {
    "golden_output": (
        "bba673fe02d4ed6d8764ee4ae56b370f8ba241c2",
        "20d25e44831762725ac236f11c60d81f00f2afde",
    ),
    "golden_output2": (
        "6160e8e1b31c84c009bb7c5235d9862d54db65ca",
        "0367b317d7ee9a7cd1e27658466d9279165c4e4f",
    ),
}
CHECK = unittest.TestCase()


def read(path, pin):
    with path.open("rb") as stream:
        data = stream.read(1_000_001)
    blob = b"blob " + str(len(data)).encode() + b"\0" + data
    if len(data) > 1_000_000 or hashlib.sha1(blob).hexdigest() != pin:
        raise ValueError("unverified LDP source")
    return data


def authority(root):
    classes = {}
    for family, pin in SOURCE.items():
        module = ast.parse(read(root / family / "show_mpls.py", pin))
        classes[family] = {
            c.name: c for c in module.body if isinstance(c, ast.ClassDef)
        }
    name = "ShowMplsLdpNeighborDetail"
    CHECK.assertEqual(classes["ios"][name].bases[0].id, name + "_iosxe")
    detail = classes["iosxe"][name]
    CHECK.assertEqual(detail.bases[0].id, "ShowMplsLdpNeighbor")
    (commands,) = [
        ast.literal_eval(node.value)
        for node in detail.body
        if isinstance(node, ast.Assign) and node.targets[0].id == "cli_command"
    ]
    CHECK.assertEqual(commands[0], "show mpls ldp neighbor detail")
    base = "show mpls ldp neighbor all detail"
    CHECK.assertNotIn(base, commands)
    for text in (base, *commands):
        CHECK.assertFalse(reader.identify("cisco@ios", text))
    entries = catalog()["family_positions"]["cisco@ios"]["cli"]
    digest = hashlib.sha256(base.encode()).hexdigest()
    CHECK.assertEqual([r["rows"] for r in entries if r["sha256"] == digest], [[114]])
    patterns = {}
    wanted = {"p1", "p3", "p4", "p5", "p5_1", "p7", "p8"}
    for node in ast.walk(classes["iosxe"]["ShowMplsLdpNeighbor"]):
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            key = node.targets[0].id
            if key in wanted:
                CHECK.assertEqual(ast.unparse(node.value.func), "re.compile")
                patterns[key] = re.compile(ast.literal_eval(node.value.args[0]))
    CHECK.assertEqual(set(patterns), wanted)
    fields = {
        node.value
        for node in ast.walk(classes["iosxe"]["ShowMplsLdpNeighborSchema"])
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    CHECK.assertEqual(set(reader.COLUMNS) - fields, {"peer_ldp"})
    CHECK.assertIn("peer_ldp", patterns["p1"].groupindex)
    return patterns


def projected(lines, patterns, *, archived=False):
    """Extract common fields only. This is not an admission or completeness test."""
    texts = [line.strip() for line in lines]

    def match(key, text):
        found = patterns[key].fullmatch(text)
        CHECK.assertIsNotNone(found)
        return found.groupdict()

    header = match("p1", texts[0])
    state = match("p3", texts[3])
    # This Genie expression ends before the IOS archive's final semicolon.
    up = match("p4", texts[4].removesuffix(";") if archived else texts[4])
    source = match("p5", texts[6])
    discovery = match("p5_1", texts[7])
    index = texts.index("Addresses bound to peer LDP Ident:") + 1
    last = next(i for i, line in enumerate(texts) if line.startswith("Peer holdtime:"))
    bound = []
    for text in texts[index:last]:
        bound.extend(match("p7", text)["address_bound_peer_ldp"].split())
    session = match("p8", texts[last])
    return {
        "peer_ldp": header["peer_ldp"],
        "label_space_id": header["label_space_id"],
        "local_ldp_ident": header["local_ldp"],
        "state": state["state"],
        "msg_sent": state["msg_sent"],
        "msg_rcvd": state["msg_rcvd"],
        "last_tib_rev_sent": state["last_tib_rev_sent"],
        "uptime": up["up_time"],
        "interface": source["interface"],
        "ip_address": source["src_ip_address"],
        "holdtime_ms": discovery["holdtime"],
        "hello_interval_ms": discovery["hello_interval"],
        "address_bound": bound,
        "peer_holdtime_ms": session["peer_holdtime"],
        "ka_interval_ms": session["ka_interval"],
        "peer_state": session["peer_state"],
    }


def verify(root):
    patterns = authority(root)
    for family, name in (
        ("ios", "golden_output"),
        ("iosxe", "golden_output"),
        ("iosxe", "golden_output2"),
    ):
        folder = root / family / SAMPLES
        output, expected = PAIRS[name]
        raw = read(folder / (name + "_output.txt"), output)
        answer = read(folder / (name + "_expected.py"), expected)
        (assignment,) = ast.parse(answer).body
        CHECK.assertEqual(assignment.targets[0].id, "expected_output")
        peers = ast.literal_eval(assignment.value)["vrf"]["default"]["peers"]
        lines = raw.decode("ascii").splitlines()
        starts = [
            i
            for i, text in enumerate(lines)
            if text.strip().startswith("Peer LDP Ident:")
        ]
        CHECK.assertEqual(len(starts), len(peers))
        for sample in (raw, body(lines[starts[0] :])):
            with CHECK.assertRaises(ValueError):
                reader.parse(sample)
        for lo, hi in zip(starts, starts[1:] + [len(lines)], strict=True):
            row = projected(lines[lo:hi], patterns)
            CHECK.assertEqual(tuple(row), reader.COLUMNS)
            data = peers[row.pop("peer_ldp")]["label_space_id"][
                int(row.pop("label_space_id"))
            ]
            sources = data["ldp_discovery_sources"]["interface"]
            timers = sources[row.pop("interface")]["ip_address"][row.pop("ip_address")]
            CHECK.assertEqual(row.pop("state").lower(), data["state"])
            CHECK.assertEqual(row.pop("address_bound"), data["address_bound"])
            for key, value in row.items():
                CHECK.assertEqual(value, str((timers if key in timers else data)[key]))
    simulated = peer()
    CHECK.assertIsNone(patterns["p4"].fullmatch(simulated[4].strip()))
    CHECK.assertEqual(
        reader.parse(body(simulated)), [projected(simulated, patterns, archived=True)]
    )
    print(
        "IOS and IOS XE sources, IOS matrix position 114 and three fixture pairs verified."
    )
    print("Two distinct public replies withheld, three distinct peer sections checked.")
    print(
        "One simulated archive section agreed on all 16 fields after the uptime delimiter adjustment."
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("root", type=Path, help="The src/genie/libs/parser directory")
    verify(cli.parse_args().root)
