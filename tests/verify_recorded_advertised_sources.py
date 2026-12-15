"""Check public Cisco and NTC exhibits offline. Read downloaded Python as data."""

import argparse
import ast
import hashlib
import io
import re
import subprocess
from pathlib import Path

import textfsm
import yaml

from relaymap import recorded_advertised as reader
from tests.test_catalog import COMMIT
from tests.test_recorded_advertised import BASE, NAMED

GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
ROOT = Path("src/genie/libs/parser")
IP_BINDING = "fa716901891deb6cd9977d80cac83b99ff43b91fcb8e31acfad3eebde2d3c5c8"
IOS = "d1483a7bdf8d57cd6c6b2a714356b43e0ab4546974d0fb1c31b207e2f4ac2ef9"
XE = "c3dda5cfa43e8284071a574cfb3179ce82534901c252e7403ffe92bd238d4e2f"
IP_SAMPLE = "iosxe/tests/ShowIpBgpNeighborsAdvertisedRoutes/cli/equal"
ALL_SAMPLE = "ios/tests/ShowBgpAllNeighborsAdvertisedRoutes/cli/equal"
NTC = "cisco_ios_show_ip_bgp_neighbors_advertised-routes.textfsm"
EXAMPLE = "tests/cisco_ios/show_ip_bgp_neighbors_advertised-routes/show_ip_bgp_neighbors_advertised_routes"


def read(path, pin):
    with path.open("rb") as stream:
        raw = stream.read(1_000_001)
    if len(raw) > 1_000_000 or hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("unverified public source")
    return raw


def classes(path, pin):
    tree = ast.parse(read(path, pin))
    return {c.name: c for c in tree.body if isinstance(c, ast.ClassDef)}


def assigned(node, name):
    (value,) = [
        n.value
        for n in node.body
        if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) == name
    ]
    return value


def authority(root):
    ios = classes(root / "ios/show_bgp.py", IOS)
    xe = classes(root / "iosxe/show_bgp.py", XE)
    bindings = classes(root / "iosxe/show_ip_bgp.py", IP_BINDING)
    assert (
        ios["ShowBgpAllNeighborsAdvertisedRoutes"].bases[0].id
        == "ShowBgpAllNeighborsAdvertisedRoutes_iosxe"
    )
    binding = bindings["ShowIpBgpNeighborsAdvertisedRoutes"]
    assert binding.bases[0].id == "ShowBgpNeighborsAdvertisedRoutesSuperParser"
    commands = ast.literal_eval(assigned(binding, "cli_command"))
    # Compare only the public unfiltered stems. Never synthesize a live request.
    assert commands[1] == BASE.replace("192.0.2.1", "{neighbor}")
    assert commands[3] == NAMED.replace("192.0.2.1", "{neighbor}").replace(
        "BLUE", "{vrf}"
    ).replace("vpnv4", "{address_family}")
    schema = assigned(xe["ShowBgpNeighborsAdvertisedRoutesSchema"], "schema")
    fields = {v.value for v in ast.walk(schema) if isinstance(v, ast.Constant)}
    parser = xe["ShowBgpNeighborsAdvertisedRoutesSuperParser"]
    groups = set()
    patterns = {}
    for n in ast.walk(parser):
        if isinstance(n, ast.Call) and ast.unparse(n.func) == "re.compile":
            groups.update(re.compile(ast.literal_eval(n.args[0])).groupindex)
        if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") in {
            "p2",
            "p4",
        }:
            patterns[n.targets[0].id] = re.compile(ast.literal_eval(n.value.args[0]))
    assert len(reader.COLUMNS) == len(set(reader.COLUMNS)) == 14
    assert set(reader.COLUMNS) <= fields | groups
    assert set(reader.COLUMNS) - fields == {"prefix"}
    return patterns


def ntc_template(repo):
    assert COMMIT == "e60dae39a28d148253e751176bd3ff15e35bfd56"

    def blob(name):
        return subprocess.check_output(
            [
                "git",
                "--no-lazy-fetch",
                "-C",
                str(repo),
                "cat-file",
                "blob",
                COMMIT + ":" + name,
            ]
        )

    raw = blob("ntc_templates/templates/" + NTC)
    assert (
        hashlib.sha256(raw).hexdigest()
        == "8f3086973530d30ef22182a6d3103177d630f097b9184aee0ccdfdaa02213c65"
    )

    def parse(text):
        fsm = textfsm.TextFSM(io.StringIO(raw.decode()))
        return [
            dict(zip((field.lower() for field in fsm.header), record, strict=True))
            for record in fsm.ParseText(text)
        ]

    for suffix, count in (("", 7), ("2", 4)):
        source = blob(EXAMPLE + suffix + ".raw")
        expected = yaml.safe_load(blob(EXAMPLE + suffix + ".yml"))["parsed_sample"]
        assert len(expected) == count and parse(source.decode()) == expected
        # Neither public exhibit is a complete frame with earlier receipts.
        assert reader.qualify(None, source, 1, None)[0] is None
    return parse


def example(root, name, number, source_pin, expected_pin):
    folder = root / name
    raw = read(folder / f"golden_output{number}_output.txt", source_pin)
    target = read(folder / f"golden_output{number}_expected.py", expected_pin)
    result = ast.literal_eval(assigned(ast.parse(target), "expected_output"))
    assert reader.qualify(None, raw, 1, None)[0] is None
    (peer,) = result["vrf"]["default"]["neighbor"].values()
    return raw.decode().splitlines(), peer["address_family"]


def check(genie, ntc):
    root = genie / ROOT
    patterns = authority(root)
    parse = ntc_template(ntc)
    panel, families = example(
        root,
        ALL_SAMPLE,
        1,
        "da9b56b79bc164c46a63da681415ba1671e47dd39e76b2aeff4301e83785e016",
        "272e65624d4df93ec02d9c19f3401a04971183a34ee0d280f9ba98a5a8341846",
    )
    labels = []
    for line in panel:
        if line.startswith("For address family: "):
            family = line.split(": ")[1].lower()
        if line.startswith("Route Distinguisher:"):
            m = patterns["p4"].fullmatch(line.rstrip())
            assert m
            key = family + " RD " + m["route_distinguisher"]
            for field in ("route_distinguisher", "default_vrf"):
                assert m[field] == families[key][field]
            labels.append(key)
    assert len(labels) == len(set(labels)) == 4
    lines, families = example(
        root,
        IP_SAMPLE,
        3,
        "fc89db0cd28cc635eb982cc6ac6bdac48868f1a828a0277fb828763386bef192",
        "40c363b7ef2ca25408bd8422268365eb232f9da2601b51c16ba77e34bf485402",
    )
    expected = families["ipv4 unicast"]
    version = patterns["p2"].fullmatch(lines[0])
    assert version and all(version[k] == str(expected[k]) for k in version.groupdict())
    assert lines[7] == reader._HEADER
    checked = []
    disagreements = []
    # This exhibit also has wrapped, implicit-length and multi-AS rows.
    # Check only independently complete grid lines, without promoting a table.
    for pos, line in enumerate(lines, 1):
        try:
            values = reader._route(line)
        except ValueError:
            continue
        checked.append(pos)
        (record,) = parse(lines[7] + "\n" + line + "\n")
        assert values == (
            (
                record["status"] + record["path_selection"] + record["route_source"]
            ).strip(),
            record["network"],
            record["next_hop"],
            record["metric"],
            record["local_pref"],
            record["weight"],
            record["as_path"],
            record["origin"],
        )
        target = expected["advertised"][values[1]]["index"][1]
        for key, value in zip(reader.COLUMNS[6:], values, strict=True):
            if key != "prefix" and value != str(target.get(key, "")):
                disagreements.append((pos, key, value, str(target.get(key, ""))))
    assert checked == [12, 13, 14, 19, 22]
    # The heading and the NTC template put the number in Metric. Preserve
    # the contrary Genie fixture as an explicit, pinned comparison result.
    assert disagreements == [(14, "metric", "51712", ""), (14, "localprf", "", "51712")]
    assert lines[13].index("51712") + 5 == lines[7].index("Metric") + 6
    print(
        "Two public stem bindings and 14 field names verified. Four named family sections checked."
    )
    print("11 NTC fixture rows. All 40 grid cells on five Genie lines agree with NTC.")
    print(
        "Genie expected on line 14 assigns the metric to localprf. Both differing cells are preserved in the check."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("genie", type=Path)
    parser.add_argument("ntc", type=Path)
    args = parser.parse_args()
    check(args.genie, args.ntc)
