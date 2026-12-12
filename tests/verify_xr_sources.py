"""Reproduce the IOS XR catalog audit from two pinned public source trees.

The table evidence is under the NTC project. Cisco's Genie source is optional
corroboration and is only read through git show and ast.parse.
"""

import argparse
import ast
import re
import subprocess
from collections import Counter
from importlib.resources import files
from pathlib import Path

import yaml
from textfsm import clitable

from relaymap import xr_tables
from relaymap.catalog import DEFAULT_DATASETS, parse, template_files
from relaymap.checks import columns
from tests.test_catalog import COMMIT

ROOT = Path(__file__).resolve().parents[1]
GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
PROFILE = xr_tables.PROFILE
UPSTREAM = "https://github.com/networktocode/ntc-templates/blob/" + COMMIT
INDEX = {
    "arp": 595,
    "routes": 592,
    "ipv4_details": 577,
    "ip_interfaces": 547,
    "interface_descriptions": 558,
    "ospf": 584,
    "ospf_vrf_neighbors": 561,
    "ospf_vrf_interfaces": 548,
    "bgp_vrf_summary": 544,
    "isis": 579,
    "ldp": 556,
    "pim": 589,
    "hsrp": 594,
    "lldp_summary": 580,
    "redundancy": 569,
}
REFUSED = {
    "cisco_xr_show_ip_route_qaud_zero.raw": "unrecognized_output",
    "cisco_xr_show_ip_route_vrf.raw": "command_rejected",
    "cisco_xr_show_ip_route_vrf_all.raw": "command_rejected",
}


def git(repo, *args):
    return subprocess.check_output(["git", "--no-lazy-fetch", "-C", str(repo), *args])


def check_index(repo):
    content = git(repo, "show", COMMIT + ":ntc_templates/templates/index")
    directory = files("ntc_templates") / "templates"
    assert (directory / "index").read_bytes() == content
    catalog = (ROOT / "docs/profiles.md").read_text(encoding="utf8")
    rules = clitable.CliTable("index", str(directory))
    assert set(INDEX) == set(xr_tables.COMMANDS) == set(xr_tables.GATES)
    assert DEFAULT_DATASETS[PROFILE] == (
        "version",
        "inventory",
        "interfaces",
        "lldp",
        "cdp",
        "vrfs",
    )
    exact = 0
    for key, number in INDEX.items():
        cmd = xr_tables.COMMANDS[key]
        (template,) = template_files(PROFILE, key)
        assert (directory / template).read_bytes() == git(
            repo, "show", COMMIT + ":ntc_templates/templates/" + template
        )
        match = content.decode().splitlines()[number - 1]
        assert match.startswith(template + ","), key
        expression = match.split(",")[-1].strip().replace("[[", "").replace("]]", "")
        assert re.fullmatch(expression, cmd), (key, expression)
        exact += expression == cmd
        position = rules.index.GetRowMatch({"Platform": PROFILE, "Command": cmd})
        assert rules.index.index[position]["Template"] == template
        named = [
            line
            for line in catalog.splitlines()
            if f"{UPSTREAM}/ntc_templates/templates/index#L{number})" in line
        ]
        assert len(named) == 1 and named[0].startswith(f"| `{key}` | `{cmd}` |")
        assert re.search(
            r"\(https://(?:www\.cisco\.com|matrix\.ipfabric\.io)/", named[0]
        )
    assert exact == 9 and len(INDEX) == 15
    print(
        "15 original XR template files, commands and index rows agree. Nine literal expansions and six documented option selections."
    )


def parse_cases(repo):
    accepted = total = wrong = 0
    refusals = {}
    all_fields = {}
    for key in INDEX:
        (template,) = template_files(PROFILE, key)
        stem = template.removeprefix(PROFILE + "_").removesuffix(".textfsm")
        folder = f"tests/{PROFILE}/{stem}"
        paths = (
            git(repo, "ls-tree", "-r", "--name-only", COMMIT, "--", folder)
            .decode()
            .splitlines()
        )
        inputs = sorted(s for s in paths if s.endswith(".raw"))
        assert inputs, key
        for name in inputs:
            raw = git(repo, "show", COMMIT + ":" + name)
            expected = yaml.safe_load(
                git(repo, "show", COMMIT + ":" + name[:-4] + ".yml")
            )["parsed_sample"]
            for other in INDEX:
                if key == other:
                    continue
                try:
                    parse(PROFILE, other, raw)
                except ValueError:
                    wrong += 1
                else:
                    raise AssertionError((name, other))
            local = Path(name).name
            if local in REFUSED:
                try:
                    parse(PROFILE, key, raw)
                except ValueError as err:
                    refusals[local] = str(err)
                else:
                    raise AssertionError(local)
                if local == "cisco_xr_show_ip_route_vrf.raw":
                    verify_named(raw, expected)
                continue
            result = parse(PROFILE, key, raw)
            assert result == expected and result, name
            for row in result:
                assert set(row) == set(columns(PROFILE, key)), (
                    name,
                    set(row) ^ set(columns(PROFILE, key)),
                )
            all_fields[key] = len(result[0])
            if key == "routes":
                marked = xr_tables.backups(raw)
                annotated = (
                    raw.decode().split("Gateway of last resort", 1)[1].splitlines()[1:]
                )
                line_flags = [
                    i
                    for i, line in enumerate(filter(str.strip, annotated), 1)
                    if line.rstrip().endswith("(!)")
                ]
                assert marked == line_flags
                if local == "cisco_xr_show_ip_route.raw":
                    assert len(marked) == 11
            if key == "bgp_vrf_summary":
                preserved = []
                for r in result:
                    preserved.extend(
                        zip(*(r[k] for k in xr_tables.BGP_COLUMNS), strict=True)
                    )
                candidates = [
                    tuple(l.split(None, 9))
                    for l in raw.decode().splitlines()
                    if re.match(r"^\d+\.", l)
                ]
                assert preserved == candidates
            total += len(result)
            accepted += 1
    assert (accepted, total, wrong) == (25, 228, 392)
    assert refusals == REFUSED
    assert set(all_fields) == set(INDEX)
    print(
        f"{accepted} raw inputs matched {total} YAML records over {sum(all_fields.values())} table-specific fields. Three refused inputs, {wrong} cross-selection refusals within the new set."
    )


def verify_named(raw, expected):
    # Do not allow a successful prefix to stand in for the original input.
    text = raw.decode().replace("\r", "")
    sections = re.split(r"(?m)(?=^VRF: )", text)[1:]
    assert len(sections) == 4
    counts = Counter()
    for section in sections:
        scope = section.splitlines()[0].split()[-1]
        try:
            values = parse(PROFILE, "routes." + scope, section.encode())
        except ValueError as err:
            counts[str(err)] += 1
            continue
        assert (
            values == [r for r in expected if r["vrf"] == scope] and len(values) == 34
        )
        assert len(xr_tables.backups(section.encode())) == 11
        counts["accepted"] += 1
    assert counts == {
        "accepted": 1,
        "unsupported_cross_vrf": 2,
        "command_rejected": 1,
    }, counts
    print(
        "Four VRF sections rechecked independently. One matched all 34 rows and 11 backup markers. Two cross-VRF sections and one rejection retained as unavailable."
    )


def check_genie(repo):
    # Keep variations in vendor command spelling distinct from literal evidence.
    bindings = {
        "ipv4_details": ("show_interface", 1242),
        "interface_descriptions": ("show_interface", 3005),
        "ospf": ("show_ospf", 5816),
        "isis": ("show_isis", 330),
        "ldp": ("show_mpls", 1377),
    }
    for key, (name, line) in bindings.items():
        path = f"src/genie/libs/parser/iosxr/{name}.py"
        body = git(repo, "show", GENIE + ":" + path).decode()
        literals = []
        for n in ast.walk(ast.parse(body)):
            if (
                isinstance(n, ast.Assign)
                and n.lineno == line
                and any(
                    isinstance(t, ast.Name) and t.id == "cli_command" for t in n.targets
                )
            ):
                value = ast.literal_eval(n.value)
                literals.extend([value] if isinstance(value, str) else value)
        assert xr_tables.COMMANDS[key] in literals, (key, line)
    print(
        "Five exact command literals independently confirmed in pinned Cisco Genie source."
    )


if __name__ == "__main__":
    if not __debug__:
        raise ValueError("verification requires assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("repository", type=Path)
    parser.add_argument("--genie", type=Path)
    args = parser.parse_args()
    check_index(args.repository)
    parse_cases(args.repository)
    if args.genie:
        check_genie(args.genie)
