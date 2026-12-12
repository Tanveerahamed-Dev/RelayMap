"""Read pinned NTC objects and a saved Cisco DevNet page. No network operations."""

import hashlib
import json
import re
import sys
from html import unescape
from pathlib import Path

import yaml

from relaymap.catalog import command_for, parse
from relaymap.switch_tables import tree_headers
from relaymap.tree_scopes import PROFILES, validate_list, validate_nexus_ports
from tests.test_profiles import _objects

# Cisco Nexus 9000 Series NX-API CLI Reference, Spanning-Tree Commands.
# Only the explicitly identified text block is parsed. See docs/vlan-queries.md.
CLI_SHA = "07e580fb37cdf1de64b75eaed42888606b46b7ae58476305006b5e8bcad2ce8d"


def devnet(path):
    html = Path(path).read_text(encoding="utf-8")
    block = re.search(
        r"<code><pre>Switch# (show spanning-tree vlan 10)\s*\n(.*?)</pre>",
        html,
        re.DOTALL,
    )
    assert block and block[1] == command_for("cisco_nxos", "stp.10")
    raw = unescape(block[2]).encode()
    assert hashlib.sha256(raw).hexdigest() == CLI_SHA, (
        "Cisco text example changed. Review the new bytes."
    )
    rows = parse("cisco_nxos", "stp.10", raw)
    header = tree_headers(raw, rows)["observed"][0]
    lines = raw.decode().splitlines()
    heading = next(
        i
        for i, line in enumerate(lines)
        if line.split() == ["Interface", "Role", "Sts", "Cost", "Prio.Nbr", "Type"]
    )
    expected = [line.split(None, 5) for line in lines[heading + 2 :] if line.strip()]
    assert len(rows) == len(expected) == 9
    for cells, row in zip(expected, rows, strict=True):
        assert cells[:4] == [row[k] for k in ("interface", "role", "status", "cost")]
        assert cells[4].split(".") == [row[k] for k in ("port_priority", "port_id")]
        assert cells[5] == row["type"]
        assert row["vlan_id"] == str(int(lines[0][4:])) == "10"
    assert sum(r["role"] == "Root" for r in rows) == 2
    assert any("vPC" in r["type"] for r in rows)
    # Check only the published response, never execute examples in the HTML.
    source = html[: block.start()]
    response = source[source.rindex('\n{\n  "ins_api": {') :].split("</code>", 1)[0]
    output = json.loads(response)["ins_api"]["outputs"]["output"]
    assert output["input"].strip() == block[1]
    meta = output["body"]["TABLE_tree"]["ROW_tree"]
    assert meta["tree_id"] == header["vlan"]
    assert meta["tree_designated_root"] == header["address"]
    assert meta["tree_designated_root_priority"] == header["priority"]
    assert meta["port_count"] == "9" and list(meta["TABLE_port"]["ROW_port"]) == [
        "if_index"
    ]
    print(
        "9 Nexus rows, two root roles. Native JSON shows one port field. No completeness claim."
    )


def pinned(repository):
    scopes = 0
    lists = 0
    ports = 0
    for (profile, key), path, body, expected in _objects(repository):
        if profile not in PROFILES or key not in {"stp", "vlans", "switchports"}:
            continue
        if key == "switchports" and profile != "cisco_nxos":
            continue
        rows = yaml.safe_load(expected)["parsed_sample"]
        assert parse(profile, key, body) == rows, path
        if key == "vlans":
            validate_list(body, rows)
            lists += len(rows)
        if key == "switchports":
            validate_nexus_ports(body, rows)
            ports += len(rows)
        if key == "stp":
            # These are sections of the complete IOS display. The full input
            # is compared above and is never accepted as a single VLAN.
            sections = re.split(rb"(?m)(?=^VLAN[0-9])", body)
            assert not sections[0].strip()
            for section in sections[1:]:
                vlan = str(int(section.splitlines()[0].removeprefix(b"VLAN")))
                subset = [r for r in rows if r["vlan_id"] == vlan]
                assert subset and parse(profile, "stp." + vlan, section) == subset
                scopes += len(subset)
    assert (scopes, lists, ports) == (7, 15, 8)
    print(
        "7 scoped IOS rows from three sections, 15 VLAN records, 8 Nexus switchport checks."
    )


if __name__ == "__main__":
    pinned(sys.argv[1])
    devnet(sys.argv[2])
