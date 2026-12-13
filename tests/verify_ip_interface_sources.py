"""Offline review of three saved Cisco pages and the pinned NTC Git tree.

Only static text is read. Use --wire for the ephemeral loopback-only check.
See docs/ip-interfaces.md for source URLs. Unknown formats must be reviewed.
"""

import argparse
import hashlib
import io
import re
import subprocess
import tempfile
from html.parser import HTMLParser
from importlib.resources import files
from pathlib import Path

import textfsm
import yaml
from textfsm import clitable

from relaymap import ios_ip as ip
from relaymap import operation_sources as sources
from relaymap.catalog import COMMANDS, parse
from relaymap.engine import SSH, run, verify
from relaymap.inventory import Device
from tests.test_catalog import COMMIT
from tests.test_profiles import _objects
from tests.test_transport import LOCAL, LocalShell

PAGES = {
    "ios": (
        "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipaddr/command/ipaddr-cr-book/ipaddr-r1.html",
        "4c5db9f6651ec73d616b70e0b8574b335a0a7b46981dbb05ebdd3ab4eaf6b0b2",
    ),
    "vrf": (
        "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/qos/command/qos-cr-book/qos-s3.html",
        "d970bd8819510af3f4462e57848691f6331b1d9fb2d8f8cf9b77961133093fa6",
    ),
    "nxos": (
        "https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/101x/command-reference/show/b_n9k_show_commands_101x/m_i_showcmds.html",
        "acb59dfb14939d3d7454a34ad454214237ab56da12789a2303fa895550f5327d",
    ),
}
SECTIONS = (
    (
        "37d65821b35f1c232659ad4143b82b78e7f2329d6123c01605c6f4e8bc9a7eae",
        "16",
        [(21, 22), (34, 38)],
    ),
    ("0886a1fffd3a1bdf7bef98d27c31ce87942822eca0eaa40ba992bb1eb284f82c", "16", []),
    (
        "9e4ff5bcb308d6223425e9a2a50f24371daa09effb48bc7636f42d5ca3d39b97",
        "24",
        [(4, 4), (40, 40)],
    ),
)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class Page(HTMLParser):
    def __init__(self, body):
        super().__init__()
        self.text = []
        self.feed(body.decode("utf-8"))
        self.close()
        self.plain = " ".join(" ".join(self.text).split())

    def handle_data(self, chunk):
        self.text.append(chunk)


def refuse(key, body):
    try:
        parse(ip.PROFILE, key, body)
    except ValueError:
        return
    raise AssertionError("unsupported input accepted")


def references(folder):
    pages = {}
    for key, (_url, pin) in PAGES.items():
        raw = (folder / (key + ".html")).read_bytes()
        assert digest(raw) == pin, key
        pages[key] = Page(raw)
    records = {
        r["dataset"]: r
        for r in sources.catalog()["fixed"]
        if r["profile"] == ip.PROFILE
    }
    for label, operation in (("ios", ip.IP), ("vrf", ip.VRF)):
        record = records[operation]
        assert record["command"] == ip.COMMANDS[operation]
        assert any(r["url"] == PAGES[label][0] for r in record["references"])
    assert not records[ip.VRF]["matrix"]
    assert [(m["family"], len(m["rows"])) for m in records[ip.IP]["matrix"]] == [
        ("cisco@ios", 10),
        ("cisco@ios-xe", 13),
    ]
    assert ip.COMMANDS[ip.IP] + " [ type number ] [ brief ]" in pages["ios"].plain
    assert (
        ip.COMMANDS[ip.VRF] + " Interface IP-Address VRF Protocol" in pages["vrf"].plain
    )
    platform = "cisco_nxos"
    assert "show ip interface {" in pages["nxos"].plain
    assert "[ vrf { <vrf-name> | <vrf-known-name> | all } ]" in pages["nxos"].plain
    assert COMMANDS[platform]["ip_interfaces"] == "show ip interface vrf all"
    print(
        "Three pinned Cisco pages. Ten IOS positions, thirteen XE positions for the IP display. The literal plural membership command has no exact match."
    )
    return pages


def official_examples(pages):
    records = []
    bodies = [
        t for t in pages["ios"].text if "line protocol is" in t and "Internet" in t
    ]
    for body, (hashed, length, spans) in zip(bodies, SECTIONS, strict=True):
        raw = body.encode()
        assert digest(raw) == hashed
        (row,) = parse(ip.PROFILE, ip.IP, raw)
        refuse(ip.GENERAL, raw)
        head = body.strip().splitlines()[0]
        name, link, protocol = re.fullmatch(
            r"(\S+) is (.+?), line protocol is (\S+)", head
        ).groups()
        assert [row[k] for k in ("interface", "link_status", "protocol_status")] == [
            name,
            link,
            protocol,
        ]
        (addr,) = re.findall(r"Internet address is ([0-9.]+)/[0-9]+", body)
        assert row["ip_address"] == [addr] and row["prefix_length"] == [length]
        assert row["mtu"] == "1500" and not row["ip_helper"]
        assert not row["inbound_acl"] and not row["outgoing_acl"]
        assert (
            "Helper address is not set" in body
            and "Outgoing access list is not set" in body
        )
        (proof,) = ip.context(raw)
        assert proof["scope_label"] == "unreported"
        notes = proof.get("display_notes", [])
        assert [(item["first"], item["last"]) for item in notes] == spans
        lines = body.strip("\n").split("\n")
        for entry in notes:
            first, last = entry["first"], entry["last"]
            assert (
                digest("\n".join(lines[first - 1 : last]).encode()) == entry["sha256"]
            )
            for line in range(first - 1, last):
                altered = lines.copy()
                altered[line] += " X"
                refuse(ip.IP, "\n".join(altered).encode())
            refuse(ip.IP, "\n".join(lines[: first - 1] + lines[last:]).encode())
        records.append((ip.IP, raw, [row]))
    (block,) = [
        t
        for t in pages["vrf"].text
        if "Interface" in t and "IP-Address" in t and "Protocol" in t
    ]
    raw = block.encode()
    assert (
        digest(raw)
        == "d07100174a455cf2630c73716eab96c90e75ad6ab3941302f20427a218b01c92"
    )
    lines = [s.split() for s in block.splitlines() if s.strip()][1:]
    cells = ("interface", "ip_address", "vrf", "proto_state")
    reviewed = parse(ip.PROFILE, ip.VRF, raw)
    assert (
        len(reviewed) == 5 and [[item[k] for k in cells] for item in reviewed] == lines
    )
    records.append((ip.VRF, raw, reviewed))
    print(
        "Three complete IP examples, five membership rows and four pairs of exact line boundaries. Nine altered lines and four omitted groups refused."
    )
    return records


def ntc_cases(path):
    general = address = vrfs = tunnels = 0
    withheld = set()
    for (platform, key), source, body, yml in _objects(path):
        if platform != ip.PROFILE or key not in (ip.IP, ip.GENERAL, ip.VRF):
            continue
        name = source.rsplit("/", 1)[1]
        expected = yaml.safe_load(yml)["parsed_sample"]
        for other in {ip.IP, ip.GENERAL, ip.VRF} - {key}:
            refuse(other, body)
        try:
            rows = parse(platform, key, body)
        except ValueError as exc:
            assert key != ip.GENERAL
            assert str(exc) == (
                "interface_layout_unconfirmed"
                if key == ip.IP
                else "unrecognized_output"
            )
            withheld.add(name)
            continue
        assert rows == expected
        if key == ip.GENERAL:
            general += len(rows)
            assert len(re.findall(rb"(?m)^ +Hardware is ", body)) == len(rows)
        elif key == ip.IP:
            address += len(rows)
            notes = ip.context(body)
            assert not any("display_notes" in note for note in notes)
            tunnel_count = sum(row["scope_label"] == "tunnel" for row in notes)
            assert tunnel_count == body.count(b"Tunnel VPN Routing/Forwarding")
            tunnels += tunnel_count
        else:
            vrfs += len(rows)
    assert (general, address, vrfs, tunnels) == (104, 91, 6, 5)
    assert withheld == {
        "cisco_ios_show_ip_interface2.raw",
        "cisco_ios_show_ip_interface4.raw",
        "cisco_ios_show_ip_interface8.raw",
        "cisco_ios_show_ip_vrf_interfaces_empty.raw",
    }
    print(
        "104 general rows, 91 accepted IP rows, six VRF observations and five tunnel labels. Four full files withheld. All 34 ordered wrong-reader tests refused."
    )


def nx_overlap(path):
    """The two observed outputs may share a layout. Never infer the sent command."""

    def git(*args, content=None):
        return subprocess.check_output(
            ["git", "--no-lazy-fetch", "-C", str(path), *args], input=content
        )

    folder = "tests/cisco_nxos/show_ip_interface"
    paths = (
        git("ls-tree", "-r", "--name-only", COMMIT, "--", folder).decode().splitlines()
    )
    cases = sorted(p for p in paths if p.endswith(".raw"))
    assert len(cases) == 5
    name = "ntc_templates/templates/cisco_nxos_show_ip_interface.textfsm"
    grammar = git("cat-file", "blob", COMMIT + ":" + name).decode("utf-8")
    lib = files("ntc_templates") / "templates"
    template = name.split("/")[-1]
    assert (lib / template).read_bytes() == grammar.encode("utf-8")
    matched = []
    typed_differences = []
    for p in cases:
        raw = git("cat-file", "blob", COMMIT + ":" + p)
        expected = yaml.safe_load(
            git("cat-file", "blob", COMMIT + ":" + p[:-4] + ".yml")
        )["parsed_sample"]
        native = textfsm.TextFSM(io.StringIO(grammar)).ParseTextToDicts(
            raw.decode("utf8")
        )
        # The upstream YAML uses CliTable string conversion, including two
        # unpopulated optional values. Also assert the direct TextFSM types.
        cli = clitable.CliTable(template_dir=str(lib))
        cli.ParseCmd(raw.decode("utf-8"), templates=template)
        as_strings = [
            {k.lower(): v for k, v in zip(cli.header, r, strict=True)} for r in cli
        ]
        assert as_strings == expected
        for pos, (row, ref) in enumerate(zip(native, expected, strict=True), 1):
            assert {k.lower() for k in row} == set(ref)
            for key, value in row.items():
                if ref[key.lower()] != value:
                    typed_differences.append(
                        (p.rsplit("/", 1)[1], pos, key.lower(), value, ref[key.lower()])
                    )
        try:
            observed = parse("cisco_nxos", "ip_interfaces", raw)
        except ValueError:
            continue
        # A successful interpretation here cannot establish provenance.
        assert [r["interface"] for r in observed] == [r["interface"] for r in expected]
        matched.append(p)
    assert typed_differences == [
        ("cisco_nxos_show_ip_interface.raw", 2, k, [None], ["None"])
        for k in ("secondary_route_preference", "secondary_route_preference_tag")
    ]
    print(
        "All five alternate YAML references matched CliTable. Direct TextFSM retained the two absent secondary values as nulls."
    )
    assert "show ip interface" not in COMMANDS["cisco_nxos"].values()
    print(
        f"{len(matched)} of {len(cases)} alternate Nexus samples also fit the all-VRF reader. Declared capture scope remains unproven by response text alone."
    )


def loopback(records):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for n, (key, body, rows) in enumerate(records):
            command = ip.COMMANDS[key]
            out = root / str(n)
            with LocalShell({command: body}) as server:
                pin = root / f"pins{n}"
                server.write_pins(pin)
                target = Device("example", LOCAL, ip.PROFILE, (key,), server.port)
                run([target], SSH(server.username, server.password, pin, 10), out)
                assert server.commands == [command] and server.auth_attempts == [
                    "password"
                ]
            snap = verify(out)
            current = snap["devices"][0]["results"][0]
            assert current["rows"] == rows and current["status"] == "ok"
            saved = (out / "raw" / ("0-" + key + ".bin")).read_bytes()
            assert saved.rstrip(b"\r\n") == body.rstrip(b"\r\n")
            assert current["sha256"] == digest(saved)
    print(
        "Four separate loopback sessions. One reviewed request each. Original bytes through the final line and all eight records matched."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Use normal assertions.")
    parser = argparse.ArgumentParser()
    parser.add_argument("pages", type=Path)
    parser.add_argument("ntc", type=Path)
    parser.add_argument("--wire", action="store_true")
    args = parser.parse_args()
    examples = official_examples(references(args.pages))
    ntc_cases(args.ntc)
    nx_overlap(args.ntc)
    if args.wire:
        loopback(examples)
