"""Recheck saved Juniper pages, matrix rows and version samples with no external calls."""

import argparse
import hashlib
import re
import subprocess
import tempfile
from dataclasses import replace
from pathlib import Path

import yaml

from relaymap import junos_tables as vc
from relaymap.catalog import command_for, parse
from relaymap.checks import columns
from relaymap.engine import SSH, run, verify
from relaymap.inventory import inventory
from tests.test_transport import LOCAL, LocalShell
from tests.verify_access_sources import Preformatted
from tests.verify_operation_sources import COMMIT, Matrix

PIN = {
    "member-task": "5bddc4ea0120f551cce9831a689d9c9edda9c8a608ca5e4fbe7a9c82cb533622",
    "members": "76c6ae28b6ce807c311664e7b4c53e88760deb743007c5190cfc97ca756a5e6c",
    "port-task": "23e3b43ab1a2dc0fdb0fbf85329f976344ee2f1bdb6ee33eeb2ca1516e84ee6c",
    "ports": "d02869ea1837f2982296e6a33407fd00e63ce2728402cd3c801c0343078431fb",
    "topology": "fa6a54beb904b5d201151fa10c674d48c99a5722502ec0af3b814565121e8328",
    "version": "18cd64dd2130299f3d07dee6da11f462803a424fc0867c0e34e400dbc950426e",
}
FAMILY = "200121881"
ROOT = Path(__file__).resolve().parents[1]
VERSION_FILES = ["", "_ex", "_qfx5100", "_srx_cluster", "_vmhost"]


def load(folder):
    pages = {}
    for name, sha in PIN.items():
        raw = (folder / (name + ".html")).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == sha, name
        reader = Preformatted()
        reader.feed(raw.decode("utf8"))
        reader.close()
        pages[name] = reader.sections
    return pages


def extract(pages, name, index, key):
    text = pages[name][index]
    line, body = text.split("\n", 1)
    reported = " ".join(line.partition(">")[2].split())
    assert reported == command_for(vc.PROFILE, key), (name, index, reported)
    return body.strip().encode("utf8") + b"\n"


def matrix(folder):
    parser = Matrix()
    parser.feed((folder / (FAMILY + ".html")).read_text(encoding="utf8"))
    parser.close()
    assert len(parser.rows) == 192
    for key, expected in (
        (vc.MEMBERS, [159]),
        (vc.PORTS, [175]),
        (vc.TOPOLOGY, [160]),
        (vc.VERSIONS, [20, 55, 73, 131]),
    ):
        literal = command_for(vc.PROFILE, key)
        rows = [
            i
            for i, (name, kinds) in enumerate(parser.rows, 1)
            if name == literal and "CLI" in kinds
        ]
        assert rows == expected
        print(key, "matrix rows", rows)
    assert parser.rows[160][0] != vc.COMMANDS[vc.PORTS]


def entries(key, body):
    rows = parse(vc.PROFILE, key, body)
    assert rows and all(tuple(r) == columns(vc.PROFILE, key) for r in rows)
    for other in (k for k in vc.COMMANDS if k != key):
        try:
            parse(vc.PROFILE, other, body)
        except ValueError:
            pass
        else:
            raise AssertionError((key, other))
    return rows


def members(pages):
    checks = [
        ("members", i, n, links)
        for i, n, links in (
            (1, 4, 8),
            (3, 9, 18),
            (4, 4, 8),
            (5, 4, 15),
            (7, 3, 6),
            (8, 5, 14),
        )
    ]
    checks.append(("member-task", 0, 3, 6))
    total = refs = 0
    for name, i, n, links in checks:
        body = extract(pages, name, i, vc.MEMBERS)
        rows = entries(vc.MEMBERS, body)
        assert len(rows) == n
        assert sum(len(x["interface"]) for x in rows) == links
        total += n
        refs += links
        expected = []
        continued = []
        for line in body.decode().splitlines():
            words = line.split()
            if words and words[0].isdigit():
                if len(words) == 2:
                    continued.append((words[0], words[1]))
                else:
                    continued = [(words[-2], words[-1])]
                    expected.append(
                        (
                            words[0],
                            words[2].rstrip(")"),
                            words[3:8],
                            words[8:-2],
                            continued,
                        )
                    )
        for row, (mid, slot, fields, flags, pairs) in zip(rows, expected, strict=True):
            assert row["member_id"] == mid and row["fpc"] == slot
            assert [
                row[k] for k in ("status", "serial_no", "model", "priority", "role")
            ] == fields
            assert [v for v in (row["mixed_mode"], row["route_mode"]) if v] == flags
            assert pairs == list(zip(row["neighbor_id"], row["interface"], strict=True))
            assert (row["chassis_id"] or row["fabric_id"]) in body.decode()
    broken = extract(pages, "members", 6, vc.MEMBERS)
    assert b" Prsn " in broken
    try:
        parse(vc.PROFILE, vc.MEMBERS, broken)
    except ValueError as exc:
        assert str(exc) == "unrecognized_output"
    else:
        raise AssertionError("truncated status accepted")
    print(
        total,
        "member rows,",
        refs,
        "reported assignments. One separate inconsistent display refused.",
    )


def ports(pages):
    for name, i, n, up in (("ports", 3, 14, 14), ("port-task", 0, 24, 20)):
        body = extract(pages, name, i, vc.PORTS)
        rows = entries(vc.PORTS, body)
        assert len(rows) == n and sum(r["status"] == "Up" for r in rows) == up
        data = []
        for line in body.decode().splitlines():
            if line.startswith("fpc"):
                assert line.rstrip().endswith(":") and line.rstrip()[3:-1].isdigit()
                owner = line.rstrip()[3:-1]
            elif line.strip().startswith("vcp-") or line.strip()[:1].isdigit():
                data.append((owner, line.split()))
        for (owner, tokens), row in zip(data, rows, strict=True):
            assert row["fpc"] == owner
            assert [value for k, value in row.items() if k != "fpc" and value] == tokens
        print(name, n, "ports,", up, "up reports.", n - up, "non-up reports.")


def topology(pages):
    for i, n, links in ((1, 16, 40), (2, 49, 168)):
        body = extract(pages, "topology", i, vc.TOPOLOGY)
        rows = entries(vc.TOPOLOGY, body)
        assert len(rows) == n
        expanded = []
        for row in rows:
            head = [row[k] for k in ("member", "device", "status", "system_id")]
            for index, edge in enumerate(
                zip(
                    row["neighbor_member"],
                    row["neighbor_device"],
                    row["interface"],
                    strict=True,
                )
            ):
                expanded.append((row["observer"], [*([] if index else head), *edge]))
        assert len(expanded) == links
        expected = []
        for line in body.decode().splitlines():
            if re.match(r"^(member|fpc)\d+:$", line):
                section = line[:-1]
            elif line.strip()[:1].isdigit():
                expected.append((section, line.split()))
        assert expanded == expected
        print(
            n,
            "device rows under",
            len({r["observer"] for r in rows}),
            "observers,",
            links,
            "neighbor reports.",
        )


def versions(repo, pages):
    def git(path):
        return subprocess.check_output(
            [
                "git",
                "--no-lazy-fetch",
                "-C",
                str(repo),
                "cat-file",
                "blob",
                COMMIT + ":" + path,
            ]
        )

    assert pages["version"][0].startswith(vc.COMMANDS[vc.VERSIONS])
    stem = "tests/juniper_junos/show_version/juniper_junos_show_version"
    examples = []
    for suffix, n in zip(VERSION_FILES, (1, 2, 1, 2, 0), strict=True):
        raw = git(stem + suffix + ".raw")
        expected = yaml.safe_load(git(stem + suffix + ".yml"))["parsed_sample"]
        if not n:
            try:
                parse(vc.PROFILE, vc.VERSIONS, raw)
            except ValueError:
                pass
            else:
                raise AssertionError("unsupported release accepted")
            continue
        values = entries(vc.VERSIONS, raw)
        assert len(values) == n
        sections = []
        for line in raw.decode().splitlines():
            if re.fullmatch(r"(?:fpc|node)[0-9]+:", line):
                sections.append({"section": line[:-1]})
            if line.startswith("Hostname: "):
                sections[-1]["hostname"] = line.split()[1]
            if line.startswith("Model: "):
                sections[-1]["model"] = line.split()[1]
            if line.startswith("Junos: "):
                sections[-1]["junos_version"] = line.split()[1]
            if line.startswith("JUNOS EX  Software Suite ["):
                sections[-1]["junos_version"] = line.split("[", 1)[1].rstrip("]")
        assert sections == values and len(expected) == 1
        for field in ("hostname", "model", "junos_version"):
            assert expected[0][field] == values[-1][field]
        if n == 2:
            try:
                parse(vc.PROFILE, "version", raw)
            except ValueError:
                pass
            else:
                raise AssertionError("original refusal lost")
            examples.append(raw)
        print(
            suffix or "base", n, "numbered sections. Original YAML rows", len(expected)
        )
    return examples


def loopback(pages, repeated):
    # Separate sessions because the published examples describe unrelated equipment.
    cases = [
        (vc.MEMBERS, extract(pages, "member-task", 0, vc.MEMBERS)),
        (vc.PORTS, extract(pages, "port-task", 0, vc.PORTS)),
        (vc.TOPOLOGY, extract(pages, "topology", 1, vc.TOPOLOGY)),
        *((vc.VERSIONS, body) for body in repeated),
    ]
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        total = 0
        for i, (key, body) in enumerate(cases):
            (device,) = inventory(
                {
                    "devices": [
                        {
                            "platform": vc.PROFILE,
                            "host": "192.0.2.1",
                            "name": "observed",
                            "datasets": [key],
                        }
                    ]
                }
            )
            with LocalShell({vc.COMMANDS[key]: body}) as peer:
                pins = base / (str(i) + ".pins")
                peer.write_pins(pins)
                d = replace(device, host=LOCAL, port=peer.port)
                folder = base / str(i)
                snapshot = run([d], SSH(peer.username, peer.password, pins, 10), folder)
                assert peer.commands == [vc.COMMANDS[key]]
            assert snapshot == verify(folder)
            (result,) = snapshot["devices"][0]["results"]
            assert result["status"] == "ok" and result["rows"] == parse(
                vc.PROFILE, key, body
            ), result.get("error")
            total += len(result["rows"])
        assert total == 47
        print(
            "Five isolated SSH simulations reproduced",
            total,
            "parsed rows in the corresponding device tables.",
        )


def audit(official, ntc, directory, wire=False):
    pages = load(official)
    matrix(directory)
    members(pages)
    ports(pages)
    topology(pages)
    repeated = versions(ntc, pages)
    if wire:
        loopback(pages, repeated)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions to run this verifier")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("official", type=Path)
    p.add_argument("ntc", type=Path)
    p.add_argument("matrix", type=Path)
    p.add_argument("--wire", action="store_true")
    opts = p.parse_args()
    audit(opts.official, opts.ntc, opts.matrix, opts.wire)
