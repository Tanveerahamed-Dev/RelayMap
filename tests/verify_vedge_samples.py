"""Check pinned NTC fixtures and the Cisco CLI reference examples offline.

See docs/vedge.md for the input files. No HTML is executed. Text fingerprints
ignore whitespace between cells and blank lines, not the cell values or order.
"""

import hashlib
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import yaml
from textfsm import clitable

from relaymap.catalog import parse, template_files
from relaymap.engine import SSH, run, verify
from relaymap.inventory import Device
from relaymap.vedge_tables import COMMANDS, PROFILE
from tests.test_profiles import _objects
from tests.test_transport import LOCAL, LocalShell

EXAMPLES = {
    "interfaces": "baa57c63293f73b5b600c211675d22cbd7198bc73d2e628782cae83e1ae07508",
    "arp": "bd0b70df118d6e10123f4bb503c5b9e2a323dd5c6fef8821c0e0e9993b890208",
    "control_connections": "32d1f3f783e510f6fed20d23d7753fca90a17da3e7bf9ed6647898e8b2c45a09",
    "omp_peers": "a0e6e7d82b087182d533a16558c036586aaea58629342e46fc2e47caf9ef4129",
    "partial_control": "7aa9c03af2f57801d79429ad95877d240b58200e8323669d4c0b5a8ebb35feb8",
}
# Independent record order from the printed headers in Cisco's operational
# command reference. In particular there is no overlay ID in this peer table.
FIELDS = {
    "arp": ["vpn", "name", "ip_address", "mac_address", "state", "idle_timer", "uptime"],
    "interfaces": ["vpn", "interface", "af_type", "ip_address", "admin_status", "oper_status", "encap_type", "port_type", "mtu", "mac_address", "speed", "duplex", "mss_adjust", "uptime", "rx_packets", "tx_packets"],
    "omp_peers": ["peer", "type", "domain_id", "site_id", "state", "uptime", "routes_received", "routes_installed", "routes_sent"],
    "control_connections": [
        "type",
        "protocol",
        "system_ip",
        "site_id",
        "domain_id",
        "private_ip",
        "private_port",
        "public_ip",
        "public_port",
        "LOCAL COLOR",
        "PROXY",
        "state",
        "uptime",
        "CONTROLLER GROUP ID",
    ],
}


def fingerprint(body):
    return hashlib.sha256(
        b"\n".join(
            b" ".join(line.split()) for line in body.splitlines() if line.strip()
        )
    ).hexdigest()


def check_catalog(repo):
    from importlib.resources import files

    index = clitable.CliTable("index", str(files("ntc_templates") / "templates")).index
    for key, literal in COMMANDS.items():
        labels = {"Command": literal, "Platform": PROFILE}
        match = index.GetRowMatch(labels)
        assert match and all(
            index.compiled[match][k].fullmatch(v) for k, v in labels.items()
        )
        assert list(template_files(PROFILE, key)) == [index.index[match]["Template"]]
    count = records = 0
    for (p, key), path, raw, expected in _objects(repo):
        if p != PROFILE:
            continue
        rows = yaml.safe_load(expected)["parsed_sample"]
        assert parse(p, key, raw) == rows, path
        count += 1
        records += len(rows)
    assert (count, records) == (5, 44)
    print(
        "Four exact NTC index entries and 44 matching records in five complete examples.",
        flush=True,
    )


def check_reference(source):
    examples = {}
    expected = {}
    for key, digest in EXAMPLES.items():
        body = (source / (key + ".txt")).read_bytes()
        assert fingerprint(body) == digest, f"Review changed Cisco example {key}"
        if key == "partial_control":
            try:
                parse(PROFILE, "control_connections", body)
            except ValueError:
                pass
            else:
                raise AssertionError("incomplete control display accepted")
            continue
        lines = body.decode().splitlines()
        divider = next(
            i for i, line in enumerate(lines) if line.strip().startswith("----")
        )
        records = []
        for line in lines[divider + 1 :]:
            if not line.strip():
                continue
            values = line.split()
            if key == "omp_peers":
                values = [*values[:-1], *values[-1].split("/")]
            records.append(dict(zip(FIELDS[key], values, strict=True)))
        assert parse(PROFILE, key, body) == records
        examples[COMMANDS[key]] = body
        expected[key] = records
    assert {k: len(v) for k, v in expected.items()} == {
        "interfaces": 10,
        "arp": 5,
        "control_connections": 5,
        "omp_peers": 2,
    }
    print(
        "22 Cisco reference rows match every printed cell. One incomplete controller display refused.",
        flush=True,
    )
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch("tests.test_transport.PROMPT", b"vEdge# "),
        LocalShell(examples) as server,
    ):
        folder = Path(tmp)
        server.write_pins(folder / "pins")
        plan = Device("example", LOCAL, PROFILE, tuple(COMMANDS), server.port)
        result = run(
            [plan],
            SSH(server.username, server.password, folder / "pins", 8),
            folder / "capture",
        )
        assert result == verify(folder / "capture")
        assert server.commands == list(COMMANDS.values())
        assert server.auth_attempts == ["password"]
        for r in result["devices"][0]["results"]:
            assert r["status"] == "ok" and r["rows"] == expected[r["dataset"]]
    print(
        "Loopback SSH used exactly four reviewed requests and reproduced the 22 reference rows."
    )


if __name__ == "__main__":
    check_catalog(sys.argv[1])
    check_reference(Path(sys.argv[2]))
