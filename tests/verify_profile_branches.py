"""Qualify all candidate follow-ups on loopback using pinned public records."""

import sys
import tempfile
from pathlib import Path

import yaml

from relaymap.catalog import COMMANDS, parse
from relaymap.engine import SSH, run, verify
from relaymap.identification import VERSION_PROFILES
from relaymap.inventory import inventory, version_command
from tests.test_profiles import REFUSED, _objects
from tests.test_transport import LocalShell

BRANCHES = {
    "cisco_ios": ["arp", "mac"],
    "cisco_nxos": ["lldp", "ports"],
    "arista_eos": ["hostname", "inventory"],
    "juniper_junos": ["interfaces", "inventory"],
    "cisco_xr": ["inventory", "vrfs"],
    "cisco_asa": ["inventory", "arp"],
    "cisco_s300": ["system", "lldp"],
    "brocade_fastiron": ["interfaces", "lldp"],
}


def examples(repo):
    result = {}
    for (platform, key), path, data, expected in _objects(repo):
        if platform not in BRANCHES or key not in ("version", *BRANCHES[platform]):
            continue
        if (platform, key) in result or Path(path).name in REFUSED:
            continue
        rows = yaml.safe_load(expected)["parsed_sample"]
        assert parse(platform, key, data) == rows
        result[platform, key] = (data, rows)
    return result


def main(repo):
    chosen = examples(repo)
    assert set(BRANCHES) == set(VERSION_PROFILES)
    sent = matched = 0
    with tempfile.TemporaryDirectory() as root:
        base = Path(root)
        for platform, datasets in BRANCHES.items():
            replies = {
                COMMANDS[platform][name]: chosen[platform, name][0]
                for name in ("version", *datasets)
            }
            with LocalShell(replies) as server:
                server.write_pins(base / "pins")
                plan = inventory(
                    {
                        "devices": [
                            {
                                "name": "reviewed",
                                "platform": "auto",
                                "host": "127.0.0.1",
                                "port": server.port,
                                "branches": BRANCHES,
                            }
                        ]
                    }
                )
                source = SSH(server.username, server.password, base / "pins", 8)
                result = run(plan, source, base / platform)
                assert server.commands == [
                    version_command(),
                    *[COMMANDS[platform][key] for key in datasets],
                ]
                assert server.auth_attempts == ["password"]
            assert verify(base / platform) == result
            (record,) = result["devices"]
            assert record["platform"] == platform and record["status"] == "complete"
            assert record["datasets"] == ["version", *datasets]
            for row in record["results"]:
                assert row["rows"] == chosen[platform, row["dataset"]][1]
                matched += len(row["rows"])
                sent += 1
            assert record["results"][0]["identification"]["matched_profile"] == platform
            print(
                f"{platform}: one reviewed branch, {len(record['results'])} commands.",
                flush=True,
            )
    print(
        f"8 independent loopback SSH logins, {sent} commands and {matched} matching rows."
    )


if __name__ == "__main__":
    main(sys.argv[1])
