"""Check version identity gates using the pinned NTC repository on loopback only."""

import sys
import tempfile
from collections import Counter
from dataclasses import replace
from pathlib import Path

import yaml

from relaymap import seed_history as seeds
from relaymap.catalog import COMMANDS, parse
from relaymap.engine import SSH, run, verify
from relaymap.facts import VERSION_FIELDS
from relaymap.inventory import VERSION_PROFILES, Device
from tests.test_profiles import REFUSED, _objects
from tests.test_seed_wire import TwoSessions
from tests.test_transport import LOCAL
from tests.verify_profile_branches import BRANCHES

ELIGIBLE = {
    "cisco_ios": 5,
    "cisco_nxos": 8,
    "arista_eos": 3,
    "juniper_junos": 1,
    "cisco_asa": 3,
}


def check(repo):
    confirmed, missing, refused = Counter(), Counter(), Counter()
    examples = {}
    for (profile, key), path, body, expected in _objects(repo):
        if profile not in VERSION_PROFILES:
            continue
        if Path(path).name in REFUSED:
            if key == "version":
                try:
                    parse(profile, key, body)
                except ValueError:
                    refused[profile] += 1
                else:
                    raise AssertionError("unexpected version acceptance")
            continue
        after = BRANCHES[profile][0]
        if key not in {"version", after}:
            continue
        native = yaml.safe_load(expected)["parsed_sample"]
        rows = parse(profile, key, body)
        assert rows == native
        if key == "version":
            serial = seeds._single_serial(profile, rows)
            if not serial:
                missing[profile] += 1
                continue
            # Check the version template's actual key on the independent YAML.
            supplied = native[0][VERSION_FIELDS[profile][3]]
            assert supplied == serial or supplied == [serial]
            assert seeds.version_error(profile, body, rows, {"serial": serial}) is None
            assert (
                seeds.version_error(profile, body, rows, {"serial": serial + "!"})
                == "history_serial_changed"
            )
            confirmed[profile] += 1
        examples.setdefault((profile, key), (body, native))
    assert confirmed == ELIGIBLE and set(confirmed) == set(seeds.SUPPORTED)
    assert refused == {"juniper_junos": 3}
    print(
        "Single-serial matches and changed-serial refusals",
        dict(sorted(confirmed.items())),
    )
    print(
        "Unsupported or incomplete single-serial evidence",
        dict(sorted(missing.items())),
    )
    print("Original parser refusals", dict(refused))
    with tempfile.TemporaryDirectory() as tmp:
        parent = Path(tmp)
        for profile in seeds.SUPPORTED:
            keys = ("version", BRANCHES[profile][0])
            replies = {COMMANDS[profile][k]: examples[profile, k][0] for k in keys}
            with TwoSessions(replies) as server:
                pins = parent / (profile + ".pins")
                server.write_pins(pins)
                earlier, later = parent / profile, parent / (profile + "-again")
                device = Device("checked", LOCAL, profile, keys, server.port)

                def connection(server=server, pins=pins):
                    return SSH(server.username, server.password, pins, 9)

                prior = run([device], connection(), earlier)
                assert prior["devices"][0]["status"] == "complete"
                fleet = [
                    Device("initial", "127.0.0.2", "cisco_ios", ("version",)),
                    replace(device, seed=False),
                ]
                choice = seeds.choose(
                    earlier, seeds.inspect(fleet, earlier, days=7), ["checked"]
                )
                result = run(fleet, connection(), later, seed_choice=choice)
                assert (
                    result == verify(later)
                    and seeds.evidence(result, earlier)["confirmed"] == 1
                )
                assert (
                    server.commands == list(replies) * 2 and len(server.commands) == 4
                )
                assert not result["devices"][0]["session"]["attempted"]
                for key, table in zip(
                    keys, result["devices"][1]["results"], strict=True
                ):
                    assert table["rows"] == examples[profile, key][1]
                print(
                    profile,
                    "first and second session, exact selected commands and YAML rows.",
                    flush=True,
                )


if __name__ == "__main__":
    check(sys.argv[1])
