"""Verify public switching captures and the five-device demo over loopback SSH."""

import sys
import tempfile
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path

import yaml

from relaymap.catalog import parse
from relaymap.engine import SSH, run, verify
from relaymap.switch_tables import COMMANDS, tree_headers
from relaymap.switching import Switching
from tests.test_profiles import _objects
from tests.test_switching import ACCESS, CORE, FLEET, IOS, RELAY, raw
from tests.test_transport import LOCAL, LocalShell


def pinned(repo):
    samples = native_rows = sections = 0
    for (platform, key), path, body, expected in _objects(repo):
        if (platform, key) == (IOS, "stp"):
            rows = parse(platform, key, body)
            assert rows == yaml.safe_load(expected)["parsed_sample"], path
            headers = tree_headers(body, rows)
            assert headers["state"] == "matched", path
            assert {i["vlan"] for i in headers["observed"]} == {
                row["vlan_id"] for row in rows
            }
            sections += len(headers["observed"])
            continue
        if key not in COMMANDS.get(platform, {}):
            continue
        rows = parse(platform, key, body)
        assert rows == yaml.safe_load(expected)["parsed_sample"], path
        samples += 1
        native_rows += len(rows)
    assert (samples, native_rows, sections) == (11, 140, 3)
    print(
        f"{samples} extra command examples, {native_rows} native rows and {sections} independently checked STP sections.",
        flush=True,
    )


def full_demo(root):
    servers = {}
    pins = []
    for device in FLEET:
        replies = {
            command: raw(device.name, key) for key, command in device.commands.items()
        }
        server = LocalShell(replies)
        server.write_pins(root / device.name)
        pins.append((root / device.name).read_bytes())
        servers[device.name] = server
    (root / "pins").write_bytes(b"".join(pins))
    with ExitStack() as active:

        class Simulator(SSH):
            def session(self, device, limit):
                # Preserve the example inventory so received management addresses
                # can match it. Only the ephemeral loopback port is ever contacted.
                server = active.enter_context(servers[device.name])
                return super().session(
                    replace(device, host=LOCAL, port=server.port), limit
                )

        client = Simulator(LocalShell.username, LocalShell.password, root / "pins", 8)
        captured = run(FLEET, client, root / "simulated", workers=1)
    snapshot = verify(root / "simulated")
    assert captured == snapshot
    assert [d["depth"] for d in snapshot["devices"]] == [0, 1, 1, 2, 2]
    for entry, record in zip(FLEET, snapshot["devices"], strict=True):
        server = servers[entry.name]
        assert server.commands == list(entry.commands.values())
        assert server.auth_attempts == ["password"]
        for result in record["results"]:
            assert result["status"] == "ok", (entry.name, result["error"])
            assert result["rows"] == parse(
                entry.platform, result["dataset"], raw(entry.name, result["dataset"])
            )
    model = Switching(snapshot)
    assert model.view(10, CORE, ACCESS)["path"]["devices"] == [CORE, RELAY, ACCESS]
    assert model.view(20, CORE, ACCESS)["path"]["devices"] == [CORE, ACCESS]
    assert sum(len(s.commands) for s in servers.values()) == 27
    assert sum(r["count"] for r in model.coverage) == 66
    print(
        "Five SSH simulators, three discovery rounds, 27 ordered requests, 66 rows and two distinct chains."
    )


if __name__ == "__main__":
    pinned(sys.argv[1])
    with tempfile.TemporaryDirectory() as folder:
        full_demo(Path(folder))
