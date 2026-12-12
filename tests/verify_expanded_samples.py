"""Independent offline replay of all additional full inputs at the pinned NTC commit.

Each example occupies its own synthetic inventory position. Cross-device
observations in that combined run have no real network interpretation.
"""

import argparse
import socket
import tempfile
from pathlib import Path
from unittest.mock import patch

import yaml

from relaymap.checks import assurance
from relaymap.discovery import Eligibility
from relaymap.endpoint import locate
from relaymap.engine import Files, run, verify
from relaymap.expanded import COMMANDS
from relaymap.facts import inventory_facts
from relaymap.inventory import Device
from relaymap.report import workspace
from relaymap.topology import circuits
from relaymap.wireless import wireless_facts
from tests.test_profiles import CONTINUATIONS, REFUSED, _objects, complete_s300


def validate(repository):
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp)
        data = []
        for (p, key), path, raw, expected in _objects(repository):
            if p not in COMMANDS or key not in COMMANDS[p]:
                continue
            i = len(data) + 1
            name = f"d{i:03}"
            (base / name).mkdir()
            (base / name / (key + ".txt")).write_bytes(raw)
            rows = yaml.load(
                expected,
                Loader=yaml.CSafeLoader
                if hasattr(yaml, "CSafeLoader")
                else yaml.SafeLoader,
            )["parsed_sample"]
            if Path(path).name in CONTINUATIONS:
                rows = complete_s300(Path(path).name, raw, rows)
            data.append((Device(name, f"192.0.2.{i}", p, (key,)), rows, path))
        assert len(data) == 148
        with patch.object(socket, "socket", side_effect=AssertionError("offline")):
            fleet = [dev for dev, _, _ in data]
            snap = run(fleet, Files(base), base / "snap", workers=5)
            verified = verify(base / "snap")
            assert snap == verified
            failed = total = 0
            for d, (dev, rows, path) in zip(snap["devices"], data, strict=True):
                assert d["name"] == dev.name
                (record,) = d["results"]
                name = Path(path).name
                if name in REFUSED:
                    assert record["error"] == REFUSED[name] and not record["rows"], name
                    failed += 1
                else:
                    assert record["status"] == "ok" and record["rows"] == rows, (
                        record["error"],
                        name,
                    )
                    total += len(rows)
                list(Eligibility(fleet).decisions(d))
            assert failed == 3 and total == 1007
            print(
                "Verified",
                len(snap["devices"]),
                "fixtures,",
                total,
                "matching records,",
                failed,
                "refusals.",
            )
            print(
                "assurance",
                len(assurance(snap)["review"]),
                "neighbors",
                len(circuits(snap["links"])),
            )
            print(
                "inventory",
                {
                    k: len(v)
                    for k, v in inventory_facts(snap).items()
                    if isinstance(v, list)
                },
            )
            print(
                "wireless",
                {
                    k: len(v)
                    for k, v in wireless_facts(snap).items()
                    if isinstance(v, list)
                },
            )
            print("endpoint", locate(snap, "192.0.2.220")["status"])
            print(
                "verified self-comparison HTML bytes",
                len(workspace(snap, snap).encode()),
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("repository", type=Path)
    validate(parser.parse_args().repository)
