"""Check the RouterOS contract against the exact pinned upstream index and examples."""

import re
import shlex
import subprocess
import sys
import tempfile
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch

import yaml
from textfsm import clitable

from relaymap.catalog import parse, template_files
from relaymap.engine import SSH, run, verify
from relaymap.inventory import Device
from relaymap.routeros_tables import COMMANDS, PROFILE
from tests.test_catalog import COMMIT
from tests.test_profiles import _objects
from tests.test_transport import LOCAL, LocalShell

OMISSION = "mikrotik_routeros_interface_print_detail_01.raw"


def numbered_interface(raw, expected):
    """Audit the absent row from the original line using independent tokenization."""
    numbered = [
        line for line in raw.decode().splitlines() if re.match(r"^\s*\d+\s", line)
    ]
    assert [int(line.split()[0]) for line in numbered] == list(range(27))
    assert [int(row["id"]) for row in expected] == [n for n in range(27) if n != 18]
    cells = shlex.split(numbered[18])
    assert cells[:2] == ["18", "R"]
    fields = {}
    previous = None
    for word in cells[2:]:
        key, sep, value = word.partition("=")
        if sep:
            assert key not in fields
            fields[key] = value
            previous = key
        else:
            assert previous in ("last-link-down-time", "last-link-up-time")
            fields[previous] += " " + word
    assert set(fields) == {
        "name",
        "type",
        "mtu",
        "actual-mtu",
        "ifname",
        "ifindex",
        "id",
        "last-link-down-time",
        "last-link-up-time",
        "link-downs",
    }
    assert fields["type"] == "pppoe-out" and fields["id"] != cells[0]
    # In this NTC table, ID is the displayed row number. The device's
    # lowercase id= attribute is a separate, unprojected value.
    extra = {k: [] if k == "description" else "" for k in expected[0]}
    extra.update(id=cells[0], status=cells[1])
    for key in (
        "name",
        "type",
        "mtu",
        "actual-mtu",
        "last-link-down-time",
        "last-link-up-time",
        "link-downs",
    ):
        target = key.replace("-", "_")
        assert target in extra
        extra[target] = fields[key]
    assert not extra["mac_address"] and not extra["l2mtu"]
    return [*expected[:18], extra, *expected[18:]]


def audit(repo):
    index = subprocess.check_output(
        [
            "git",
            "--no-lazy-fetch",
            "-C",
            str(repo),
            "show",
            COMMIT + ":ntc_templates/templates/index",
        ]
    )
    lib = files("ntc_templates") / "templates"
    assert (lib / "index").read_bytes() == index
    documented = (Path(__file__).resolve().parents[1] / "docs/profiles.md").read_text(
        encoding="utf8"
    )
    rules = clitable.CliTable("index", str(lib))
    for key, cmd in COMMANDS.items():
        (template,) = template_files(PROFILE, key)
        matches = [
            (no, line)
            for no, line in enumerate(index.decode().splitlines(), 1)
            if line.startswith(template + ",")
        ]
        ((no, line),) = matches
        assert f"index#L{no})" in documented and f"`{cmd}`" in documented
        assert line.split(",")[-1].strip().replace("[[", "").replace("]]", "") == cmd
        position = rules.index.GetRowMatch({"Platform": PROFILE, "Command": cmd})
        assert rules.index.index[position]["Template"] == template
    print(
        len(COMMANDS),
        "exact index forms, selected templates and original pinned source lines verified.",
    )
    original = restored = total = wrong = 0
    selected = {}
    for (platform, key), path, raw, expected in _objects(repo):
        if platform != PROFILE:
            continue
        native = yaml.safe_load(expected)["parsed_sample"]
        if Path(path).name == OMISSION:
            native = numbered_interface(raw, native)
            restored += 1
            broken = raw.replace(b'type="pppoe-out"', b'type="unrecognized"')
            assert broken != raw
            try:
                parse(PROFILE, key, broken)
            except ValueError as failure:
                assert str(failure) == "incomplete_output"
            else:
                raise AssertionError("unexplained missing row accepted")
        else:
            original += 1
        actual = parse(PROFILE, key, raw)
        assert actual == native, path
        total += len(actual)
        for other in COMMANDS.keys() - {key}:
            try:
                parse(PROFILE, other, raw)
            except ValueError:
                wrong += 1
            else:
                raise AssertionError((path, other))
        if key not in selected or Path(path).name == OMISSION:
            selected[key] = raw, native
    assert (original, restored, total, wrong) == (32, 1, 131, 462)
    print(
        original,
        "exact YAML matches, one independently restored interface display,",
        total,
        "rows and",
        wrong,
        "wrong selections rejected.",
    )
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        replies = {cmd: selected[k][0] for k, cmd in COMMANDS.items()}
        with (
            patch("tests.test_transport.PROMPT", b"[operator@simulation] > "),
            LocalShell(replies) as server,
        ):
            server.write_pins(root / "pins")
            d = Device("simulation", LOCAL, PROFILE, tuple(COMMANDS), server.port)
            snap = run(
                [d],
                SSH(server.username, server.password, root / "pins", 9),
                root / "capture",
            )
            assert server.commands == list(replies) and server.auth_attempts == [
                "password"
            ]
        assert verify(root / "capture") == snap
        rows = 0
        for result in snap["devices"][0]["results"]:
            assert result["status"] == "ok"
            assert result["rows"] == selected[result["dataset"]][1]
            rows += len(result["rows"])
        print(
            len(replies),
            "requests through one pinned loopback SSH session,",
            rows,
            "rows including the complete 27-entry interface display.",
        )


if __name__ == "__main__":
    audit(sys.argv[1])
