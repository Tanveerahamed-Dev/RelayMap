"""Two loopback recordings for the SSH timing checks. Never contacts an external endpoint."""

import sys
import tempfile
import threading
import time
from pathlib import Path

from relaymap.catalog import COMMANDS
from relaymap.engine import SSH, run, verify
from relaymap.inventory import Device
from relaymap.ssh_response import limits, report
from relaymap.workspace import build_workspace
from tests.test_transport import LOCAL, PROMPT, LocalShell

SOURCE = (
    Path(__file__).resolve().parents[1] / "examples" / "lab" / "before" / "floor-01"
)
PROFILE = "cisco_ios"
KEYS = ("version", "arp", "interfaces", "lldp")
VERSION = COMMANDS[PROFILE]["version"]
ORIGINAL = (SOURCE / "version.txt").read_bytes()
HEAD, REST = ORIGINAL.split(b"\n", 1)
SPLIT = HEAD + b"\n" + PROMPT + b"\r\n" + REST


def pause_inside(channel):
    channel.sendall(HEAD + b"\n" + PROMPT)
    time.sleep(0.260)
    channel.sendall(b"\r\n" + REST + PROMPT)


def sample(output, kind):
    halt = threading.Event()

    def finish(channel):
        if kind == "idle":
            channel.sendall(b"synthetic incomplete output\r\n")
            halt.wait(3)
        elif kind == "deadline":
            while not halt.is_set():
                channel.sendall(b"x" * 12)
                halt.wait(0.050)
        else:
            raise AssertionError("unknown trial")

    controls = limits(6, seconds=2, quiet=500, idle=850)
    replies = {
        VERSION: pause_inside,
        COMMANDS[PROFILE]["arp"]: (SOURCE / "arp.txt").read_bytes(),
        COMMANDS[PROFILE]["interfaces"]: finish,
    }
    with tempfile.TemporaryDirectory() as temp, LocalShell(replies) as server:
        pins = Path(temp) / "pins"
        server.write_pins(pins)
        device = Device("loopback", LOCAL, PROFILE, KEYS, server.port)
        try:
            result = run(
                [device],
                SSH(server.username, server.password, pins, 6, ssh_policy=controls),
                output,
            )
        finally:
            halt.set()
        assert list(replies) == server.commands and server.auth_attempts == ["password"]
    assert verify(output) == result
    assert (output / "raw/0-version.bin").read_bytes() == SPLIT
    assert {p.name for p in (output / "raw").iterdir()} == {
        "0-version.bin",
        "0-arp.bin",
    }
    readings = report(result)
    assert readings["measured"] == 3 and readings["resumed_after_prompt"] == 1
    assert readings["not_sent"] == 1 and readings["unavailable"] == 2
    assert readings["commands"][2]["error"] == (
        "ssh_idle_timeout" if kind == "idle" else "timeout"
    )
    print(
        kind,
        "preserved",
        len(SPLIT),
        "body bytes, one continuation, two complete replies and one withheld request.",
    )
    return result


if __name__ == "__main__":
    root = Path(sys.argv[1])
    root.mkdir(exist_ok=False)
    for kind in ("idle", "deadline"):
        sample(root / kind, kind)
    build_workspace(root / "deadline", root / "comparison", before=root / "idle")
