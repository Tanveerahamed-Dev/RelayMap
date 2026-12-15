"""Reproduce the two IOS version header captures from pinned public source."""

import argparse
import ast
import hashlib
import re
import subprocess
from pathlib import Path

from relaymap import catalog
from relaymap import recorded_version as reader
from tests.test_recorded_version import IOS, REASON, SAMPLE, extended, packet

GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
NTC = "e60dae39a28d148253e751176bd3ff15e35bfd56"
ROOT = Path("src/genie/libs/parser")
FILES = {
    "ios": "8666744f75669dd37b010b558f61863c6273353fb74ac17e9d2cdca9aa6d0753",
    "iosxe": "9a5d33b69503bc275c64614704d97e2b03135328ff59f1fde260686ae1e8d7b9",
}
TEMPLATE = "ntc_templates/templates/cisco_ios_show_version.textfsm"
EXAMPLES = "tests/cisco_ios/show_version"


def authority(genie):
    """Read the named regular expression without importing external code."""
    classes = {}
    for family, expected in FILES.items():
        with (genie / ROOT / family / "show_platform.py").open("rb") as stream:
            body = stream.read(1_000_001)
        if len(body) > 1_000_000 or hashlib.sha256(body).hexdigest() != expected:
            raise ValueError("unverified Genie source")
        doc = ast.parse(body)
        (classes[family],) = [
            n
            for n in doc.body
            if isinstance(n, ast.ClassDef) and n.name == "ShowVersion"
        ]
    assert classes["ios"].bases[0].id == "ShowVersion_iosxe"
    (command,) = [
        ast.literal_eval(n.value)
        for n in classes["iosxe"].body
        if isinstance(n, ast.Assign) and n.targets[0].id == "cli_command"
    ]
    assert command == catalog.COMMANDS[IOS]["version"]
    (cli,) = [
        n
        for n in classes["iosxe"].body
        if isinstance(n, ast.FunctionDef) and n.name == "cli"
    ]
    (pattern,) = [
        n.value
        for n in cli.body
        if isinstance(n, ast.Assign)
        and isinstance(n.targets[0], ast.Name)
        and n.targets[0].id == "p3"
    ]
    assert isinstance(pattern, ast.Call) and ast.unparse(pattern.func) == "re.compile"
    target = re.compile(ast.literal_eval(pattern.args[0]))
    assert {"image_id", "version"} <= set(target.groupindex)
    return target


def check(genie, ntc):
    def git(*args):
        return subprocess.check_output(
            ["git", "--no-lazy-fetch", "-C", str(ntc), *args]
        )

    def blob(path):
        return git("cat-file", "blob", NTC + ":" + path)

    raw = blob(TEMPLATE)
    assert hashlib.sha256(raw).hexdigest() == reader._TEMPLATE
    assert raw == catalog._template(IOS, "version").encode()
    samples = [
        entry
        for entry in git("ls-tree", "-r", "--name-only", NTC, "--", EXAMPLES)
        .decode()
        .splitlines()
        if entry.endswith(".raw")
    ]
    assert len(samples) == 9
    notices = []
    for name in samples:
        body = blob(name)
        assert reader.recover(IOS, body, REASON) is None
        lines = [s.strip() for s in body.decode("utf8").splitlines() if s.strip()]
        start = next(
            i for i, s in enumerate(lines) if s.startswith("This product contains")
        )
        notices.append(lines[start : start + 12])
    assert all(note == notices[0] for note in notices)
    assert (
        hashlib.sha256("\n".join(notices[0]).encode("ascii")).hexdigest()
        == reader._NOTICES[27]
    )
    expression = authority(genie)
    for body in (packet(), extended(notices[0])):
        try:
            catalog.parse(IOS, "version", body)
        except ValueError as exc:
            assert str(exc) == REASON
        else:
            raise AssertionError("fixture no longer exercises the missing header")
        (row,) = reader.recover(IOS, body, REASON)
        fields = expression.fullmatch(body.decode().splitlines()[0])
        assert fields["version"] == row["version"]
        assert fields["image_id"] == row["software_image"]
        assert row["release"] == ""
        lines = body.splitlines(keepends=True)
        for index, line in enumerate(lines):
            for variant in ([], [line, line]):
                damaged = b"".join(lines[:index] + variant + lines[index + 1 :])
                assert reader.recover(IOS, damaged, REASON) is None
    assert expression.fullmatch(SAMPLE[0])
    print("Verified pinned Cisco Genie command and two header groups.")
    print(
        "Nine original NTC inputs declined. No standard source behavior was replaced."
    )
    print(
        "Two simulated responses with the short and public-notice layouts passed. All 78 omitted or doubled line tests held."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("genie", type=Path)
    parser.add_argument("ntc", type=Path)
    args = parser.parse_args()
    check(args.genie, args.ntc)
