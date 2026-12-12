"""Verify the selected Cisco reference displays without executing vendor code."""

import argparse
import hashlib
import json
from html.parser import HTMLParser
from pathlib import Path

from relaymap import access_tables as access
from relaymap.catalog import command_for, parse
from relaymap.checks import columns


class Preformatted(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.current = None
        self.sections = []

    def handle_starttag(self, tag, attrs):
        if tag == "pre":
            self.current = []
        elif tag == "br" and self.current is not None:
            self.current.append("\n")

    def handle_endtag(self, tag):
        if tag == "pre" and self.current is not None:
            self.sections.append(
                "".join(self.current).replace("\u00a0", " ").replace("\r", "").strip()
            )
            self.current = None

    def handle_data(self, text):
        if self.current is not None:
            self.current.append(text)


def tables(folder, name):
    parser = Preformatted()
    parser.feed((folder / f"{name}.html").read_bytes().decode("utf8"))
    parser.close()
    return parser.sections


def digest(body):
    return hashlib.sha256(body.encode()).hexdigest()


def displays(folder):
    ios = access.IOS
    for key, name in (
        (access.APS, "9800"),
        (access.BINDINGS, "dhcp"),
        (access.DISABLED, "err"),
    ):
        cmd = command_for(ios, key)
        matching = [
            s
            for s in tables(folder, name)
            if s.partition("\n")[0].split("#", 1)[-1].strip() == cmd
        ]
        (chosen,) = matching
        yield ios, key, chosen.partition("\n")[2].strip()
    cmd = command_for(ios, access.CDP)
    hits = [s for s in tables(folder, "9800") if cmd in s]
    (block,) = hits
    heading = next(line for line in block.splitlines() if line.strip("- ") == cmd)
    section = block.split(heading, 1)[-1].strip()
    yield ios, access.CDP, section.partition("------")[0].strip()
    nx = command_for(access.NX, access.DISABLED)
    assert any(
        line.partition("#")[2].strip() == nx
        for s in tables(folder, "nx")
        for line in s.splitlines()
    )


# SHA-256 over the selected display and over canonical parser results.
# The manufacturer pages are not included with RelayMap.
SOURCE = {
    access.APS: (
        "3475277bb1a5b7525e8eef028cbe7a2733a8ec4ba44c8c5b1138ef3912a3c706",
        "ab133f85326536e998636fe44941177592dc5ac63a58ddc1da6d9bf98c909877",
    ),
    access.BINDINGS: (
        "c53d0cb679b1eaafa2f9d66106ef33e15432b57a3c7d98e4917db5ddea0c326c",
        "871151328642fa3c167aee0ed5c071e0eef18781cee193a67c45957269c8bf58",
    ),
    access.DISABLED: (
        "b81c90f97515154e5d884a754445fee663a43dbfca1cafc5edc514382c45c447",
        "0e1cc793c99e2ff30700139548cf67af3e54b10c54aa172f4538cfa41ed5a237",
    ),
    access.CDP: (
        "2ae2045857c6d207dc3b40a8cc14117c16979b34611413eb126c4339774b01ed",
        None,
    ),
}


def verify(folder):
    for profile, key, display in displays(folder):
        stamp, expected = SOURCE[key]
        assert digest(display) == stamp, (key, "check for changed upstream text")
        if expected is None:
            assert display == "Number of neighbors: 0"
            try:
                parse(profile, key, display.encode())
            except ValueError as e:
                assert str(e) == "unrecognized_output"
            else:
                raise AssertionError(
                    "never infer an empty table from an unheaded count"
                )
            print(key, "count only, no rows claimed")
            continue
        rows = parse(profile, key, display.encode())
        bound = set(columns(profile, key))
        assert (
            digest(json.dumps(rows, sort_keys=True, separators=(",", ":"))) == expected
        )
        assert all(set(r) <= bound for r in rows)
        if key == access.APS:
            (row,) = rows
            assert set(row) == set(access.COMPACT)
            assert list(row.values()) == display.splitlines()[-1].split()
            assert "ip_address" not in row
        elif key == access.BINDINGS:
            (row,) = rows
            assert display.splitlines()[-2].split() == [
                row[k]
                for k in (
                    "mac_address",
                    "ip_address",
                    "lease",
                    "type",
                    "vlan_id",
                    "interface",
                )
            ]
        else:
            assert len(rows) == 2
            for line, row in zip(display.splitlines()[-2:], rows, strict=True):
                assert line.split() == [
                    row["interface"],
                    row["status"],
                    row["port_error"],
                ]
        print(key, len(rows), "native rows matched")
    print(
        "Five command references including the NX-OS literal. Four source rows and one held zero-count section."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions for verification")
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("folder", type=Path)
    verify(arg.parse_args().folder)
