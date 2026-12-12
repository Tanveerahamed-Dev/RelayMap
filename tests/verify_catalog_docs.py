"""Check public coverage tables against the installed, literal command catalog.

This structural check cannot establish the validity of an upstream command.
Use the cited documentation and separate per-family corpus checks for that.
"""

import re
from pathlib import Path

from relaymap.catalog import COMMANDS, DEFAULT_DATASETS

ROOT = Path(__file__).resolve().parents[1]


def unique(values):
    mapping = dict(values)
    assert len(values) == len(mapping), "duplicate documentation row"
    return mapping


def verify(root):
    overview = (root / "README.md").read_text("utf8")
    base = (root / "docs/catalog.md").read_text("utf8")
    extra = (root / "docs/profiles.md").read_text("utf8")
    totals = unique(
        re.findall(r"\| `([A-Za-z_0-9]+)` \| (\d+) \|$", overview, re.MULTILINE)
    )
    expected = {p: str(len(v)) for p, v in COMMANDS.items()}
    assert totals == expected, {
        p: (totals.get(p), expected.get(p))
        for p in totals.keys() | expected.keys()
        if totals.get(p) != expected.get(p)
    }
    number = sum(map(len, COMMANDS.values()))
    assert (
        f"{number} fixed platform and dataset combinations across {len(COMMANDS)} device profiles"
        in overview
    )
    documented = {p: {} for p in COMMANDS}
    original = set()
    count = 0
    for a, b, group in re.findall(
        r"^\| Dataset \| `(\w+)` \| `(\w+)` \| Command evidence \|\n\|[^\n]*\n((?:\|[^\n]+\n)+)",
        base,
        re.MULTILINE,
    ):
        for line in group.splitlines():
            fields = [column.strip() for column in line.split("|")]
            key = fields[1]
            assert "[" in fields[4]
            for p, cmd in zip((a, b), fields[2:4], strict=True):
                original.add(p)
                if cmd == "—":
                    continue
                assert (
                    cmd.startswith("`")
                    and cmd.endswith("`")
                    and key not in documented[p]
                )
                documented[p][key] = cmd[1:-1]
                count += 1
    assert len(original) == 4 and count == 38
    assert all(set(DEFAULT_DATASETS[p]) == set(documented[p]) for p in original)
    defaults = unique(
        re.findall(r"^\| `(\w+)` \| ([a-z0-9_, ]+) \|$", extra, flags=re.MULTILINE)
    )
    assert {p: tuple(row.split(", ")) for p, row in defaults.items()} == {
        p: tuple(choices)
        for p, choices in DEFAULT_DATASETS.items()
        if p not in original
    }
    for group in extra.split("## `")[1:]:
        profile = group.split("`", 1)[0]
        for name, cmd, link in re.findall(
            r"^\| `(\w+)` \| `([^`]+)` \| (.*) \|$", group, flags=re.MULTILINE
        ):
            assert name not in documented[profile] and "](" in link
            documented[profile][name] = cmd
    assert documented == COMMANDS, "literal command or dataset mismatch"
    assert f"adds {number - count} fixed selections" in extra
    print(
        f"{len(COMMANDS)} profiles and defaults, {count} base and {number - count} additional fixed selections match the catalog."
    )


if __name__ == "__main__":
    verify(ROOT)
