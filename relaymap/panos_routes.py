"""PAN-OS virtual-router evidence. See the sources in docs/discovery.md."""

import re

PROFILE = "paloalto_panos"

# Both the pinned NTC transcript and the vendor's five-row display have these
# column starts. Do not infer trailing cells for other layouts.
_LABELS = ["destination", "nexthop", "metric", "flags", "age", "interface", "next-AS"]
_STARTS = (0, 44, 84, 91, 102, 108, 127)
_TOTAL = re.compile(r"total routes shown:\s*([0-9]+)\s*")


def terminal(row):
    """The network and host forms both refer to an interface on this device."""
    flags = row["flags"].split()
    if flags == ["A", "C"]:
        return "connected_route"
    if flags == ["A", "H"]:
        return "local_route"
    return None


def template_input(text):
    """Restore only empty trailing column space in a counted, fixed-width table.

    TextFSM requires whitespace before optional cells. Without it the template
    may drop the last interface or reject a host row with no trailing cells.
    Preserve all source values and keep the stored CLI bytes unchanged.
    """
    lines = text.split("\n")
    headings = [i for i, line in enumerate(lines) if line.startswith("destination")]
    if len(headings) != 1 or not _TOTAL.fullmatch(lines[-1]):
        return text
    start = headings[0]
    header = lines[start]
    if (
        header.split() != _LABELS
        or tuple(m.start() for m in re.finditer(r"\S+", header)) != _STARTS
    ):
        return text
    if sum(line.startswith("VIRTUAL ROUTER:") for line in lines[:start]) != 1:
        return text
    for i in range(start + 1, len(lines) - 1):
        line = lines[i]
        if not line or not line[0].isdigit() or len(line) >= _STARTS[-1]:
            continue
        flags = line[91:102].split()
        if flags not in (["A", "C"], ["A", "H"], ["A", "S"]):
            continue
        # Only extend the blank area after the last visible token. Nothing
        # in the stored bytes proves that an interface label is complete.
        starts = tuple(m.start() for m in re.finditer(r"\S+", line))
        if (
            starts == (0, 44, 84, 91, 93, 108)
            and flags[-1] in ("C", "S")
            or starts == (0, 44, 84, 91, 93)
            and flags[-1] == "H"
        ):
            lines[i] = line.ljust(_STARTS[-1])
    return "\n".join(lines)


def validate(text, rows):
    """Corroborate the native columns against the original display, in order."""
    lines = text.split("\n")
    body = [line for line in lines if line.lstrip()[:1].isdigit()]
    if len(body) != len(rows):
        raise ValueError("incomplete_output")
    for index, line in enumerate(lines):
        if line.startswith("total routes shown:") and (
            index != len(lines) - 1 or not _TOTAL.fullmatch(line)
        ):
            raise ValueError("incomplete_output")
    for line, row in zip(body, rows, strict=True):
        values = (
            row["network"] + "/" + row["prefix_length"],
            row["nexthop_ip"],
            row["metric"],
            row["flags"],
            row["age"],
            row["nexthop_if"],
            row["next_as"],
        )
        if line.split() != " ".join(values).split():
            raise ValueError("incomplete_output")
        kind = terminal(row)
        if kind is None and {"C", "H"} & set(row["flags"].replace("?", " ").split()):
            # Never treat a different arrangement of local flags as transit.
            raise ValueError("incomplete_output")
        if kind == "connected_route" and not row["nexthop_if"]:
            raise ValueError("incomplete_output")
        if kind == "local_route" and row["prefix_length"] != "32":
            raise ValueError("incomplete_output")
