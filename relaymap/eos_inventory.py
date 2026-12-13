"""Recover only the independently checked cEOSLab inventory table layout.

The pinned parser's chassis state expects a hardware revision and date.
A serial-only line cannot complete that record. Without supply and fan
headings, the parser stays in that state through the port count table.
"""

import re

_MODEL = "cEOSLab"
_SERIAL = re.compile(r" {14}([a-zA-Z0-9]{32})")
_TOTAL = re.compile(r"System has ([1-9][0-9]{0,4}) ports")
_CATEGORIES = (
    ("Management", "Switched"),
    ("Management", "SwitchedBootstrap"),
    ("Management", "Switched", "SwitchedBootstrap"),
)


def _require(condition):
    if not condition:
        raise ValueError("incomplete_output")


def _pair(left, right, width):
    return f"  {left:<{width}} {right}"


def ceos_rows(text, parsed):
    """Return NTC's original five columns, including its type/count convention."""
    lines = text.strip("\n").split("\n")
    _require(len(lines) in (14, 15))
    _require(
        lines[:7]
        == [
            "System information",
            _pair("Model", "Description", 24),
            _pair("-" * 24, "-" * 52, 24),
            _pair(_MODEL, _MODEL, 24),
            "",
            "  HW Version  Serial Number                    Mfg Date   Epoch",
            "  ----------- -------------------------------- ---------- -----",
        ]
    )
    serial = _SERIAL.fullmatch(lines[7])
    _require(serial and serial[1].strip("0") and lines[8] == "")
    total = _TOTAL.fullmatch(lines[9])
    _require(
        total
        and lines[10:12] == [_pair("Type", "Count", 18), _pair("-" * 18, "----", 18)]
    )

    summary = []
    for line in lines[12:]:
        kind, count = line[2:20].rstrip(" "), line[21:]
        _require(
            line == _pair(kind, count, 18) and re.fullmatch(r"[1-9][0-9]{0,3}", count)
        )
        summary.append((kind, count))
    _require(tuple(kind for kind, _ in summary) in _CATEGORIES)
    _require(sum(int(count) for _, count in summary) == int(total[1]))

    # Limit this correction to the specific incomplete template result.
    # A future template returning additional fields or rows needs review.
    last, count = summary[-1]
    _require(parsed == [{"port": "", "pid": last, "sn": "", "descr": count, "vid": ""}])

    model, description = lines[3][2:26].rstrip(" "), lines[3][27:]
    chassis = {
        "port": "",
        "pid": model,
        "sn": serial[1],
        "descr": description,
        "vid": "",
    }
    return [chassis] + [
        {"port": count, "pid": "", "sn": "", "descr": kind, "vid": ""}
        for kind, count in summary
    ]
