"""Bounded replay of Cisco IOS-family spanning-tree summary observations.

Only the archive reader uses this module. The instance names and count keys
come from the public Cisco Genie parser. See docs/recorded-stp.md.
"""

import hashlib
import re

DATASET = "stp_summary"
COLUMNS = ("id", "blocking", "listening", "learning", "forwarding", "stp_active")
_FINGERPRINT = "2c9eb7fba23c117c4dc7148a00bdfd7ad58ecda18e7bfe4f8cc4257b8b1862d8"
_MODES = {
    "Switch is in pvst mode": "pvst",
    "Switch is in rapid-pvst mode": "rapid-pvst",
    "Switch is in mst mode (IEEE Standard)": "mst",
}
_CLASSIC = (
    "Root bridge for: none.",
    "PortFast BPDU Guard is disabled",
    "UplinkFast is disabled",
    "BackboneFast is disabled",
)
_REQUIRED = {
    "extended system id",
    "portfast default",
    "loopguard default",
    "etherchannel misconfig guard",
}
_BPDU = (
    {"portfast bpdu guard default", "portfast bpdu filter default"},
    {"portfast edge bpdu guard default", "portfast edge bpdu filter default"},
)
_FAST = {"uplinkfast", "backbonefast"}
_STANDARD = _REQUIRED | _BPDU[0]
_EDGE = _REQUIRED | _BPDU[1] | _FAST | {"bridge assurance"}
# Accept only complete groups of settings seen together. A superset of the
# common labels alone can be a clipped or spliced configuration preamble.
_LAYOUTS = {
    "pvst": (_STANDARD | _FAST,),
    "rapid-pvst": (
        _STANDARD,
        _STANDARD | _FAST,
        _STANDARD | _FAST | {"bpdu sender conflict"},
        _EDGE | {"pvst simulation default"},
    ),
    "mst": (
        _STANDARD | _FAST,
        _EDGE | {"pvst simulation"},
        _EDGE | {"pvst simulation", "platform pvst simulation"},
    ),
}
_PATH = re.compile(
    r"(?:Configured )?Pathcost method used is (?:short|long)(?: \(Operational value is (?:short|long)\))?"
)
_ROOT = "Root bridge for: "
_HEADING = " Blocking Listening Learning Forwarding STP Active"
_ZERO = ("0",) * 5


def identify(family, name):
    return (
        family in ("cisco@ios", "cisco@ios-xe")
        and isinstance(name, str)
        and 0 < len(name) <= 1024
        and name.isascii()
        and hashlib.sha256(name.encode("ascii")).hexdigest() == _FINGERPRINT
    )


def _need(value, reason="unconfirmed_stp_summary"):
    if not value:
        raise ValueError(reason)


def _head(width):
    return (
        "Name".ljust(width) + _HEADING,
        " ".join("-" * n for n in (width, 8, 9, 8, 10, 10)),
    )


def _index(key, mode):
    if mode == "mst":
        _need(re.fullmatch(r"MST(?:0|[1-9][0-9]{0,3})", key))
        value = int(key[3:])
        _need(value <= 4094)
    else:
        _need(re.fullmatch(r"VLAN[0-9]{4}", key))
        value = int(key[4:])
        _need(1 <= value <= 4094)
    return value


def _roots(lines, mode):
    _need(lines and lines[0].startswith(_ROOT))
    label = lines[0][len(_ROOT) :]
    if label in ("none", "none."):
        _need(len(lines) == 1)
        return set()
    roots = set()
    for line in (label, *lines[1:]):
        for token in line.split(", "):
            ends = token.split("-")
            _need(1 <= len(ends) <= 2)
            first, last = (_index(key, mode) for key in (ends[0], ends[-1]))
            _need(first <= last)
            for value in range(first, last + 1):
                _need(value not in roots, "ambiguous_stp_summary")
                roots.add(value)
    return roots


def _preamble(lines):
    text = [" ".join(line.split()) for line in lines]
    mode = _MODES.get(text[0])
    _need(mode and len(text) >= 3)
    at = 2
    while at < len(text) and text[at].startswith(("VLAN", "MST")):
        at += 1
    roots = _roots(text[1:at], mode)
    fields = set()
    path = False
    for line in text[at:]:
        if _PATH.fullmatch(line):
            _need(not path, "ambiguous_stp_summary")
            path = True
            continue
        label, _, state = line.partition(" is ")
        key = label.lower()
        _need(key not in fields, "ambiguous_stp_summary")
        if state == "enabled but inactive in rapid-pvst mode":
            _need(key == "pvst simulation default" and mode == "rapid-pvst")
        else:
            _need(state in ("enabled", "disabled"))
        fields.add(key)
    _need(path and fields in _LAYOUTS[mode])
    return mode, roots


def _cells(line):
    # The last digit of each numeric cell sits one column before the end
    # of the corresponding divider segment in the supported wide display.
    tokens = line.split()
    _need(len(tokens) in (6, 7))
    name = " ".join(tokens[:-5])
    values = tuple(tokens[-5:])
    widths = (7, 8, 7, 9, 9)
    _need(
        all(
            len(v) <= w and re.fullmatch(r"0|[1-9][0-9]*", v)
            for v, w in zip(values, widths, strict=True)
        )
    )
    _need(
        line
        == name.ljust(22)
        + " "
        + "  ".join(v.rjust(w) for v, w in zip(values, widths, strict=True))
    )
    _need(sum(map(int, values[:4])) == int(values[-1]), "stp_active_count_mismatch")
    return name, values


def _read(body):
    _need(type(body) is bytes and body, "empty_output")
    _need(len(body) <= 4 << 20, "response_limit")
    # Replace each supported terminator once. A third CR must remain visible.
    clean = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not re.search(rb"[^\x20-\x7e\n]", clean), "unsupported_control")
    _need(clean.strip(), "empty_output")
    # Leading space belongs to the fixed grid, including the right-aligned
    # classic Total label. Bound physical lines before removing trailing fill.
    lines = []
    for raw in clean.decode("ascii").split("\n"):
        _need(len(raw) <= 4096, "line_too_long")
        if raw.rstrip():
            lines.append(raw.rstrip())
            _need(len(lines) <= 3 * 4095 + 48)
    if lines[0].startswith(_ROOT):
        # The narrow legacy zero is independently documented in full.
        _need(
            len(lines) == 7
            and tuple(" ".join(l.split()) for l in lines[:4]) == _CLASSIC
        )
        _need(tuple(lines[4:6]) == _head(20))
        _need(
            lines[-1] == "Total".rjust(20) + " 0        0         0        0          0"
        )
        return [], None
    head, rule = _head(22)
    _need(head in lines)
    title = lines.index(head)
    _need(title >= 2 and lines[title : title + 2] == [head, rule])
    mode, roots = _preamble(lines[:title])
    start = title + 2
    _need(start < len(lines))
    last, values = _cells(lines[-1])
    if last == "Total":
        _need(
            start == len(lines) - 1 and not roots and values == _ZERO,
            "stp_total_mismatch",
        )
        return [], mode
    _need(lines[-2] == rule)
    rows = []
    seen = set()
    totals = [0] * 5
    page_rows = 0
    index = start
    while index < len(lines) - 2:
        if lines[index] == head:
            _need(page_rows and lines[index + 1] == rule)
            page_rows = 0
            index += 2
            continue
        key, cells = _cells(lines[index])
        number = _index(key, mode)
        _need(number not in seen, "ambiguous_stp_summary")
        seen.add(number)
        for j, value in enumerate(cells):
            totals[j] += int(value)
        rows.append(dict(zip(COLUMNS, (key, *cells), strict=True)))
        page_rows += 1
        index += 1
    _need(page_rows and roots <= seen)
    unit = "mst" if mode == "mst" else "vlan"
    expected = f"{len(rows)} {unit}" + ("s" if len(rows) != 1 else "")
    _need(last == expected and totals == list(map(int, values)), "stp_total_mismatch")
    return rows, mode


def parse(body):
    """An empty result requires a complete, explicit all-zero display."""
    return _read(body)[0]


def empty_summary(body):
    """Distinguish an explicit zero by its printed mode, if one was supplied."""
    rows, mode = _read(body)
    _need(not rows, "stp_projection_mismatch")
    return {"state": "explicit_zero", "mode": mode}


def annotations(body, rows):
    """Bind the displayed mode to each verified row without creating ports."""
    actual, mode = _read(body)
    _need(actual == rows, "stp_projection_mismatch")
    return [
        {"state": "mst_instance" if mode == "mst" else "vlan_instance", "mode": mode}
        for _ in rows
    ]
