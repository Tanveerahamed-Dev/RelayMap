"""Printed IOS UDLD status and separate no-subblock mentions for archive replay.

A disabled UDLD observation is neither a disabled physical port nor an
active UDLD record. See docs/recorded-udld.md for sources and limitations.
"""

import re
from itertools import groupby

from .archive_reader import ensure, sha
from .catalog import _REJECTION, PAGER

DATASET = "udld_status"
COLUMNS = (
    "interface",
    "port_enable_administrative_configuration_setting",
    "port_enable_operational_state",
    "current_bidirectional_state",
)
_REQUEST = "071fd373583001ef650c43aba4461f297c88a0738df22b8af8ad5d5174af6fc6"
_INCOMPLETE = "incomplete_udld_display"
_LAYOUT = "unsupported_udld_layout"
_NUMBER = r"(?:0|[1-9][0-9]?)"
_LABEL = rf"(?:Et|Gi|Te){_NUMBER}/(?:0/)?{_NUMBER}"
_SECTION = re.compile(
    rf"\nInterface (?P<interface>{_LABEL})\n---\n"
    r"Port enable administrative configuration setting: "
    r"(?P<port_enable_administrative_configuration_setting>Disabled|Follows device default)\n"
    r"Port enable operational state: (?P<port_enable_operational_state>Disabled)\n"
    r"Current bidirectional state: (?P<current_bidirectional_state>Unknown)\n"
)
_REMARK = re.compile(rf"Interface ({_LABEL}): no UDLD subblock\.\n\n")


def identify(family, name):
    """One observed full spelling on IOS, in structured or paired legacy frames."""
    return (
        type(family) is str
        and family == "cisco@ios"
        and type(name) is str
        and len(name) == 17
        and name.isascii()
        and sha(name.encode("ascii")) == _REQUEST
    )


def _compact(groups):
    """Only the observed four-port banks, including unsorted Gi headings."""
    kind = groups[0][0][0]
    ensure(
        (kind == "Et" and 1 <= len(groups) <= 6) or (kind == "Gi" and len(groups) == 2),
        _LAYOUT,
    )
    for bank, group in enumerate(groups):
        ensure(
            all(
                t == kind and member == bank and not missing
                for t, member, _, missing in group
            ),
            _LAYOUT,
        )
        ports = [n for _, _, n, _ in group]
        ensure((ports if kind == "Et" else sorted(ports)) == [0, 1, 2, 3], _LAYOUT)


def _members(groups):
    """Recognize complete printed panels without filling any missing ports."""
    ensure(1 <= len(groups) <= 2, _LAYOUT)
    for member, group in enumerate(groups, 1):
        missing = group[0][-1]
        ensure(
            all(m == member and absent == missing for _, m, _, absent in group), _LAYOUT
        )
        if len(group) == 52:
            ensure(len(groups) == 1 and not missing, _LAYOUT)
            split = 52
        else:
            ensure(len(group) == 30, _LAYOUT)
            split = 28
        for number, (kind, _, port, _) in enumerate(group, 1):
            if number <= split:
                ensure(kind == "Gi" and port == number, _LAYOUT)
            else:
                ensure(kind == "Te" and port == number - split, _LAYOUT)


def _layout(entries):
    widths = set()
    positions = []
    for label, missing in entries:
        parts = label[2:].split("/")
        widths.add(len(parts))
        positions.append((label[:2], int(parts[0]), int(parts[-1]), missing))
    ensure(len(widths) == 1, _LAYOUT)
    groups = [list(g) for _, g in groupby(positions, key=lambda entry: entry[1])]
    if widths == {2}:
        _compact(groups)
    else:
        _members(groups)


def _read(body):
    ensure(type(body) is bytes and body, "empty_output")
    ensure(len(body) <= 65536 and body.count(b"\n") <= 640, "response_limit")
    ensure(not PAGER.search(body), "pager")
    if b"\r" in body:
        ensure(body.count(b"\n") == body.count(b"\r\n"), "unsupported_control")
        body = body.replace(b"\r\n", b"\n")
    ensure(not re.search(rb"[^\x20-\x7e\n]", body), "unsupported_control")
    text = body.decode("ascii")
    ensure(not _REJECTION.search(text), "command_rejected")
    ensure(text.endswith("\n\n"), _INCOMPLETE)
    entries = []
    rows = []
    mentions = []
    offset = 0
    while offset < len(text):
        # Status sections have an opening blank, remarks a closing blank.
        # A status at end of display also has a final blank.
        if entries and not entries[-1][1] and offset == len(text) - 1:
            break
        section = _SECTION.match(text, offset)
        if section:
            entries.append((section["interface"], False))
            rows.append(section.groupdict())
            offset = section.end()
        else:
            remark = _REMARK.match(text, offset)
            ensure(remark, _INCOMPLETE)
            entries.append((remark[1], True))
            mentions.append(remark[1])
            offset = remark.end()
    ensure(rows, "unconfirmed_empty")
    _layout(entries)
    return rows, mentions


def parse(body):
    """Keep only complete status sections, with their original labels and case."""
    return _read(body)[0]


def subblock_mentions(body, rows):
    """Return private labels printed without a UDLD subblock, in display order."""
    observed, mentions = _read(body)
    ensure(type(rows) is list and rows == observed, "udld_projection_mismatch")
    return mentions


def annotations(body, rows):
    subblock_mentions(body, rows)
    return [{"state": "udld_disabled_displayed"} for _ in rows]
