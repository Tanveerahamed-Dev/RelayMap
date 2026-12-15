"""Restore only directly printed cells from a supported archived IOS VRF detail grid.

The compact inventory, another device, and later observations are never inputs.
Every native row is independently re-created from the same reply. Correction
receipts contain no VRF, interface, route-target or other operational value.
"""

import re
from collections import deque
from importlib.resources import files

from .archive_reader import MAX_LINE, encoded, sha
from .catalog import parse
from .recorded_legacy_vrf import _member

_TEMPLATE = "cisco_ios_show_vrf_detail.textfsm"
_PIN = "67ff6590f8e1bd1e84781dce58c0388ccc70d9c5f3674926d30d73b7ba1182b5"
_ERROR = "vrf_detail_loss_unconfirmed"
_LISTS = ("interfaces", "rt_export", "rt_import")
_NUMBER = r"(?:0|[1-9][0-9]{0,4})"
_RD = rf"({_NUMBER}):({_NUMBER})"
_OWNER = re.compile(
    r"VRF ([A-Za-z0-9][A-Za-z0-9_-]{0,31}) \(VRF Id = ([1-9][0-9]{0,9})\); default RD (\S+|<not set>); default VPNID (<not set>)"
)
_FLAGS = re.compile(r"  Flags: 0x[0-9a-fA-F]{1,8}")
_FAMILY = re.compile(
    r"Address family (ipv[46] unicast) \(Table ID = 0x([0-9A-Fa-f]{1,8})\):"
)
_NEW = "  New CLI format, supports multiple address-families"
_OLD = "  Old CLI format, supports IPv4 only"
_DIRECTIONS = (
    ("rt_export", "Export VPN route-target communities"),
    ("rt_import", "Import VPN route-target communities"),
)
_NEXT = (
    "  No import route-map",
    "  No global export route-map",
    "  No export route-map",
    "  VRF label distribution protocol: not configured",
    "  VRF label allocation mode: per-prefix",
)


def _need(ok):
    if not ok:
        raise ValueError(_ERROR)


def _next(lines, name):
    if lines and lines[0][1] == name:
        lines.popleft()
        return True
    return False


def _blank(lines):
    while _next(lines, ""):
        pass


def _owner(lines, row, names, identifiers):
    header = _OWNER.fullmatch(_pop(lines)[1])
    _need(header)
    name, number, rd, vpn = header.groups()
    _need((name, rd, vpn) == (row["vrf"], row["rd"], row["vpn_id"]))
    identifier = int(number)
    _need(name.casefold() not in names and identifier < 2**32)
    _need(identifier not in identifiers)
    names.add(name.casefold())
    identifiers.add(identifier)
    if rd != "<not set>":
        _target(rd)
    return identifier


def _pop(lines):
    _need(lines)
    return lines.popleft()


def _exact(lines, value):
    _need(_pop(lines)[1] == value)


def _target(token):
    fields = re.fullmatch(_RD, token)
    _need(fields and all(int(v) < 2**16 for v in fields.groups()))
    return token


def _grid(line, *, targets=False):
    # Fixed starts are columns 5, 30 and 55. The final column in the
    # supported three-target layout terminates directly after its token.
    parts = line.split()
    _need(1 <= len(parts) <= 3 and all(len(v) <= 24 for v in parts))
    if targets and len(parts) == 3:
        _need(len(parts[2]) == 10)
        expected = "    " + parts[0].ljust(25) + parts[1].ljust(25) + parts[2]
    else:
        expected = "    " + " ".join(v.ljust(24) for v in parts)
    _need(line == expected)
    return parts


def _cell(row, field, family, line, first, size):
    return {
        "row": row,
        "field": field,
        "family": family,
        "line": line,
        "first": first,
        "labels": size,
    }


def _register_table(tables, table_id):
    _need(table_id > 0 and table_id not in tables)
    tables.add(table_id)


def _table(lines, family, tables):
    heading = _FAMILY.fullmatch(_pop(lines)[1])
    _need(heading and heading[1] == family)
    table_id = int(heading[2], 16)
    _register_table(tables, table_id)
    _need(_FLAGS.fullmatch(_pop(lines)[1]))
    return table_id


def _family(lines, family, tables, number, selected, retained, cells):
    table_id = _table(lines, family, tables)
    for key, label in _DIRECTIONS:
        if _next(lines, "  No " + label):
            continue
        _exact(lines, "  " + label)
        source, line = _pop(lines)
        given = _grid(line, targets=True)
        _need(all(t.startswith("RT:") for t in given))
        values = [_target(q[3:]) for q in given]
        _need(len(set(values)) == len(values))
        if len(values) == 1:
            retained[key].extend(values)
        else:
            cells.append(
                _cell(number, key, family, source, len(selected[key]) + 1, len(values))
            )
        selected[key].extend(values)
    for line in _NEXT:
        _exact(lines, line)
    return table_id


def _section(lines, index, original, identifier, tables, cells):
    _need(not original["description"])
    style = _pop(lines)[1]
    _need(style in (_OLD, _NEW))
    _need(_FLAGS.fullmatch(_pop(lines)[1]))
    _exact(lines, "  Interfaces:")
    retained = {key: [] for key in _LISTS}
    printed = {k: [] for k in retained}
    width = 3
    while lines and lines[0][1].startswith("    "):
        _need(width == 3)
        pos, line = _pop(lines)
        labels = _grid(line)
        width = len(labels)
        if width == 1:
            retained["interfaces"].extend(labels)
        else:
            first = len(printed["interfaces"]) + 1
            cells.append(_cell(index, "interfaces", None, pos, first, width))
        printed["interfaces"].extend(labels)
    _need(printed["interfaces"])
    # Require the observed IPv4 owner link. The IPv6 table has its own
    # printed identity. Its suffix need not be the decimal VRF identifier.
    ipv4 = _family(lines, "ipv4 unicast", tables, index, printed, retained, cells)
    _need(ipv4 == identifier)
    if not _next(lines, "Address family ipv6 unicast not active"):
        _need(style == _NEW)
        _family(lines, "ipv6 unicast", tables, index, printed, retained, cells)
    _exact(lines, "Address family ipv4 multicast not active")
    # Require all cells already captured by the original template in the
    # same field, same section and physical order, including repeated values.
    _need(all(original[k] == values for k, values in retained.items()))
    return {**original, **printed}


def _unqualified(lines, original, identifier, tables):
    # An older, explicitly empty display has no per-family flags. Nothing
    # can be restored from this layout.
    _need(original["rd"] == "<not set>" and not any(original[k] for k in _LISTS))
    _exact(lines, "  No interfaces")
    heading = re.fullmatch(
        r"Address family ipv4 \(Table ID = ([0-9]{1,10}) \(0x([0-9a-fA-F]{1,8})\)\):",
        _pop(lines)[1],
    )
    _need(heading and int(heading[1]) == int(heading[2], 16) == identifier)
    _register_table(tables, identifier)
    for _, title in _DIRECTIONS:
        _exact(lines, "  No " + title)
    for line in (_NEXT[0], *_NEXT[2:]):
        _exact(lines, line)
    _exact(lines, "Address family ipv6 not active")


def _singletons(lines, lists):
    for key, title in _DIRECTIONS:
        if _next(lines, "  No " + title):
            continue
        _exact(lines, "  " + title)
        current = set()
        while lines and lines[0][1].startswith("    RT:"):
            _, line = _pop(lines)
            # NTC's public input also has a singly padded continuation.
            value = _target(line[7:].rstrip(" "))
            _need(len(line) in (28, 8 + len(value)) and value not in current)
            current.add(value)
            lists[key].append(value)
        _need(current)


def _stitching(lines, index, found):
    # The template uses a broad direction prefix. These *different* headings
    # can populate its ordinary lists even after both explicit negatives.
    positions = []
    for key, heading in (
        ("rt_export", "  Export VPN route-target stitching communities"),
        ("rt_import", "  Import VPN route-target stitching communities"),
    ):
        _exact(lines, heading)
        source, line = _pop(lines)
        labels = _grid(line, targets=True)
        _need(len(labels) == 1 and labels[0].startswith("RT:"))
        found[key].append(_target(labels[0][3:]))
        positions.append(_cell(index, key, "ipv4 unicast", source, 1, 1))
    return positions


def _native(lines, index, original, identifier, tables, ports):
    """Audit singleton rows. Return only proven nonordinary positions."""
    if original["description"]:
        _exact(lines, "  Description: " + original["description"])
    if lines and lines[0][1] == "  No interfaces":
        _need(not original["description"])
        _unqualified(lines, original, identifier, tables)
        return []
    style = _pop(lines)[1]
    _need(style in (_OLD, _NEW))
    _need(_FLAGS.fullmatch(_pop(lines)[1]))
    members = original["interfaces"]
    short = False
    separated = []
    if not members:
        _exact(lines, "  No interfaces")
    else:
        _exact(lines, "  Interfaces:")
        for name in members:
            _, line = _pop(lines)
            if re.fullmatch(r"Gi(?:0|[1-9][0-9]{0,8})", name):
                _need(name not in ports)
                ports.add(name)
                if line == "    " + name:
                    _need(len(members) == 1)
                    short = True
            else:
                _member(name, ports)
            _need(short or _grid(line) == [name])
    found = {key: [] for key, _ in _DIRECTIONS}
    inactive = _next(lines, "Address family ipv4 unicast not active")
    if inactive:
        _need(style == _NEW and not short)
        _exact(lines, "Address family ipv6 unicast not active")
    else:
        _need(_table(lines, "ipv4 unicast", tables) == identifier)
        _singletons(lines, found)
        if short:
            # The short, unpadded legacy display explicitly reports both
            # negative directions and one bare GigabitEthernet label.
            _need(style == _OLD and len(members) == 1 and original["rd"] == "<not set>")
            _need(not original["description"] and not any(found.values()))
        else:
            if (
                lines
                and lines[0][1] == "  Export VPN route-target stitching communities"
            ):
                _need(
                    style == _NEW and len(members) == 1 and not original["description"]
                )
                _need(not any(found.values()))
                separated = _stitching(lines, index, found)
            for control in _NEXT:
                _exact(lines, control)
            if not _next(lines, "Address family ipv6 unicast not active"):
                _need(style == _NEW and not separated)
                _table(lines, "ipv6 unicast", tables)
                _singletons(lines, found)
                for control in _NEXT:
                    _exact(lines, control)
    _need(all(original[key] == found[key] for key in found))
    if not short:
        if not _next(lines, "Address family ipv4 multicast not active"):
            _need(style == _OLD and not members and original["rd"] == "<not set>")
        else:
            closed = _next(lines, "Address family ipv6 multicast not active")
            _need(closed or not (separated or inactive))
    return separated


def _audit(lines, rows):
    # A multi-column display must pass the narrow recovery grammar from
    # first owner to last. Otherwise every original singleton is verified.
    grid = any(text.startswith("    ") and len(text.split()) > 1 for _, text in lines)
    output = []
    cells = []
    separated = []
    names, identifiers, tables, ports = set(), set(), set(), set()
    for index, original in enumerate(rows, 1):
        _blank(lines)
        identifier = _owner(lines, original, names, identifiers)
        if grid:
            new = _section(lines, index, original, identifier, tables, cells)
            for label in new["interfaces"]:
                _member(label, ports)
            output.append(new)
        else:
            positions = _native(lines, index, original, identifier, tables, ports)
            if positions:
                # Check the exact original fields before excluding the two
                # stitching occurrences. Their positions refer to native lists.
                separated.extend(positions)
                output.append({**original, "rt_export": [], "rt_import": []})
            else:
                output.append(original)
    _need(all(not text for _, text in lines))
    if not grid and not separated:
        return rows, None
    _need(cells or separated)
    counts = {
        k: sum(item["labels"] for item in cells if item["field"] == k) for k in _LISTS
    }
    proof = {
        "original_rows_sha256": sha(encoded(rows)),
        "corrected_rows": len({c["row"] for c in cells or separated}),
        "added_interfaces": counts["interfaces"],
        "added_rt_import": counts["rt_import"],
        "added_rt_export": counts["rt_export"],
        "cells": cells,
    }
    if separated:
        proof["separated_cells"] = separated
        for key, _ in _DIRECTIONS:
            proof["separated_" + key] = sum(
                cell["labels"] for cell in separated if cell["field"] == key
            )
    return output, proof


def resolve(profile, body, rows):
    """Return the original or corrected rows and an optional value-free receipt."""
    _need(type(profile) is str and profile == "cisco_ios")
    _need(type(body) is bytes and 0 < len(body) <= MAX_LINE)
    _need(type(rows) is list and rows and body.count(b"\n") < 65536)
    clean = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not re.search(rb"[^\x20-\x7e\n]", clean))
    try:
        template = files("ntc_templates").joinpath("templates", _TEMPLATE).read_bytes()
        _need(sha(template) == _PIN)
        native = parse(profile, "vrfs", body)
        _need(rows == native)
        lines = deque(enumerate(clean.decode("ascii").split("\n"), 1))
        return _audit(lines, native)
    except (ValueError, OSError, ImportError):
        # Includes the compact reader's shared interface lexical checks.
        raise ValueError(_ERROR) from None
