"""Recover S300 VLAN cells using only observed, fixed-width continuation lines.

The native response bytes remain untouched. The pinned TextFSM rule accepts
primary rows but loses wrapped suffixes. See docs/expanded.md for both layouts.
"""

import re

# Header tokens, dashed ruler lengths and primary row fields. None of these
# strings is sent to a device. The column order differs between the two forms.
_LAYOUTS = {
    ("Vlan", "Name", "Ports", "Type", "Authorization"): (
        (4, 17, 27, 12, 13),
        ("vlan_id", "vlan_name", "interfaces", "type", "authorization"),
    ),
    ("Vlan", "Name", "Ports", "Created", "by"): (
        (4, 17, 27, 16),
        ("vlan_id", "vlan_name", "interfaces", "created_by"),
    ),
}
_LEGEND = "Created by: D-Default, S-Static, G-GVRP, R-Radius Assigned VLAN"
_PORT = re.compile(r"(?:fa|gi|te|Po)[0-9]+(?:-[0-9]+)?")


def _require(ok):
    if not ok:
        raise ValueError("ambiguous_vlan_columns")


def primary_rows(text):
    """Give TextFSM only bounded primary lines and keep suffixes separately."""
    lines = [line.rstrip(" ") for line in text.split("\n") if line.strip()]
    _require(len(lines) >= 3)
    legend = lines[0] == _LEGEND
    if legend:
        lines = lines[1:]
    spec = _LAYOUTS.get(tuple(lines[0].split()))
    _require(spec is not None and len(lines) >= 3)
    widths, keys = spec
    _require(legend == ("created_by" in keys))
    ruler = " ".join("-" * n for n in widths)
    _require(lines[1] == ruler)
    spans = [m.span() for m in re.finditer("-+", ruler)]
    _require(
        [lines[0][a:b].strip() for a, b in spans]
        == [
            "Vlan",
            "Name",
            "Ports",
            *(["Created by"] if legend else ["Type", "Authorization"]),
        ]
    )
    originals = lines[:2]
    records = []
    for line in lines[2:]:
        # Exact ASCII column positions only. No guessing a tab width or a
        # display width for non-ASCII labels, and no shifted last columns.
        _require(line.isascii() and line.isprintable() and len(line) <= len(ruler))
        _require(all(not line[b : b + 1].strip() for _, b in spans[:-1]))
        cells = [line[a:b].strip() for a, b in spans]
        ident, name, ports, *metadata = cells
        if ports:
            parts = ports.removesuffix(",").split(",")
            _require(all(_PORT.fullmatch(part) for part in parts))
        if ident:
            _require(ident.isdecimal() and name and all(metadata))
            originals.append(line)
            primary = dict(zip(keys, cells, strict=True))
            records.append((primary, dict(primary), [ports]))
        else:
            _require(records and not any(metadata) and (name or ports))
            _, current, chunks = records[-1]
            if name:
                _require(
                    len(current["vlan_name"]) == widths[1]
                    and line[spans[1][0] :].startswith(name)
                    and not current["vlan_name"][-1].isspace()
                )
                current["vlan_name"] += name
                _require(len(current["vlan_name"]) <= 32)
            if ports:
                _require(
                    chunks[-1].endswith(",") and line[spans[2][0] :].startswith(ports)
                )
                chunks.append(ports)
    _require(records)
    for _, whole, chunks in records:
        _require(not chunks[-1].endswith(","))
        whole["interfaces"] = "".join(chunks)
    return "\n".join(originals), records


def restore(rows, records):
    """Validate every primary cell independently before accepting any suffix."""
    _require(len(rows) == len(records))
    for row, (primary, whole, _) in zip(rows, records, strict=True):
        _require(all(row.get(k) == v for k, v in primary.items()))
        row.update(whole)
