"""Strict virtual SRX hardware displays for the existing Junos inventory reader.

See docs/junos-inventory.md for the two public layouts. Mandatory label-only
lines establish structure without manufacturing empty component records.
"""

import re

_TITLE = "Hardware inventory:"
_HEADER = "Item             Version  Part number  Serial number     Description"
_CUTS = tuple(
    _HEADER.index(k)
    for k in ("Item", "Version", "Part number", "Serial number", "Description")
)
_FPC_CELLS = {
    "VSRX-2CPU-4G memory": ("BUILTIN", "BUILTIN"),
    "VSRX-2CPU-8G memory": ("", ""),
}


def _cells(line):
    # Retain leading spaces so a shifted or detached field cannot slide back.
    return tuple(
        line[i:j].rstrip(" ") for i, j in zip(_CUTS, (*_CUTS[1:], None), strict=True)
    )


def _require(condition):
    if not condition:
        raise ValueError("unconfirmed_virtual_inventory")


def virtual_srx(text, header):
    """Return the sparse rows, or None for a different template family."""
    if not re.search(r"\bVSRX\b", text, re.IGNORECASE):
        return None
    lines = [s.rstrip(" ") for s in text.strip("\n").split("\n")]
    _require(len(lines) == 9 and lines[:2] == [_TITLE, _HEADER])
    _require(lines[3:5] == ["Midplane", "System IO"])
    chassis = _cells(lines[2])
    serial = chassis[3]
    _require(chassis == ("Chassis", "", "", serial, "VSRX"))
    _require(re.fullmatch(r"[0-9A-Fa-f]{12}", serial) and serial != "0" * 12)
    engine = _cells(lines[5])
    memory = engine[4]
    _require(engine == ("Routing Engine", "", "", "", memory) and memory in _FPC_CELLS)
    fpc = _cells(lines[6])
    _require(fpc == ("FPC 0", "", *_FPC_CELLS[memory], "FPC"))
    pic = _cells(lines[7])
    _require(pic == ("  PIC 0", "", "", "", "VSRX DPDK GE"))
    _require(lines[8] == "Power Supply 0")

    # Use only existing NTC column names. Preserve blank slots, and do not
    # copy a parent serial onto its child or infer a part from a description.
    blank = dict.fromkeys((key.lower() for key in header), "")
    if len(blank) != len(header):
        raise ValueError("template_unavailable")

    def record(**values):
        if not values.keys() <= blank.keys():
            raise ValueError("template_unavailable")
        return {**blank, **values}

    return [
        record(chassis_serial_number=serial, chassis_description=chassis[4]),
        record(re_description=engine[4]),
        record(
            fpc_number=fpc[0].split()[-1],
            fpc_part=fpc[2],
            fpc_serial_number=fpc[3],
            fpc_description=fpc[4],
        ),
        record(pic_number=pic[0].split()[-1], pic_description=pic[4]),
        record(ps_number=lines[8].split()[-1]),
    ]
