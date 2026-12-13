"""Validate fixed-width physical and cEOSLab inventory table layouts.

The pinned parser's chassis state expects a hardware revision and date.
A serial-only line cannot complete that record. Without supply and fan
headings, the parser stays in that state through the port count table.
"""

import re
from collections import deque
from datetime import date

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


# The physical layouts below are checked independently against the supplementary
# public input/YAML pairs listed in tests/verify_eos_inventory_sources.py.
_KIND = ("Management", "Switched", "SwitchedBootstrap")
_PORT_TYPES = (
    _KIND,
    (*_KIND, "Cpu", "SwitchManagement"),
    ("Management", "Switched", "Unconnected", "SwitchedBootstrap"),
)
_PORT_LABELS = {item for group in _PORT_TYPES for item in group}


def port_summary(row):
    """Return a published port count, never a part number or slot identity."""
    label, count = row.get("descr"), row.get("port")
    if (
        isinstance(label, str)
        and label.strip() in _PORT_LABELS
        and isinstance(count, str)
        and re.fullmatch(r"[0-9]{1,5}", count)
        and all(row.get(k) == "" for k in ("sn", "pid", "vid"))
    ):
        return label.strip(), int(count)
    return None


_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]*")
_POSITION = re.compile(r"[1-9][0-9]{0,4}")
_DATE_COLUMNS = ("HW Version", "Serial Number", "Mfg Date", "Epoch")


def _cell_row(*, pid="", sn="", vid="", port="", descr=""):
    return {"port": port, "pid": pid, "sn": sn, "descr": descr, "vid": vid}


def _take(groups):
    _require(groups)
    return groups.popleft()


def _next(groups, prefix):
    return bool(groups and groups[0][0].startswith(prefix))


def _title(lines, name):
    _require(lines and lines[0] == name)
    return lines[1:]


def _declared(group, suffix):
    number = re.fullmatch(r"System has ([1-9][0-9]{0,4}) " + suffix, group[0])
    _require(number)
    return int(number[1])


def _table(lines, *labels):
    """Check each fixed-width cell against the actual headings and dividers."""
    _require(len(lines) >= 3 and re.fullmatch(r"  -+(?: -+)*", lines[1]))
    widths = [len(word) for word in lines[1].split()]
    _require(len(widths) == len(labels))
    _require(
        all(
            len(label) <= width or (label == "Count" and width == 4)
            for width, label in zip(widths, labels, strict=True)
        )
    )

    def display(values):
        return "  " + " ".join(
            v.ljust(w) for v, w in zip(values, widths, strict=True)
        ).rstrip(" ")

    _require(lines[0] == display(labels))
    records = []
    for line in lines[2:]:
        cells = []
        start = 2
        for width in widths:
            cells.append(line[start : start + width].strip(" "))
            start += width + 1
        _require(line == display(cells) and any(cells))
        records.append(cells)
    return records


def _single(lines, *labels):
    rows = _table(lines, *labels)
    _require(len(rows) == 1)
    return rows[0]


def _dated(values):
    _require(len(values) in (3, 4))
    vid, sn, manufactured, *epoch = values
    _require(_TOKEN.fullmatch(sn) and sn.strip("0"))
    for part in (vid, *epoch):
        _require(re.fullmatch(r"[0-9]{2}\.[0-9]{2}", part))
    _require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", manufactured))
    try:
        date.fromisoformat(manufactured)
    except ValueError:
        raise ValueError("incomplete_output") from None
    return vid, sn


def _chassis(groups):
    model_table = _title(_take(groups), "System information")
    split = bool(model_table and model_table[0] == "  Model")
    if split:
        (model,) = _single(model_table, "Model")
        (desc,) = _single(_take(groups), "Description")
    else:
        model, desc = _single(model_table, "Model", "Description")
    _require(_TOKEN.fullmatch(model) and model.startswith("DCS-") and desc)
    hardware = _take(groups)
    legacy = not hardware[0].endswith("Epoch")
    titles = _DATE_COLUMNS[:-1] if legacy else _DATE_COLUMNS
    vid, sn = _dated(_single(hardware, *titles))
    return _cell_row(pid=model, descr=desc, vid=vid, sn=sn), split, legacy


def _cards(groups):
    # The later reference maps card slots to inventory rows. Subcomponent
    # serials have no row mapping. Validate them and prevent text from leaking
    # into the following supply row through the pinned parser's chassis state.
    cards = {}
    if _next(groups, "Subcomponent serial numbers"):
        group = _take(groups)
        parts = _table(
            _title(group, "Subcomponent serial numbers"), "Component", "Serial Number"
        )
        _require(
            [p[0] for p in parts]
            == ["mainboardOtl", "assemblyOtl", "mezzanineOtl", "mezzanine"]
        )
        _require(all(_TOKEN.fullmatch(sn) for _, sn in parts))
    elif _next(groups, "System has ") and groups[0][0].endswith(" card slots"):
        group = _take(groups)
        rows = _table(group[1:], "Module", "Model", *_DATE_COLUMNS)
        _require(len(rows) == _declared(group, "card slots"))
        for module, model, *metadata in rows:
            _require(re.fullmatch(r"(?:Supervisor|Linecard|Fabric)[1-9][0-9]*", module))
            _require(module not in cards and _TOKEN.fullmatch(model))
            vid, sn = _dated(metadata)
            cards[module] = _cell_row(pid=model, descr=module, vid=vid, sn=sn)
    else:
        return cards, ""
    return cards, group[-1].split(None, 1)[1]


def _parts(groups, legacy=False, table=_table):
    parts = []
    for label, columns in (
        ("power supply slots", ("Slot", "Model", "Serial Number")),
        ("fan modules", ("Module", "Number of Fans", "Model", "Serial Number")),
    ):
        group = _take(groups)
        source = table(group[1:], *columns)
        _require(len(source) == _declared(group, label))
        for index, (slot, *quantity, model, sn) in enumerate(source, 1):
            _require(slot == str(index) and _TOKEN.fullmatch(model))
            if quantity:
                _require(_POSITION.fullmatch(quantity[0]))
            _require(_TOKEN.fullmatch(sn) or (quantity and sn == "N/A"))
            parts.append(_cell_row(port=slot, pid=model, sn=sn))
    group = _take(groups)
    summary = table(group[1:], "Type", "Count")
    categories = tuple(k for k, _ in summary)
    _require(
        categories == ("Management", "Switched")
        if legacy
        else categories in _PORT_TYPES
    )
    _require(all(_POSITION.fullmatch(n) for _, n in summary))
    _require(sum(int(n) for _, n in summary) == _declared(group, "ports"))
    return parts + [_cell_row(port=count, descr=kind) for kind, count in summary]


def _optics(group, cards, offset=0, table=_table):
    # Slot capacity can exceed the number of printed rows. Never create
    # observations for the intervening numbers, even when a slot is empty.
    suffix = (
        "auxiliary transceiver slots" if offset else "(?:switched )?transceiver slots"
    )
    capacity = _declared(group, suffix)
    source = table(group[1:], "Port", "Manufacturer", "Model", "Serial Number", "Rev")
    _require(len(source) <= capacity)
    seen = set()
    result = []
    for port, brand, model, sn, rev in source:
        _require(port not in seen)
        seen.add(port)
        labels = port.split("/")
        _require(len(labels) <= 2 and all(_POSITION.fullmatch(n) for n in labels))
        _require(offset < int(labels[-1]) <= offset + capacity)
        module = None
        if len(labels) == 2:
            module = cards.get("Linecard" + labels[0])
            _require(module and not offset)
        if brand == "Not Present":
            _require(not (model or sn or rev))
            continue
        _require(brand and _TOKEN.fullmatch(model))
        if not (sn or rev):
            # A port bearing just the parent line card model is not a
            # confirmed transceiver. This exact case is in source pair 5.
            _require(module and module["pid"] == model and brand == "Arista Networks")
            continue
        _require(_TOKEN.fullmatch(sn) and (not rev or _TOKEN.fullmatch(rev)))
        result.append(_cell_row(port=port, descr=brand, pid=model, sn=sn, vid=rev))
    return capacity, result


def _storage(groups, cards):
    # Storage and precision-clock metadata are outside the expected
    # projection. Require complete section boundaries before excluding them.
    group = _take(groups)
    count = _declared(group, "storage devices?")
    _require(group[0].endswith("devices") == (count != 1))
    lines = group[1:]
    if lines and lines[0].startswith("Supervisor "):
        unit = re.fullmatch(r"Supervisor ([1-9][0-9]*):", lines[0])
        _require(unit and "Supervisor" + unit[1] in cards)
        lines = lines[1:]
    titles = ("Mount", "Type", "Model", "Serial Number", "Rev")
    split = _next(groups, "  Size (GB)")
    source = _table(lines, *titles) if split else _table(lines, *titles, "Size (GB)")
    _require(len(source) == count == len({r[0] for r in source}))
    if split:
        sizes = _table(_take(groups), "Size (GB)")
        _require(len(sizes) == count)
        for row, extra in zip(source, sizes, strict=True):
            row.extend(extra)
    for mount, kind, model, sn, rev, size in source:
        _require(mount in ("/mnt/flash", "/mnt/drive") and _TOKEN.fullmatch(kind))
        _require(model and bool(sn) == bool(rev) and _POSITION.fullmatch(size))
    if groups:
        _require(_take(groups) == ["System has precision clock"])
    _require(not groups)


def _match_optics(template, source):
    """Check which rows and partial revisions the pinned numeric rule emitted."""
    pending = deque(template)
    for row in source:
        numeric = re.match(r"[0-9]+\.[0-9]+|[0-9]+", row["vid"])
        if numeric:
            _require(_take(pending) == {**row, "vid": numeric[0]})
        elif pending and pending[0]["port"] == row["port"]:
            # A nonnumeric revision following a decimal serial can shift
            # the manufacturer into PID and the serial into VID (pair 8).
            _require(row["sn"].isdecimal() and " " not in row["descr"])
            _require(
                pending.popleft()
                == _cell_row(
                    port=row["port"], pid=row["descr"], sn=row["pid"], vid=row["sn"]
                )
            )
        # Missing revisions and alphabetic revisions can leave no template row.
    _require(not pending)


def _compact_table(lines, *labels):
    """Corroborate the single-space form without reformatting its native rows."""
    _require(len(lines) >= 3 and lines[0].split() == " ".join(labels).split())
    _require(len(lines[1].split()) == len(labels) and not lines[1].strip(" -"))
    result = []
    for line in lines[2:]:
        cells = line.split()
        if labels[0] == "Port" and len(cells) >= 5:
            cells = [cells[0], " ".join(cells[1:-3]), *cells[-3:]]
        _require(len(cells) == len(labels))
        result.append(cells)
    return result


def _compact(text, parsed):
    groups = deque(
        group.splitlines()
        for group in re.split(r"(?m)(?=^System has )", text.strip("\n"))
    )
    model_table = _title(_take(groups), "System information")
    if len(model_table) == 6:
        _require(model_table[0].split() == ["Model", "Description"])
        columns = (
            _DATE_COLUMNS if model_table[3].endswith("Epoch") else _DATE_COLUMNS[:-1]
        )
        _require(model_table[3].split() == " ".join(columns).split())
        for divider, count in ((model_table[1], 2), (model_table[4], len(columns))):
            _require(len(divider.split()) == count and not divider.strip(" -"))
        _require(len(model_table[5].split()) == len(columns))
        model_table = [model_table[2], model_table[5]]
    _require(len(model_table) == 2)
    model = model_table[0].strip().split(None, 1)
    _require(len(model) == 2 and _TOKEN.fullmatch(model[0]))
    vid, sn = _dated(model_table[1].split())
    chassis = _cell_row(pid=model[0], descr=model[1], vid=vid, sn=sn)
    parts = _parts(groups, legacy=True, table=_compact_table)
    _, optics = _optics(_take(groups), {}, table=_compact_table)
    _require(not groups)
    normalized = [{k: v.strip(" ") for k, v in row.items()} for row in parsed]
    _require(normalized == [chassis, *parts, *optics])


def inventory_rows(text, parsed):
    if "cEOSLab" in text:
        return ceos_rows(text, parsed)
    # Keep the original compact NTC rows, including their existing padding.
    if not re.search(
        r"(?m)^  (?:--|Model)|^Subcomponent serial|^System has [0-9]+ (?:storage|card)|^ +SwitchedBootstrap ",
        text,
    ):
        if parsed and parsed[0].get("sn") and "System information" in text:
            _compact(text, parsed)
        return parsed
    _require(text.isascii() and "\t" not in text)
    normalized = "\n".join(line.rstrip(" ") for line in text.strip("\n").split("\n"))
    groups = deque(section.split("\n") for section in normalized.split("\n\n"))
    chassis, split, legacy = _chassis(groups)
    cards, carry = ({}, "") if legacy else _cards(groups)
    parts = _parts(groups, legacy=legacy)
    main = _take(groups)
    capacity, optics = _optics(main, cards)
    if (
        main[0].endswith(" switched transceiver slots")
        and _next(groups, "System has ")
        and groups[0][0].endswith(" auxiliary transceiver slots")
    ):
        _, more = _optics(_take(groups), cards, capacity)
        optics.extend(more)
    if legacy:
        _require(not groups and not split)
    else:
        _storage(groups, cards)
    # Require agreement with every unaffected template cell. The known
    # differences are a split description, stale text on the first supply,
    # omitted line cards, and partial matches of transceiver columns.
    _require(1 + len(parts) <= len(parsed) <= 1 + len(parts) + len(optics))
    _require(
        all(
            row.keys() == chassis.keys()
            and all(isinstance(v, str) for v in row.values())
            for row in parsed
        )
    )
    known = [{k: v.strip(" ") for k, v in row.items()} for row in parsed]
    if split:
        original = chassis["descr"].split(None, 1)
        _require(len(original) == 2)
        _require((known[0]["pid"], known[0]["descr"]) == tuple(original))
    else:
        _require(known[0] == chassis)
    _require(all(known[0][k] == chassis[k] for k in ("sn", "vid", "port")))
    _require(known[1]["descr"] == carry)
    known[1]["descr"] = ""
    _require(known[1 : 1 + len(parts)] == parts)
    _match_optics(known[1 + len(parts) :], optics)
    return [chassis, *cards.values(), *parts, *optics]
