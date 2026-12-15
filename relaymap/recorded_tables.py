"""Offline-only IOS table readers. See docs/recorded-tables.md.

No request is assembled or exposed for live use. Validate every source section
and corroborate the selected cells with the pinned, installed NTC templates.
"""

import hashlib
import io
import ipaddress
import re
from functools import lru_cache
from importlib.resources import files

import textfsm

MAP = "route_map"
STANDBY = "standby_detail"
TEMPLATES = {
    MAP: "cisco_ios_show_route-map.textfsm",
    STANDBY: "cisco_ios_show_standby.textfsm",
}
_TEMPLATE_HASHES = {
    MAP: "064484d6abc480a6ceea824359aed60708aff015ffb4661c5e2959f0345c87fc",
    STANDBY: "be658d3a8c6f67c325e2a229e7fb010ac51c8868dddd51d2bd1095e350d51d7f",
}
# Fingerprints apply to the complete stored request, including the observed
# recording variation. Nothing in this module selects or sends a fallback.
_RECORDED = {
    "d467da234afdbc73936673190105f4d326eb205301a71bafb0cc91e6a3bdd529": MAP,
    "b34a8153997831fea46f6d93d67376249c43b4167863b66c3bf31c99689200e7": STANDBY,
}
_BASE = {"show route-map": MAP, "show standby": STANDBY}
COLUMNS = {
    MAP: ("name", "action", "seq", "match_clauses", "set_clauses"),
    STANDBY: (
        "interface",
        "group",
        "version",
        "state",
        "state_changes",
        "state_last_change",
        "virtual_ip",
        "secondary_ips",
        "active_virtual_mac",
        "local_virtual_mac",
        "hello_time",
        "hold_time",
        "preemption",
        "active_router",
        "active_router_priority",
        "active_router_mac",
        "standby_router",
        "standby_router_priority",
        "priority",
        "group_name",
        "flags",
        "track_item",
        "track_type",
        "track_state",
        "track_decrement_time",
    ),
}


def identify(family, name):
    """Recognize only reviewed IOS and IOS XE archive spellings."""
    if family not in ("cisco@ios", "cisco@ios-xe"):
        return None
    if type(name) is not str or not name.isascii() or not 0 < len(name) <= 64:
        return None
    return _BASE.get(name) or _RECORDED.get(
        hashlib.sha256(name.encode("ascii")).hexdigest()
    )


def _need(ok, reason="incomplete_output"):
    if not ok:
        raise ValueError(reason)


@lru_cache(maxsize=2)
def _template(dataset):
    try:
        raw = (
            files("ntc_templates")
            .joinpath("templates", TEMPLATES[dataset])
            .read_bytes()
        )
    except (OSError, ImportError):
        raise ValueError("template_unavailable") from None
    _need(
        hashlib.sha256(raw).hexdigest() == _TEMPLATE_HASHES[dataset],
        "template_unavailable",
    )
    return raw.decode("utf8")


def _native(dataset, lines):
    try:
        reader = textfsm.TextFSM(io.StringIO(_template(dataset)))
        material = reader.ParseTextToDicts("\n".join(lines))
    except (textfsm.TextFSMError, textfsm.TextFSMTemplateError):
        raise ValueError("unrecognized_output") from None
    names = tuple(key.lower() for key in reader.header if key != "AUTHENTICATION")
    _need(names == COLUMNS[dataset], "template_unavailable")
    result = []
    for record in material:
        _need(not record.get("AUTHENTICATION"))
        result.append(
            {
                key.lower(): "\n".join(value) if isinstance(value, list) else value
                for key, value in record.items()
                if key != "AUTHENTICATION"
            }
        )
    return result


def _ipv4(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError("invalid_value") from None
    _need(
        not address.is_unspecified
        and not address.is_multicast
        and int(address) != 0xFFFFFFFF,
        "invalid_value",
    )


def _link_local(value):
    try:
        address = ipaddress.IPv6Address(value)
    except ValueError:
        raise ValueError("invalid_value") from None
    _need(address.is_link_local, "invalid_value")
    return address


def _bound(value, highest):
    _need(
        0 < len(value) <= 20 and value.isdigit() and int(value) <= highest,
        "invalid_value",
    )
    return int(value)


_LABEL = r"[a-zA-Z0-9_./:-]{1,128}"
_PORT = r"[A-Za-z][A-Za-z-]{0,63}[0-9]{1,10}(?:/[0-9]{1,10}){0,8}(?:\.[0-9]{1,10})?"
_LINK_LOCAL = r"[0-9A-Fa-f:]{2,39}"
_IPV4 = r"[0-9.]{7,15}"
_MAC = r"[0-9a-fA-F]{4}(?:\.[0-9a-fA-F]{4}){2}"
_MAP = re.compile(rf"route-map +({_LABEL}), +(permit|deny), +sequence +([0-9]+)")
_COUNTERS = re.compile(r"Policy routing matches: +([0-9]+) +packets, +([0-9]+) +bytes")
_GROUP = re.compile(rf"({_PORT}) +- +Group +([0-9]+)(?: +\(version +([12])\))?")
_PRECEDENCE = {
    "routine",
    "priority",
    "immediate",
    "flash",
    "flash-override",
    "critical",
    "internet",
    "network",
}


def _port_key(value):
    # Do not merge names across abbreviations. Hold ambiguous numeric spellings.
    for number in re.findall(r"[0-9]+", value):
        _need(number == str(int(number)), "invalid_value")
    if value.casefold().startswith("vlan"):
        found = re.fullmatch("vlan([0-9]+)", value, re.IGNORECASE)
        _need(found and 1 <= int(found[1]) <= 4094, "invalid_value")
    return value.casefold()


def _clause(line, match):
    """Limit accepted cells to documented forms. Never evaluate policy."""
    if found := re.fullmatch(r"tag +([0-9]+)", line):
        _bound(found[1], 0xFFFFFFFF)
        return
    if match:
        if re.fullmatch(
            rf"ip address (?:\(access-lists\)|prefix-lists): +{_LABEL}", line
        ):
            return
        if re.fullmatch(r"route-type (?:internal|external)", line):
            return
        if fields := re.fullmatch(r"length +([0-9]+) +([0-9]+)", line):
            _need(_bound(fields[1], 65535) <= _bound(fields[2], 65535), "invalid_value")
            return
    else:
        if line == "ip next-hop peer-address":
            # A displayed policy instruction, never a resolved IP address.
            return
        if fields := re.fullmatch(rf"ip next-hop +({_IPV4})", line):
            _ipv4(fields[1])
            return
        if fields := re.fullmatch(r"community +([0-9]+)", line):
            _bound(fields[1], 0xFFFFFFFF)
            return
        if fields := re.fullmatch(rf"interface +({_PORT})", line):
            _port_key(fields[1])
            return
        if (
            line.startswith("ip precedence ")
            and line.removeprefix("ip precedence ") in _PRECEDENCE
        ):
            return
    raise ValueError("unsupported_clause")


def _policy(block, header):
    name, action, sequence = header.groups()
    _bound(sequence, 65535)
    _need(len(block) >= 4)
    indent = len(block[1]) - len(block[1].lstrip())
    _need(indent > 0 and block[1].strip() == "Match clauses:")
    match, set_items = [], []
    dest = match
    undefined = False
    for raw in block[2:-1]:
        cell = raw.strip()
        spaces = len(raw) - len(raw.lstrip())
        if cell == "Continue: to next entry is undefined":
            # Exact displayed marker in the otherwise empty match section.
            # The target is unknown. Do not turn this into a match expression.
            _need(not undefined and not match and dest is match and spaces == indent)
            undefined = True
            continue
        if cell == "Set clauses:":
            _need(dest is match and spaces == indent)
            dest = set_items
            continue
        _need(
            spaces > indent and not (undefined and dest is match), "unsupported_clause"
        )
        _clause(cell, dest is match)
        dest.append(cell)
    counts = _COUNTERS.fullmatch(block[-1].strip())
    _need(
        dest is set_items
        and counts
        and len(block[-1]) - len(block[-1].lstrip()) == indent
    )
    for value in counts.groups():
        _bound(value, 2**64 - 1)
    row = {
        "name": name,
        "action": action,
        "seq": sequence,
        "match_clauses": "\n".join(match),
        "set_clauses": "\n".join(set_items),
    }
    note = {
        "state": "clauses_present" if match or set_items else "no_displayed_clauses",
        "packets": counts[1],
        "bytes": counts[2],
    }
    if undefined:
        note["state"] = "continue_undefined"
        # NTC would otherwise retain this marker as a Match clause.
        block = block[:2] + block[3:]
    return (name, int(sequence)), row, note, block


def _mac(value):
    number = int(value.replace(".", ""), 16)
    _need(number and not (number & (1 << 40)), "invalid_value")
    return number


def _group(block, header):
    interface, group, version = header.groups()
    interface_key = _port_key(interface)
    # Restrict interface spellings to the complete names in the verified
    # layouts. A short label cannot establish a second interface identity.
    _need(
        re.match(r"(?:Vlan|Ethernet|GigabitEthernet|BDI)[0-9]", interface),
        "invalid_value",
    )
    group_id = _bound(group, 4095 if version == "2" else 255)
    _need(group == str(group_id), "invalid_value")
    fields = dict.fromkeys(COLUMNS[STANDBY], "")
    fields.update(interface=interface, group=group, version=version or "")
    index = 1
    omitted = None
    local_cells = set()

    def ahead(prefix):
        return index < len(block) and block[index].lstrip().startswith(prefix)

    def take(pattern, *keys):
        nonlocal index
        _need(index < len(block) and block[index][0].isspace())
        # Representation bound for every timer, sequence of digits in a
        # duration, and flag component. This is a local input limit.
        _need(not re.search(r"[0-9]{21}", block[index]), "invalid_value")
        match = re.fullmatch(pattern, block[index].strip())
        _need(match)
        index += 1
        for key, cell in zip(keys, match.groups(), strict=True):
            if key is not None:
                fields[key] = cell or ""
        return match

    def track():
        _need(not fields["track_type"], "ambiguous_output")
        if ahead("Track object "):
            take(
                r"Track (object) ([0-9]+) (?:\(unknown\)|state (Up|Down)(?: decrement ([0-9]+))?)",
                "track_type",
                "track_item",
                "track_state",
                "track_decrement_time",
            )
        else:
            take(
                rf"Track (interface) ({_PORT}) state (Up|Down)(?: decrement ([0-9]+))?",
                "track_type",
                "track_item",
                "track_state",
                "track_decrement_time",
            )

    take(r"State is (Active|Standby|Listen)", "state")
    state = fields["state"]
    if state != "Listen" or (index < len(block) and "state change" in block[index]):
        take(
            r"([0-9]+) state changes?, last state change ([0-9]+y(?:[0-4]?[0-9]|5[0-2])w|[0-9]+w[0-6]d|[0-9]+d(?:[01]?[0-9]|2[0-3])h|[0-9]+:[0-5][0-9]:[0-5][0-9])",
            "state_changes",
            "state_last_change",
        )
        _bound(fields["state_changes"], 2**64 - 1)
    if ahead("Track "):
        track()
    ipv6 = ahead("Link-Local Virtual IPv6 address is ")
    if ipv6:
        _need(version == "2" and state != "Listen")
        local_cells.add(index)
        take(
            rf"Link-Local Virtual IPv6 address is ({_LINK_LOCAL}) \(conf auto EUI64\)",
            "virtual_ip",
        )
        _link_local(fields["virtual_ip"])
    else:
        take(rf"Virtual IP address is ({_IPV4})", "virtual_ip")
        _ipv4(fields["virtual_ip"])
    secondary = []
    while ahead("Secondary virtual IP address "):
        _need(not ipv6)
        take(rf"Secondary virtual IP address ({_IPV4})", "secondary_ips")
        address = fields["secondary_ips"]
        _ipv4(address)
        secondary.append(address)
    _need(
        len({fields["virtual_ip"], *secondary}) == 1 + len(secondary),
        "ambiguous_output",
    )
    fields["secondary_ips"] = "\n".join(secondary)
    take(
        rf"Active virtual MAC address is ({_MAC})(?: \(MAC (?:Not )?In Use\))?",
        "active_virtual_mac",
    )
    address_kind = " IPv6" if ipv6 else ""
    take(
        rf"Local virtual MAC address is ({_MAC}) \(v{version or '1'}{address_kind} default\)",
        "local_virtual_mac",
    )
    _mac(fields["active_virtual_mac"])
    # Only a local MAC explicitly marked default permits the group check.
    prefix = (
        0x000573A00000
        if ipv6
        else (0x00000C9FF000 if version == "2" else 0x00000C07AC00)
    )
    _need(_mac(fields["local_virtual_mac"]) == prefix + group_id, "ambiguous_output")
    take(r"Hello time ([0-9]+) sec, hold time ([0-9]+) sec", "hello_time", "hold_time")
    _need(
        0 < _bound(fields["hello_time"], 65535) <= _bound(fields["hold_time"], 65535),
        "invalid_value",
    )
    if state != "Listen":
        take(r"Next hello sent in [0-9]+\.[0-9]+ secs")
    if ahead("Authentication"):
        # Only the value-free method marker may be skipped. Fail on
        # any trailing value or unknown form before invoking the template.
        _need(
            block[index][0].isspace()
            and block[index].strip() == "Authentication MD5, key-string",
            "unsupported_context",
        )
        omitted = index
        index += 1
    take(
        r"Preemption (enabled|disabled)(?:, delay min [0-9]+ secs(?:, reload [0-9]+ secs)?)?",
        "preemption",
    )
    router_address = _LINK_LOCAL if ipv6 else _IPV4
    for role in ("active", "standby"):
        cell = role + "_router"
        take(
            rf"{role.title()} router is (local|unknown|{router_address})(?:, priority ([0-9]+) \(expires in [0-9]+\.[0-9]+ sec\))?",
            cell,
            cell + "_priority",
        )
        local = fields[cell] == "local"
        _need(local == (state.lower() == role), "ambiguous_output")
        remote = fields[cell] not in ("local", "unknown")
        _need(remote == bool(fields[cell + "_priority"]))
        if remote:
            if ipv6:
                local_cells.add(index - 1)
                _need(
                    _link_local(fields[cell]) != _link_local(fields["virtual_ip"]),
                    "ambiguous_output",
                )
            else:
                _ipv4(fields[cell])
                _need(
                    fields[cell] not in {fields["virtual_ip"], *secondary},
                    "ambiguous_output",
                )
            _bound(fields[cell + "_priority"], 255)
        if role == "active" and ahead("MAC address is "):
            _need(remote)
            take(rf"MAC address is ({_MAC})", "active_router_mac")
            _mac(fields["active_router_mac"])
    _need(
        fields["active_router"] == "unknown"
        or fields["active_router"] != fields["standby_router"],
        "ambiguous_output",
    )
    configured = take(
        r"Priority ([0-9]+)(?: \((?:configured|default) ([0-9]+)\))?", "priority", None
    )[2]
    if configured:
        _bound(configured, 255)
    _bound(fields["priority"], 255)
    if ahead("Track "):
        track()
    take(
        rf'(?:Group name|IP redundancy name) is "({_LABEL})" \(default\)', "group_name"
    )
    if fields["track_type"] == "object":
        _bound(fields["track_item"], 2**32 - 1)
    if fields["track_type"] == "interface":
        _port_key(fields["track_item"])
    if fields["track_decrement_time"]:
        _bound(fields["track_decrement_time"], 255)
    if ahead("FLAGS: "):
        take(r"FLAGS: ([0-9]+/[0-9]+)", "flags")
    _need(index == len(block))
    cleaned = [v for n, v in enumerate(block) if n != omitted]
    note = {
        "state": state.lower(),
        "display_sha256": hashlib.sha256("\n".join(cleaned).encode()).hexdigest(),
    }
    approved = [
        line for i, line in enumerate(block) if i != omitted and i not in local_cells
    ]
    return (interface_key, group_id), fields, note, approved


def _read(dataset, body):
    _need(type(dataset) is str and dataset in TEMPLATES, "unsupported_dataset")
    _need(type(body) is bytes and body.strip(), "empty_output")
    _need(len(body) <= 4 << 20, "output_limit")
    try:
        text = body.decode("ascii").replace("\r\r\n", "\n").replace("\r\n", "\n")
    except UnicodeError:
        raise ValueError("invalid_encoding") from None
    _need(not re.search(r"[^\x20-\x7e\t\n]", text), "unsupported_control")
    lines = []
    for line in text.split("\n"):
        _need(len(line) <= 4096, "line_too_long")
        if line.strip():
            lines.append(line.rstrip())
    _need(lines, "empty_output")
    pattern, decoder = (_MAP, _policy) if dataset == MAP else (_GROUP, _group)
    boundaries = [
        (i, found) for i, line in enumerate(lines) if (found := pattern.fullmatch(line))
    ]
    _need(boundaries and boundaries[0][0] == 0, "unrecognized_output")
    seen = set()
    expected, notes, approved = [], [], []
    for pos, (start, header) in enumerate(boundaries):
        end = boundaries[pos + 1][0] if pos + 1 < len(boundaries) else len(lines)
        key, row, note, selected = decoder(lines[start:end], header)
        _need(key not in seen, "ambiguous_output")
        seen.add(key)
        expected.append(row)
        notes.append(note)
        approved.extend(selected)
    rows = _native(dataset, approved)
    _need(len(rows) == len(expected))
    if dataset == STANDBY:
        # The pinned template's greedy prefix retains only the last digit
        # of a multi-digit change count. Recheck against the anchored source
        # field before restoring the full displayed value, never the reverse.
        for row, cells in zip(rows, expected, strict=True):
            if ":" in cells["virtual_ip"]:
                # The pinned template supports IPv4 only. Its input excludes
                # precisely the validated link-local line and any IPv6 peer.
                # Never feed rewritten address text to the upstream parser.
                projected = ["virtual_ip"]
                for key in ("active_router", "standby_router"):
                    if ":" in cells[key]:
                        projected.extend((key, key + "_priority"))
                for key in projected:
                    _need(row[key] == "")
                    row[key] = cells[key]
            full = cells["state_changes"]
            if len(full) > 1 and row["state_changes"] == full[-1]:
                row["state_changes"] = full
    _need(rows == expected)
    return rows, notes


def parse(dataset, body):
    """Reconstruct all eligible rows of a single recorded response."""
    return _read(dataset, body)[0]


def annotations(dataset, body, rows):
    """Report additional observations only when all projected rows match."""
    current, notes = _read(dataset, body)
    _need(current == rows)
    return notes
