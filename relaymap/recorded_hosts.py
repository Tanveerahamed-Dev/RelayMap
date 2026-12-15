"""Offline-only IOS host lookup displays. Never resolve a name or open a socket.

These are observations from the saved display. The resolver, classic host
and DNS record roles have independent cells. See docs/recorded-hosts.md.
"""

import hashlib
import ipaddress
import re

DATASET = "host_lookup"
_REQUEST = "99c1c7ccb4d0aaa5d8cc2858e7e1a93677931ef94b2769d7d66dd1da5d880780"
# Preserve Cisco's printed classic labels and the Genie capture names.
# Both layouts have a type column, normalized to the same lowercase key.
COLUMNS = (
    "default_domain",
    "name_servers",
    "Name/address lookup",
    "Name lookup view",
    "Host",
    "Port",
    "Flags",
    "Age",
    "type",
    "Address(es)",
    "name",
    "ttl",
    "class",
    "data",
)

_VIEW = "Name lookup view: Global"
_DOMAIN = "Default domain is "
_METHOD = "Name/address lookup uses "
_SERVERS = "Name servers are "
_CLASSIC = "Host                      Port  Flags      Age Type   Address(es)"
_RECORDS = "NAME  TTL  CLASS   TYPE      DATA/ADDRESS"
# Complete reviewed flag legends including the table heading. The grid
# itself must also have the original, verified column starts.
_LEGENDS = {
    "ae09188cb3d7c6688af40b940d29204c33e42ff91df12593d1d2377bdb25ed88",
    "46e1691cabe98f217d5c031ad6ca90f279e29359397160a1906f27d88aaabb0d",
}
_LABEL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
_CONTINUATION = re.compile(r" {54}([0-9.]{7,15})")
_BROADCAST = "255.255.255.255"


def identify(family, name):
    """Match the entire approved saved spelling on its supported families."""
    return (
        family in ("cisco@ios", "cisco@ios-xe")
        and type(name) is str
        and 0 < len(name) <= 64
        and name.isascii()
        and hashlib.sha256(name.encode("ascii")).hexdigest() == _REQUEST
    )


def _need(value, code="unconfirmed_host_display"):
    if not value:
        raise ValueError(code)


def _label(name):
    # A printed alias can contain an underscore. Acceptance here does not
    # make it a DNS host name, a valid network target, or a trusted identity.
    _need(
        0 < len(name) <= 253 and all(_LABEL.fullmatch(p) for p in name.split(".")),
        "invalid_value",
    )


def _address(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError("invalid_value") from None
    _need(0 < ip.packed[0] < 224 and not ip.is_loopback, "invalid_value")


def _resolver(header, classic):
    row = dict.fromkeys(COLUMNS, "")
    index = 0
    if header and header[0] == _VIEW:
        _need(classic)
        row["Name lookup view"] = "Global"
        index += 1
    _need(index < len(header) and header[index].startswith(_DOMAIN))
    name = header[index][len(_DOMAIN) :]
    if name == "not set":
        state = "resolver_domain_unset"
    else:
        _need(name.casefold() not in ("not", "set"), "invalid_value")
        _label(name)
        row["default_domain"] = name
        state = "resolver_settings"
    index += 1
    method = ""
    if classic:
        _need(index < len(header) and header[index].startswith(_METHOD))
        method = header[index][len(_METHOD) :]
        _need(method in ("static mappings", "domain service"))
        row["Name/address lookup"] = method
        index += 1
    if not classic or method == "domain service":
        _need(index < len(header) and header[index].startswith(_SERVERS))
        entries = header[index][len(_SERVERS) :].split(", ")
        _need(len(entries) == len(set(entries)), "ambiguous_host_display")
        for value in entries:
            if value == _BROADCAST:
                _need(classic and len(entries) == 1)
            else:
                _address(value)
        row["name_servers"] = "\n".join(entries)
        index += 1
    if classic:
        legend = "\n".join(" ".join(line.split()) for line in header[index:])
        _need(hashlib.sha256(legend.encode("ascii")).hexdigest() in _LEGENDS)
    else:
        _need(header[index:] == [_RECORDS, "-" * 41])
    return row, {"state": state}


def _classic_rows(lines):
    rows = []
    seen = set()
    addresses = []
    for line in lines:
        if line.startswith(" "):
            continuation = _CONTINUATION.fullmatch(line)
            _need(rows and continuation, "orphan_host_address")
            _address(continuation[1])
            _need(len(addresses) < 8, "unsupported_host_layout")
            _need(continuation[1] not in addresses, "ambiguous_host_display")
            addresses.append(continuation[1])
            rows[-1]["Address(es)"] = "\n".join(addresses)
            continue
        cells = line.split()
        _need(len(cells) == 7)
        alias, port, perm, ok, age, kind, ip = cells
        _label(alias)
        _need(
            len(alias) <= 25 and alias.casefold() not in seen, "ambiguous_host_display"
        )
        seen.add(alias.casefold())
        _need((port, perm, ok, kind) == ("None", "(perm,", "OK)", "IP"))
        _need(re.fullmatch(r"0|[1-9][0-9]?", age), "invalid_value")
        _address(ip)
        _need(line == f"{alias:<26}None  (perm, OK){age:>3}   IP    {ip}")
        row = dict.fromkeys(COLUMNS, "")
        row.update(Host=alias, Port=port, Flags=perm + " " + ok, Age=age, type=kind)
        row["Address(es)"] = ip
        addresses = [ip]
        rows.append(row)
    return rows, [{"state": "classic_host"} for _ in rows]


def _record_rows(lines):
    rows, notes, seen = [], [], set()
    ttl_by_key = {}
    for line in lines:
        parts = line.split()
        _need(len(parts) == 5)
        name, ttl, cls, kind, data = parts
        _label(name)
        _need(
            re.fullmatch(r"0|[1-9][0-9]{0,9}", ttl) and int(ttl) < 2**31,
            "invalid_value",
        )
        _need(cls == "IN" and kind in ("A", "PTR"))
        if kind == "A":
            _address(data)
        else:
            suffix = ".in-addr.arpa"
            _need(name.casefold().endswith(suffix))
            _address(".".join(reversed(name[: -len(suffix)].split("."))))
            _label(data)
        key = (name.casefold(), cls, kind)
        _need(ttl_by_key.setdefault(key, ttl) == ttl, "ambiguous_host_display")
        identity = (*key, data.casefold())
        _need(identity not in seen, "ambiguous_host_display")
        seen.add(identity)
        row = dict.fromkeys(COLUMNS, "")
        row.update(name=name, ttl=ttl, type=kind, data=data)
        row["class"] = cls
        rows.append(row)
        notes.append({"state": "address_record" if kind == "A" else "pointer_record"})
    return rows, notes


def _read(body):
    _need(type(body) is bytes and body, "empty_output")
    _need(len(body) <= 4 << 20, "response_limit")
    normalized = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not re.search(rb"[^\x20-\x7e\n\t]", normalized), "unsupported_control")
    lines = []
    for line in normalized.decode("ascii").strip("\n").split("\n"):
        _need(len(line) <= 4096, "line_too_long")
        lines.append(line.rstrip(" "))
        _need(len(lines) <= 65536, "response_limit")
    _need(any(lines), "empty_output")
    headings = [i for i, line in enumerate(lines) if line in (_CLASSIC, _RECORDS)]
    _need(len(headings) == 1, "unconfirmed_host_heading")
    first = headings[0]
    classic = lines[first] == _CLASSIC
    start = first + (1 if classic else 2)
    prefix = [line for line in lines[:start] if line]
    resolver, note = _resolver(prefix, classic)
    rows, notes = (_classic_rows if classic else _record_rows)(lines[start:])
    return [resolver, *rows], [note, *notes]


def parse(body):
    """A complete resolver observation is distinct from a displayed host."""
    return _read(body)[0]


def annotations(body, rows):
    """Require the same resolver, host spellings and physical address order."""
    expected, notes = _read(body)
    _need(expected == rows, "host_projection_mismatch")
    return notes
