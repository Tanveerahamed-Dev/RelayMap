"""Replay bounded, previously attributed IOS IPv4 multicast route displays.

No request builder or device transport. See docs/recorded-mroute.md for
field identities, the local extension and unsupported response states.
"""

import hashlib
import io
import ipaddress
import re
from functools import lru_cache
from importlib.resources import files

import textfsm

DATASET = "multicast_routes"
TEMPLATE = "cisco_ios_show_ip_mroute.textfsm"
TEMPLATES = {DATASET: TEMPLATE}
_TEMPLATE_SHA256 = "704932eae52e59bc4ef7eb2401f60cb193aa0bd0fb3ffe9e841a2a19818c8799"
_REQUEST_SHA256 = "3d160f22ea2c5757dbcc9699cd8b5d38e894b658788cdf08d018f499978feffe"
COLUMNS = (
    "multicast_source_ip",
    "multicast_group_ip",
    "up_time",
    "expiration_time",
    "rendezvous_point",
    "flags",
    "incoming_interface",
    "reverse_path_forwarding_neighbour_ip",
    "registering",
    "outgoing_interface",
    "forward_mode",
    "outgoing_multicast_up_time",
    "outgoing_multicast_expiration_time",
)
_LISTS = COLUMNS[9:]

# Each digest represents a complete supported legend including its title,
# timer labels and interface headings. Horizontal spacing is normalized.
# Never search for route-looking lines inside an unrecognized preamble.
_LEGENDS = {
    "9c6ebf0782469637ef08352dabe7dd341e309e3c7107698204ab255a0e7b7c49",
    "e57ae8add7450667b237bea0ddd86afce42686c3499e09b0d82f203d9587d79b",
    "c5f117371835698b2fde3529826dec8c5dfe9ac5fca5b82516d580d4ba1fca6e",
    "a634010b4844ebc033f049328fc2c1a6b68f39cbefa4ca690e105570765ce233",
}
_DISABLED = "IP Multicast Forwarding is not enabled."
_LIST = "  Outgoing interface list:"
_MIXED = "Forward/Sparse-Dense"
_IP = r"[0-9.]{7,15}"
_TIME = r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
_AGE = rf"(?:{_TIME}|[1-9][0-9]{{0,3}}d:?(?:[01]?[0-9]|2[0-3])h)"
_INTERFACE = (
    r"(?:Vlan|Loopback|Tunnel|GigabitEthernet|FastEthernet|Ethernet)"
    r"[0-9]{1,10}(?:/[0-9]{1,10}){0,7}(?:\.[0-9]{1,10})?"
)
_HEADER = re.compile(
    rf"\((\*|{_IP}), ({_IP})\), ({_AGE})/({_TIME}|stopped)"
    rf"(?:, RP ({_IP}))?, flags: ([A-Za-z]{{1,40}})"
)
_INCOMING = re.compile(
    rf"  Incoming interface: (Null|{_INTERFACE}), RPF nbr ({_IP})(?:, (Registering))?"
)
_OUTGOING = re.compile(
    rf"    ({_INTERFACE}), (Forward/(?:Dense|Sparse)|{_MIXED}), ({_AGE})/({_TIME})"
)


def identify(family, name):
    """The complete approved filtered spelling is specific to two families."""
    return (
        family in ("cisco@ios", "cisco@ios-xe")
        and type(name) is str
        and 0 < len(name) <= 64
        and name.isascii()
        and hashlib.sha256(name.encode("ascii")).hexdigest() == _REQUEST_SHA256
    )


def _need(ok, reason="incomplete_output"):
    if not ok:
        raise ValueError(reason)


def _address(value, *, multicast=False, allow_zero=False):
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError("invalid_value") from None
    if allow_zero and ip.is_unspecified:
        return
    # Retain explicit zero only in the two observed sentinel positions.
    # The other unicast roles exclude this-network, loopback and reserved space.
    first = ip.packed[0]
    if multicast:
        _need(ip.is_multicast and value != "224.0.0.0", "invalid_value")
    else:
        _need(0 < first < 224 and first != 127, "invalid_value")


def _interface(value):
    for number in re.findall("[0-9]+", value):
        _need(str(int(number)) == number and int(number) < 2**32, "invalid_value")
    if value.startswith("Vlan"):
        vlan = value.removeprefix("Vlan")
        _need(vlan.isdigit() and 1 <= int(vlan) <= 4094, "invalid_value")
    if value.startswith(("Loopback", "Tunnel")):
        _need("/" not in value and "." not in value, "invalid_value")


@lru_cache(maxsize=1)
def _source():
    try:
        data = files("ntc_templates").joinpath("templates", TEMPLATE).read_bytes()
    except (OSError, ImportError):
        raise ValueError("template_unavailable") from None
    _need(hashlib.sha256(data).hexdigest() == _TEMPLATE_SHA256, "template_unavailable")
    return data.decode("utf8")


def _corroborate(sections, expected):
    """Verify all native cells, preserving the exact position of any extension."""
    try:
        fsm = textfsm.TextFSM(io.StringIO(_source()))
        native = fsm.ParseTextToDicts("\n".join(sections))
    except (textfsm.TextFSMError, textfsm.TextFSMTemplateError):
        raise ValueError("unrecognized_output") from None
    _need(tuple(k.lower() for k in fsm.header) == COLUMNS, "template_unavailable")
    _need(len(native) == len(expected))
    for entry, cells in zip(native, expected, strict=True):
        _need(type(entry) is dict and tuple(entry) == tuple(fsm.header))
        row = {name.lower(): val for name, val in entry.items()}
        for name in COLUMNS[:9]:
            _need(row[name] == cells[name])
        # The pinned template recognizes Sparse and Dense individually.
        # The separate, fully validated Sparse-Dense lines are never rewritten
        # to claim either one. Corroborate the remaining list elements in order.
        for name in _LISTS:
            _need(
                row[name]
                == [
                    value
                    for value, mode in zip(
                        cells[name], cells["forward_mode"], strict=True
                    )
                    if mode != _MIXED
                ]
            )


def _table(lines, allowed):
    """Each route owns precisely one incoming line and one outgoing list."""
    seen = set()
    items = []
    material = []
    at = 0
    while at < len(lines):
        _need(at + 3 <= len(lines))
        heading = _HEADER.fullmatch(lines[at])
        incoming = _INCOMING.fullmatch(lines[at + 1])
        label = lines[at + 2]
        _need(heading and incoming and label in (_LIST, _LIST + " Null"))
        values = (*heading.groups(""), *incoming.groups(""))
        row = dict(zip(COLUMNS[:9], values, strict=True))
        source, group, _, _, rp, flags, port, neighbor, registering = values
        _address(group, multicast=True)
        if source == "*":
            _need(rp and not registering)
            _address(rp, allow_zero=True)
        else:
            _need(not rp)
            _address(source)
        _need(set(flags) <= allowed and len(set(flags)) == len(flags), "invalid_value")
        _address(neighbor, allow_zero=True)
        if port != "Null":
            _interface(port)
        _need((source, group) not in seen, "ambiguous_output")
        seen.add((source, group))
        material.extend(lines[at : at + 3])
        at += 3
        row.update({name: [] for name in _LISTS})
        if label == _LIST:
            ports = set()
            while at < len(lines) and not lines[at].startswith("("):
                outgoing = _OUTGOING.fullmatch(lines[at])
                _need(outgoing)
                interface, mode, *_ = outgoing.groups()
                _interface(interface)
                _need(interface not in ports, "ambiguous_output")
                ports.add(interface)
                for name, value in zip(_LISTS, outgoing.groups(), strict=True):
                    row[name].append(value)
                if mode != _MIXED:
                    material.append(lines[at])
                at += 1
            _need(ports)
        items.append(row)
    _need(items, "multicast_header_only")
    _corroborate(material, items)
    result, notes = [], []
    for row in items:
        if not row["outgoing_interface"]:
            state = "null_outgoing_list"
        elif _MIXED in row["forward_mode"]:
            state = "sparse_dense_list"
        else:
            state = "outgoing_list"
        notes.append({"state": state})
        for name in _LISTS:
            row[name] = "\n".join(row[name])
        result.append(row)
    return result, notes


def _read(body):
    _need(type(body) is bytes and body, "empty_output")
    _need(len(body) <= 4 << 20, "response_limit")
    normalized = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not re.search(rb"[^\x20-\x7e\n]", normalized), "unsupported_control")
    lines = []
    for raw in normalized.decode("ascii").split("\n"):
        _need(len(raw) <= 4096, "line_too_long")
        if raw.rstrip():
            lines.append(raw.rstrip())
            _need(len(lines) <= 65536, "response_limit")
    _need(lines, "empty_output")
    disabled = lines[0] == _DISABLED
    start = int(disabled)
    end = next((n for n, line in enumerate(lines) if line.startswith("(")), len(lines))
    _need(12 <= end - start <= 16, "unrecognized_output")
    legend = "\n".join(" ".join(line.split()) for line in lines[start:end])
    _need(
        hashlib.sha256(legend.encode("ascii")).hexdigest() in _LEGENDS,
        "unrecognized_output",
    )
    if disabled:
        _need(end == len(lines), "ambiguous_output")
        raise ValueError("multicast_forwarding_disabled")
    flags = set(
        re.findall(r"\b([A-Za-z]) - ", legend.partition("Outgoing interface flags:")[0])
    )
    return _table(lines[end:], flags)


def parse(body):
    """Return the complete supported projection or a fixed, value-free hold."""
    return _read(body)[0]


def annotations(body, rows):
    """Keep list context attached to the response and row ordering."""
    actual, context = _read(body)
    _need(actual == rows, "multicast_projection_mismatch")
    return context
