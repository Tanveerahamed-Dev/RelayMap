"""Offline, single-command IOS OSPFv2 interface sections. No neighbor reader.

Column names are Cisco Genie's named capture groups. Keep the printed
values and distinguish fields not displayed from reported zero counts.
"""

import ipaddress
import re
from collections import deque

from .archive_reader import MAX_LINE, sha
from .catalog import _REJECTION, PAGER

DATASET = "ospf_interfaces"
COLUMNS = (
    "interface",
    "enable",
    "line_protocol",
    "address",
    "intf_id",
    "area",
    "pid",
    "router_id",
    "interface_type",
    "cost",
    "delay",
    "state",
    "priority",
    "dr_router_id",
    "dr_ip_addr",
    "bdr_router_id",
    "bdr_ip_addr",
    "hello",
    "dead",
    "wait",
    "retransmit",
    "nbr_count",
    "adj_nbr_count",
    "sup",
)
_RECORDED = "f2ced907990c666231fb31ff84729b2ac596f4e7c61f291b4ed66d73d29c9bb5"
_NUM = r"(?:0|[1-9][0-9]{0,9})"
# Bounded spellings seen in these layouts. Reject padded numeric components
# rather than guessing whether two device interface spellings are aliases.
_STEM = (
    r"(?:Ethernet|GigabitEthernet|TenGigabitEthernet|Loopback|Port-channel|Tunnel|Vlan)"
)
_NAME = rf"{_STEM}{_NUM}(?:[./:]{_NUM}){{0,12}}"
_IP = r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}"
_TITLE = re.compile(
    rf"({_NAME}) is (up|down|administratively down), line protocol is (up|down)( \(connected\))?"
)
_NETWORK = re.compile(
    rf"Internet Address ({_IP}/[0-9]{{1,2}})(?:, Interface ID ({_NUM}))?, Area ({_NUM}|{_IP})(?:, Attached via (Network Statement|Interface Enable))?"
)
_UNNUMBERED = re.compile(
    rf"Interface is (unnumbered), Interface ID ({_NUM}), Area ({_NUM}|{_IP})"
)
_PROCESS = re.compile(
    rf"Process ID ({_NUM}), Router ID ({_IP}), Network Type (POINT_TO_POINT|BROADCAST|LOOPBACK), Cost: ({_NUM})"
)
_TRANSMIT = re.compile(
    rf"Transmit Delay is ({_NUM}) sec, State (DR|BDR|DROTHER|DOWN|POINT_TO_POINT)(?:, Priority ({_NUM}))?"
)
_TIMERS = re.compile(
    rf"Timer intervals configured, Hello ({_NUM}), Dead ({_NUM}), Wait ({_NUM}), Retransmit ({_NUM})"
)
_NEXT = r"0x[0-9A-Fa-f]{1,16}\([0-9]{1,10}\)"
_PASSIVE = "No Hellos (Passive interface)"
_REPAIR = (
    "Can be protected by per-prefix Loop-Free FastReroute",
    "Can be used for per-prefix Loop-Free FastReroute repair paths",
    "Not Protected by per-prefix TI-LFA",
)


def identify(family, name):
    return (
        family in ("cisco@ios", "cisco@ios-xe")
        and isinstance(name, str)
        and 0 < len(name) <= 1024
        and name.isascii()
        and sha(name.encode("ascii")) == _RECORDED
    )


def _need(value, reason="incomplete_ospf_interface"):
    if not value:
        raise ValueError(reason)


def _take(lines, expression):
    _need(lines)
    match = re.fullmatch(expression, lines.popleft())
    _need(match)
    return tuple(v or "" for v in match.groups())


def _literal(lines, label):
    _need(lines and lines.popleft() == label)


def _ip(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError("invalid_value") from None
    _need(not address.is_unspecified, "invalid_value")
    return address


def _address(value, network=None):
    # Area and router identifiers can look like addresses. Only apply these
    # restrictions to observed interface addresses and borrowed addresses.
    candidate = _ip(value)
    _need(
        not candidate.is_multicast and int(candidate) != 2**32 - 1,
        "invalid_value",
    )
    if network is not None:
        _need(candidate in network, "ospf_role_mismatch")
        if network.prefixlen < 31:
            _need(
                candidate not in (network.network_address, network.broadcast_address),
                "invalid_value",
            )


def _port(label):
    _need(len(label) <= 96, "invalid_value")
    if label.startswith("Vlan"):
        tag = label[4:]
        _need(tag.isdecimal() and 1 <= int(tag) <= 4094, "invalid_value")
    for component in re.findall(r"[0-9]+", label):
        _need(int(component) < 2**32, "invalid_value")


def _assignment(lines, row):
    loan = None
    if lines and lines[0].startswith("Interface is "):
        row["address"], row["intf_id"], row["area"] = _take(lines, _UNNUMBERED)
        source, borrowed = _take(lines, rf"Using address of ({_NAME}) \(({_IP})\)")
        _port(source)
        _need(source.casefold() != row["interface"].casefold(), "ospf_role_mismatch")
        _address(borrowed)
        loan = (source.casefold(), borrowed)
        attached = ""
    else:
        row["address"], row["intf_id"], row["area"], attached = _take(lines, _NETWORK)
        address, prefix = row["address"].split("/")
        _ip(address)
        _need(0 < int(prefix) <= 32 and str(int(prefix)) == prefix, "invalid_value")
        _address(address, ipaddress.IPv4Interface(row["address"]).network)
    if "." in row["area"]:
        if row["area"] != "0.0.0.0":
            _ip(row["area"])
    else:
        _need(int(row["area"]) < 2**32, "invalid_value")
    if row["intf_id"]:
        _need(int(row["intf_id"]) < 2**32, "invalid_value")
        _need(not attached)
        _take(lines, r"Attached via (?:Network Statement|Interface Enable)")
    else:
        _need(attached)
    row["pid"], row["router_id"], row["interface_type"], row["cost"] = _take(
        lines, _PROCESS
    )
    _ip(row["router_id"])
    if loan:
        _need(
            row["interface_type"] == "POINT_TO_POINT" and row["line_protocol"] == "down"
        )
    _need(
        1 <= int(row["pid"]) <= 65535 and 1 <= int(row["cost"]) <= 65535,
        "invalid_value",
    )
    _literal(lines, "Topology-MTID Cost Disabled Shutdown Topology Name")
    _literal(lines, "0 " + row["cost"] + " no no Base")
    if (
        lines
        and lines[0] == "Enabled by interface config, including secondary ip addresses"
    ):
        lines.popleft()
    return loan


def _designated(lines, row):
    if row["state"] == "DOWN":
        _literal(lines, "No designated router on this network")
        _literal(lines, "No backup designated router on this network")
        return
    row["dr_router_id"], row["dr_ip_addr"] = _take(
        lines, rf"Designated Router \(ID\) ({_IP}), Interface address ({_IP})"
    )
    if lines and lines[0] == "No backup designated router on this network":
        lines.popleft()
    else:
        row["bdr_router_id"], row["bdr_ip_addr"] = _take(
            lines,
            rf"Backup Designated router \(ID\) ({_IP}), Interface address ({_IP})",
        )
        _need(row["bdr_router_id"] != row["dr_router_id"])
        _need(row["bdr_ip_addr"] != row["dr_ip_addr"], "ospf_role_mismatch")
    for field in ("dr_router_id", "bdr_router_id"):
        if row[field]:
            _ip(row[field])
    local = ipaddress.IPv4Interface(row["address"])
    for face in ("dr", "bdr"):
        address = row[face + "_ip_addr"]
        if address:
            _address(address, local.network)
        own = row["state"] == face.upper()
        _need(
            own == (row[face + "_router_id"] == row["router_id"])
            and own == (address == str(local.ip))
            and (not own or row["priority"] != "0"),
            "ospf_role_mismatch",
        )


def _flood(lines):
    _literal(lines, "Supports Link-local Signaling (LLS)")
    _literal(lines, "Cisco NSF helper support enabled")
    _literal(lines, "IETF NSF helper support enabled")
    if lines and lines[0] == "Prefix-suppression is enabled":
        lines.popleft()
    if lines and lines[0] == _REPAIR[0]:
        for notice in _REPAIR:
            _literal(lines, notice)
    (idx,) = _take(
        lines, rf"Index ({_NUM}/{_NUM}(?:/{_NUM})?), flood queue length {_NUM}"
    )
    (positions,) = _take(lines, rf"Next ({_NEXT}/{_NEXT}(?:/{_NEXT})?)")
    _need(idx.count("/") == positions.count("/"))
    for label in (
        rf"Last flood scan length is ({_NUM}), maximum is ({_NUM})",
        rf"Last flood scan time is ({_NUM}) msec, maximum is ({_NUM}) msec",
    ):
        last, maximum = _take(lines, label)
        _need(int(last) <= int(maximum), "ospf_counter_mismatch")


def _adjacent(lines, row):
    row["nbr_count"], row["adj_nbr_count"] = _take(
        lines, rf"Neighbor Count is ({_NUM}), Adjacent neighbor count is ({_NUM})"
    )
    count = int(row["adj_nbr_count"])
    # Bound the printed count independently of the number of listed peers.
    # This is a local review limit, not a device capacity claim.
    _need(int(row["nbr_count"]) <= 65535, "invalid_value")
    _need(
        count <= int(row["nbr_count"]) and len(lines) == count + 1,
        "ospf_counter_mismatch",
    )
    neighbors = set()
    for _ in range(count):
        router, who = _take(
            lines,
            rf"Adjacent with neighbor ({_IP})(?: \(((?:Backup )?Designated Router)\))?",
        )
        _ip(router)
        _need(router not in neighbors, "ambiguous_ospf_neighbor")
        _need(router != row["router_id"], "ospf_role_mismatch")
        neighbors.add(router)
        for field, label in (
            ("dr_router_id", "Designated Router"),
            ("bdr_router_id", "Backup Designated Router"),
        ):
            _need((who == label) == (row[field] == router), "ospf_role_mismatch")
    (row["sup"],) = _take(lines, rf"Suppress hello for ({_NUM}) neighbor\(s\)")
    # The supported adjacency records have no hello-suppression markers.
    _need(row["sup"] == "0", "ospf_counter_mismatch")


def _section(head, lines, final, loans):
    row = dict.fromkeys(COLUMNS, "")
    interface, link, protocol, connected = head
    row.update(interface=interface, enable=link.split()[-1], line_protocol=protocol)
    _need(link == "up" or protocol == "down", "ospf_role_mismatch")
    _need(not connected or protocol == "up", "ospf_role_mismatch")
    loan = _assignment(lines, row)
    if loan:
        loans.append(loan)
    if row["interface_type"] == "LOOPBACK":
        _need(protocol == "up")
        _literal(lines, "Loopback interface is treated as a stub Host")
        return row, "loopback"
    row["delay"], row["state"], row["priority"] = _take(lines, _TRANSMIT)
    _need((protocol == "down") == (row["state"] == "DOWN"), "ospf_role_mismatch")
    if row["interface_type"] == "BROADCAST":
        _need(
            row["state"] != "POINT_TO_POINT"
            and row["priority"]
            and int(row["priority"]) <= 255
        )
        _designated(lines, row)
    else:
        _need(row["state"] in ("POINT_TO_POINT", "DOWN") and not row["priority"])
    row["hello"], row["dead"], row["wait"], row["retransmit"] = _take(lines, _TIMERS)
    # The accepted layout uses positive whole seconds, with a local bound.
    _need(
        all(
            1 <= int(row[k]) <= 65535
            for k in ("hello", "dead", "wait", "retransmit", "delay")
        ),
        "invalid_value",
    )
    _take(lines, rf"oob-resync timeout {_NUM}")
    passive = bool(lines and lines[0] == _PASSIVE)
    if passive:
        lines.popleft()
    if protocol == "down":
        # A bare timeout at EOF might be a truncated reply. Require the
        # explicit passive line or the next independently checked section.
        _need(passive or not final, "ospf_boundary_unconfirmed")
        return row, "down"
    if not passive:
        _take(lines, r"Hello due in [0-9]{2}:[0-5][0-9]:[0-5][0-9]")
    _flood(lines)
    _adjacent(lines, row)
    if passive:
        _need(row["nbr_count"] == "0", "ospf_role_mismatch")
    return row, "passive" if passive else "adjacency_table"


def _read(body):
    if type(body) is not bytes or len(body) > MAX_LINE:
        raise ValueError("response_limit")
    if not body.strip(b" \r\n\t"):
        raise ValueError("empty_output")
    if PAGER.search(body):
        raise ValueError("pager")
    try:
        # Consume at most one approved line ending. A second replacement
        # would accidentally erase an additional carriage return.
        source = re.sub(r"\r{1,2}\n", "\n", body.decode("utf8"))
    except UnicodeError:
        raise ValueError("invalid_encoding") from None
    if _REJECTION.search(source):
        raise ValueError("command_rejected")
    if re.search(r"[^\x20-\x7e\n\t]", source):
        raise ValueError("unsupported_control")
    names = set()
    sections = []
    for raw in source.split("\n"):
        if len(raw) > 4096:
            raise ValueError("line_too_long")
        line = " ".join(raw.split())
        if not line:
            continue
        head = _TITLE.fullmatch(line)
        if head:
            _port(head[1])
            key = head[1].casefold()
            _need(key not in names, "ambiguous_ospf_interface")
            names.add(key)
            sections.append((head.groups(), deque()))
        else:
            _need(sections, "unrecognized_output")
            sections[-1][1].append(line)
    _need(sections, "unrecognized_output")
    rows = []
    notes = []
    loans = []
    recorded_addresses = {}
    ids = set()
    routers = {}
    for i, (head, lines) in enumerate(sections, 1):
        row, state = _section(head, lines, i == len(sections), loans)
        _need(not lines, "unrecognized_output")
        owner = routers.setdefault(row["pid"], row["router_id"])
        _need(owner == row["router_id"], "ambiguous_ospf_process")
        if row["intf_id"]:
            _need(row["intf_id"] not in ids, "ambiguous_ospf_interface")
            ids.add(row["intf_id"])
        recorded_addresses[row["interface"].casefold()] = row["address"].partition("/")[
            0
        ]
        rows.append(row)
        notes.append({"state": state})
    # A missing donor is possible. Different claims for the same name or
    # disagreement with a visible donor prevent a trustworthy projection.
    for name, address in loans:
        _need(
            recorded_addresses.setdefault(name, address) == address,
            "ospf_role_mismatch",
        )
    return rows, notes


def parse(body):
    return _read(body)[0]


def annotations(body, rows):
    expected, notes = _read(body)
    _need(expected == rows, "recorded_cell_mismatch")
    return notes
