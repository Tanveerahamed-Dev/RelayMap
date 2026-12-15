"""Offline process and routing-information-source observations for saved IOS replies.

Only a complete, unscoped request fingerprint is eligible. No name lookup,
transport, configuration projection or inferred adjacency. The registered
captures and projection boundaries are documented in docs/recorded-protocols.md.
"""

import ipaddress
import re
from collections import deque

from .archive_reader import MAX_LINE, sha
from .catalog import _REJECTION, PAGER

DATASET = "routing_protocols"
COLUMNS = (
    "protocol",
    "pid",
    "router_id",
    "max",
    "areas",
    "normal",
    "stub",
    "nssa",
    "num",
    "external",
    "internal",
    "local",
    "update_interval",
    "next_update",
    "invalid_interval",
    "holddown_interval",
    "flush_interval",
)
SOURCE_COLUMNS = ("gateway", "distance", "last_update")
_NORMAL = "a9dabe8c199ab64abac32dd1e232e92969f0b7cd9e89cee71ef683090471bdea"
_LEGACY = "240dc059ba76104c62d2ee5afae3584a36963a8ced06e2f560f2f0db1c918d2e"
_BANNER = "*** IP Routing is NSF aware ***"
_START = "Routing Protocol is "
_NUMBER = r"(?:0|[1-9][0-9]{0,9})"
_ID = re.compile(
    rf'Routing Protocol is "(ospf|bgp|rip|application|eigrp)(?: ({_NUMBER}))?"'
)
_CLOCK = r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
_AGE = re.compile(
    rf"(?:{_CLOCK}|[1-9][0-9]{{0,4}}d(?:[01]?[0-9]|2[0-3])h|[1-9][0-9]{{0,4}}w[0-6]d)"
)
_PORT = re.compile(
    rf"(?:Ethernet|GigabitEthernet){_NUMBER}(?:/{_NUMBER}){{0,5}}(?:\.{_NUMBER})?"
    rf"|(?:Loopback|Tunnel|Vlan){_NUMBER}|VoIP-Null0"
)
_PREFIX = r"[0-9.]{7,15}"
_SOURCES = "  Routing Information Sources:"
_GATEWAY = "    Gateway         Distance      Last Update"
_NEIGHBORS = "Address FiltIn FiltOut DistIn DistOut Weight RouteMap"
_PASSIVE = "Passive Interface(s):"
_NETWORKS = "Routing for Networks:"
_PREFERENCES = re.compile(rf"Distance: internal ({_NUMBER}) external ({_NUMBER})")


def identify(family, name):
    if (
        family not in ("cisco@ios", "cisco@ios-xe")
        or type(name) is not str
        or not 0 < len(name) <= 96
        or not name.isascii()
    ):
        return False
    digest = sha(name.encode("ascii"))
    return digest == _NORMAL or (family == "cisco@ios" and digest == _LEGACY)


def _need(value, code="incomplete_protocol_display"):
    if not value:
        raise ValueError(code)


def _numeric(value, lower=0, upper=2**32 - 1):
    _need(
        re.fullmatch(_NUMBER, value) and lower <= int(value) <= upper, "invalid_value"
    )
    return int(value)


def _ip(value, *, literal=False):
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError("invalid_value") from None
    if not literal:
        _need(0 < address.packed[0] < 224 and not address.is_loopback, "invalid_value")


def _interface(value):
    _need(_PORT.fullmatch(value), "unconfirmed_protocol_interface")
    for part in re.findall("[0-9]+", value):
        _numeric(part)
    if value.startswith("Vlan"):
        _numeric(value[4:], 1, 4094)


def _take(lines, expr):
    _need(lines)
    match = re.fullmatch(expr, lines.popleft())
    _need(match)
    return match.groups("")


def _literal(lines, text):
    _need(lines and lines.popleft() == text)


def _at(lines, prefix):
    return bool(lines and lines[0].startswith(prefix))


def _maximum(lines, row):
    (value,) = _take(lines, rf"Maximum path: ({_NUMBER})")
    _numeric(value, 1, 255)
    if row["max"]:
        _need(row["max"] == value, "protocol_count_mismatch")
    row["max"] = value


def _ports(lines):
    seen = set()
    while lines and _PORT.fullmatch(lines[0]):
        name = lines.popleft()
        _interface(name)
        _need(name not in seen, "ambiguous_protocol_interface")
        seen.add(name)
    _need(seen)


def _area(value):
    if "." in value:
        _ip(value, literal=True)
    else:
        _numeric(value)


def _ospf(lines, row):
    (row["router_id"],) = _take(lines, rf"Router ID ({_PREFIX})")
    _ip(row["router_id"])
    if _at(lines, "It is an "):
        _take(lines, r"It is an (?:area border and )?autonomous system boundary router")
        _literal(lines, "Redistributing External Routes from,")
        while lines and not _at(lines, "Number of areas"):
            _take(
                lines,
                rf"(?:connected|static|bgp {_NUMBER}(?: with metric mapped to {_NUMBER})?), includes subnets in redistribution",
            )
    values = _take(
        lines,
        rf"Number of areas in this router is ({_NUMBER})\. ({_NUMBER}) normal ({_NUMBER}) stub ({_NUMBER}) nssa",
    )
    _need(
        _numeric(values[0], 1) == sum(_numeric(v) for v in values[1:]),
        "protocol_area_mismatch",
    )
    row.update(zip(("areas", "normal", "stub", "nssa"), values, strict=True))
    if _at(lines, "Address Summarization:"):
        _literal(lines, "Address Summarization:")
    _maximum(lines, row)
    _literal(lines, _NETWORKS)
    seen = False
    networks = set()
    while lines and lines[0][0].isdigit():
        address, mask, area = _take(lines, rf"({_PREFIX}) ({_PREFIX}) area ([0-9.]+)")
        _ip(address, literal=True)
        _ip(mask, literal=True)
        _area(area)
        _need((address, mask) not in networks, "ambiguous_protocol_network")
        networks.add((address, mask))
        seen = True
    while _at(lines, "Routing on Interfaces Configured Explicitly"):
        (area,) = _take(
            lines, r"Routing on Interfaces Configured Explicitly \(Area ([0-9.]+)\):"
        )
        _area(area)
        _ports(lines)
        seen = True
    _need(seen)


def _bgp(lines, row):
    if _at(lines, "Route Reflector "):
        (clients,) = _take(
            lines,
            rf"Route Reflector for address family VPNv4 Unicast, ({_NUMBER}) clients",
        )
        _numeric(clients)
    _literal(lines, "IGP synchronization is disabled")
    _literal(lines, "Automatic route summarization is disabled")
    if _at(lines, "Redistributing:"):
        _take(
            lines,
            rf"Redistributing: (?:connected|eigrp {_NUMBER}|(?:static, )?ospf {_NUMBER} \(internal(?:, external 1 & 2, )?\))",
        )
    if _at(lines, "Neighbor(s):"):
        _literal(lines, "Neighbor(s):")
        _literal(lines, _NEIGHBORS)
        # The neighbor panel has policy columns. It supplies no source rows.
        seen = set()
        while lines and not _at(lines, "Maximum path:"):
            fields = lines.popleft().split()
            _need(
                1 <= len(fields) <= 3
                and all(
                    re.fullmatch(r"[A-Za-z0-9_-]{1,64}", field) for field in fields[1:]
                )
            )
            _ip(fields[0])
            _need(fields[0] not in seen, "ambiguous_protocol_neighbor")
            seen.add(fields[0])
        _need(seen)
    _maximum(lines, row)


def _eigrp(lines, row):
    _literal(lines, "Default networks flagged in outgoing updates")
    _literal(lines, "Default networks accepted from incoming updates")
    if _at(lines, "Redistributing:"):
        _take(lines, rf"Redistributing: bgp {_NUMBER}")
    (identifier,) = _take(lines, rf"EIGRP-IPv4 Protocol for AS\(({_NUMBER})\)")
    _need(identifier == row["pid"], "protocol_id_mismatch")
    _take(
        lines,
        r"Metric weight K1=[0-9]{1,3}, K2=[0-9]{1,3}, K3=[0-9]{1,3}, K4=[0-9]{1,3}, K5=[0-9]{1,3}",
    )
    _literal(lines, "Soft SIA disabled")
    _take(lines, rf"NSF-aware route hold timer is {_NUMBER}")
    (row["router_id"],) = _take(lines, rf"Router-ID: ({_PREFIX})")
    _ip(row["router_id"])
    _literal(lines, "Topology : 0 (base)")
    _take(lines, rf"Active Timer: {_NUMBER} min")
    row["internal"], row["external"] = _take(lines, _PREFERENCES)
    _maximum(lines, row)
    _take(lines, rf"Maximum hopcount {_NUMBER}")
    _take(lines, rf"Maximum metric variance {_NUMBER}")
    _literal(lines, "Automatic Summarization: disabled")
    _maximum(lines, row)
    _literal(lines, _NETWORKS)
    seen = set()
    while lines and not _at(lines, _PASSIVE):
        token = lines.popleft()
        try:
            network = ipaddress.IPv4Network(token)
        except ValueError:
            raise ValueError("invalid_value") from None
        _need(str(network) == token, "invalid_value")
        _need(network not in seen, "ambiguous_protocol_network")
        seen.add(network)
    _need(seen)


def _rip(lines, row):
    row["update_interval"], row["next_update"] = _take(
        lines,
        rf"Sending updates every ({_NUMBER}) seconds, next due in ({_NUMBER}) seconds",
    )
    _need(
        _numeric(row["next_update"]) <= _numeric(row["update_interval"], 1),
        "protocol_timer_mismatch",
    )
    timers = _take(
        lines,
        rf"Invalid after ({_NUMBER}) seconds, hold down ({_NUMBER}), flushed after ({_NUMBER})",
    )
    for timer in timers:
        _numeric(timer, 0, 65535)
    row.update(
        zip(
            ("invalid_interval", "holddown_interval", "flush_interval"),
            timers,
            strict=True,
        )
    )
    _literal(lines, "Redistributing: rip")
    _take(lines, r"Default version control: send version [12], receive version [12]")
    _literal(lines, "Interface Send Recv Triggered RIP Key-chain")
    # Both ancillary columns must be empty. Reject any additional value.
    interfaces = set()
    while lines and not _at(lines, "Automatic network summarization"):
        (port,) = _take(lines, r"(\S+) [12] [12]")
        _interface(port)
        _need(port not in interfaces, "ambiguous_protocol_interface")
        interfaces.add(port)
    _need(interfaces)
    _literal(lines, "Automatic network summarization is not in effect")
    _maximum(lines, row)
    _literal(lines, _NETWORKS)
    seen = set()
    while lines and not _at(lines, _PASSIVE):
        item = lines.popleft()
        _ip(item, literal=True)
        _need(item not in seen, "ambiguous_protocol_network")
        seen.add(item)
    _need(seen)


def _frame(raw, row):
    _need(all(v.startswith(" ") for v in raw))
    lines = deque()
    in_neighbors = False
    for index, line in enumerate(raw):
        simple = " ".join(line.split())
        if simple == _NEIGHBORS:
            in_neighbors = True
        elif simple.startswith("Maximum path:"):
            in_neighbors = False
        elif in_neighbors:
            # The display shows filter and policy cells here. Check their
            # physical positions without returning any of their values.
            columns = tuple(m.start() for m in re.finditer(r"\S+", line))
            _need(columns in ((4,), (5,), (4, 41), (4, 58), (4, 55, 58)))
            if columns in ((4, 41), (4, 55, 58)):
                _numeric(simple.split()[1])
        if line.startswith(" " * 5) and (in_neighbors or _PORT.fullmatch(simple)):
            # Two independently observed ancillary layouts carry the same
            # complete entry twice, first shifted one space. These are not
            # projected as routing sources. Require its exact companion.
            _need(
                index + 1 < len(raw)
                and line[1:] == raw[index + 1]
                and line[5:6] != " ",
                "ambiguous_protocol_interface",
            )
            continue
        lines.append(simple)
    role = row["protocol"]
    if role == "application":
        _literal(lines, "Sending updates every 0 seconds")
        _literal(lines, "Invalid after 0 seconds, hold down 0, flushed after 0")
    _literal(lines, "Outgoing update filter list for all interfaces is not set")
    _literal(lines, "Incoming update filter list for all interfaces is not set")
    if role == "application":
        _maximum(lines, row)
        _literal(lines, _NETWORKS)
    else:
        {"bgp": _bgp, "ospf": _ospf, "eigrp": _eigrp, "rip": _rip}[role](lines, row)
    if role in ("ospf", "rip", "eigrp") and _at(lines, _PASSIVE):
        _literal(lines, _PASSIVE)
        _ports(lines)
    _need(not lines)


def _distances(value, row):
    role = row["protocol"]
    if role == "bgp":
        # A bare decimal at the end could be clipped. Only this independently
        # corroborated terminal triple is supported.
        found = re.fullmatch(
            r"  Distance: external (20) internal (200) local (200)", value
        )
        _need(found, "protocol_distance_unconfirmed")
        row["external"], row["internal"], row["local"] = found.groups()
        return {row["external"], row["internal"], row["local"]}
    if role == "eigrp":
        found = _PREFERENCES.fullmatch(value.removeprefix("  "))
        _need(
            value.startswith("  ")
            and found
            and found.groups() == (row["internal"], row["external"]),
            "protocol_distance_mismatch",
        )
        limits = {row["internal"], row["external"]}
    else:
        found = re.fullmatch(rf"  Distance: \(default is ({_NUMBER})\)", value)
        _need(found, "protocol_distance_unconfirmed")
        row["num"] = found[1]
        limits = {found[1]}
    for entry in limits:
        _numeric(entry, 1, 255)
    return limits


def _sources(lines, limits):
    out = []
    seen = set()
    pending = None
    for line in lines:
        cells = line.split()
        _need(len(cells) == 3)
        ip, distance, age = cells
        _ip(ip)
        _need(distance in limits and _AGE.fullmatch(age), "protocol_source_mismatch")
        indent = len(line) - len(line.lstrip())
        _need(
            indent in (4, 5)
            and line == " " * indent + f"{ip:<16}{distance:>8}      {age}"
        )
        value = (ip, distance, age)
        if pending is not None:
            _need(indent == 4 and pending == value, "ambiguous_protocol_source")
            pending = None
        else:
            _need(ip not in seen, "ambiguous_protocol_source")
            if indent == 5:
                pending = value
        seen.add(ip)
        out.append(dict(zip(SOURCE_COLUMNS, value, strict=True)))
    _need(pending is None, "ambiguous_protocol_source")
    return out


def _section(panel):
    found = _ID.fullmatch(panel[0])
    _need(found, "unsupported_protocol")
    protocol, pid = found.groups("")
    _need(bool(pid) == (protocol in ("ospf", "bgp", "eigrp")), "protocol_id_mismatch")
    if pid:
        _numeric(pid, 1, 2**32 - 2 if protocol == "bgp" else 65535)
    row = dict.fromkeys(COLUMNS, "")
    row.update(protocol=protocol, pid=pid)
    markers = [i for i, line in enumerate(panel) if line == _SOURCES]
    _need(len(markers) == 1)
    start = markers[0]
    _need(start + 2 < len(panel) and panel[start + 1] == _GATEWAY)
    _frame(panel[1:start], row)
    limits = _distances(panel[-1], row)
    observations = _sources(panel[start + 2 : -1], limits)
    _need(protocol != "application" or not observations, "protocol_source_mismatch")
    distinct = {entry["gateway"] for entry in observations}
    state = "sources_displayed" if observations else "no_source_rows_displayed"
    if len(distinct) != len(observations):
        state = "repeated_source_rows"
    return row, {
        "state": state,
        "routing_information_sources": observations,
    }


def _read(body):
    _need(type(body) is bytes and body, "empty_output")
    _need(len(body) <= MAX_LINE, "response_limit")
    _need(not PAGER.search(body), "pager")
    clean = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not re.search(rb"[^\x20-\x7e\n]", clean), "unsupported_control")
    source = clean.decode("ascii")
    _need(not _REJECTION.search(source), "command_rejected")
    lines = []
    for line in source.split("\n"):
        _need(len(line) <= 4096, "line_too_long")
        if line.rstrip():
            lines.append(line.rstrip())
        _need(len(lines) <= 65536, "response_limit")
    _need(lines, "empty_output")
    _need(lines[0] == _BANNER, "unconfirmed_protocol_header")
    _need(len(lines) > 1, "routing_protocol_banner_only")
    starts = [i for i, line in enumerate(lines) if line.startswith(_START)]
    _need(starts and starts[0] == 1)
    rows = []
    notes = []
    seen = set()
    for n, first in enumerate(starts):
        end = starts[n + 1] if n + 1 < len(starts) else len(lines)
        row, note = _section(lines[first:end])
        identity = (row["protocol"], row["pid"])
        _need(identity not in seen, "ambiguous_protocol_process")
        seen.add(identity)
        rows.append(row)
        notes.append(note)
    return rows, notes


def parse(body):
    """One process row per confirmed section. A banner cannot create a row."""
    return _read(body)[0]


def annotations(body, rows):
    """Attach routing information source observations to their own sections."""
    actual, notes = _read(body)
    _need(rows == actual, "protocol_projection_mismatch")
    return notes
