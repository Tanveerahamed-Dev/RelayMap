"""Qualify a bounded, archived default-VRF IOS CEF layout.

No device command, API, path lookup or replacement live parser. The native
four columns come from the pinned NTC template. A separate grammar proves
every section and retains the printed label roles. See docs/recorded-cef.md.
"""

import hashlib
import io
import ipaddress
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from importlib.resources import files

import textfsm

from .archive_reader import MAX_LINE, encoded, sha
from .forwarding_tables import DETAIL, IOS, before

COLUMNS = ("ip_address", "prefix_length", "nexthop", "interface")
_SAVED = "2f3048219e58b1bdbe13a60b8b893968cca27fd94a59ef2900f4ae9e59e35ef6"
_TEMPLATE = "cisco_ios_show_ip_cef_detail.textfsm"
_PIN = "4c5f6c141ec5ca26c642855b44b30cb7786d4162e5258a87a60b084736998ab9"
_BASE = re.compile(r" ([1-9][0-9]{0,4}) prefixes \(([1-9][0-9]{0,4})/0 fwd/non-fwd\)")
_INDEX = r"(?:0|[1-9][0-9]{0,9})"
_EPOCH = re.compile(
    rf" Database epoch: +({_INDEX}) \(([1-9][0-9]{{0,4}}) entries at this epoch\)"
)
_ADDR = r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}"
_NET = rf"{_ADDR}/[0-9]{{1,2}}"
_PREFIX = re.compile(
    rf"({_NET}), epoch ({_INDEX})(?:, flags \[([a-z ,]+)\])?(, per-destination sharing)?"
)
_ETH = rf"Ethernet{_INDEX}/{_INDEX}"
_PORT = re.compile(rf"(?:{_ETH}(?:\.{_INDEX})?|Loopback{_INDEX})")
_INTERFACE = re.compile(
    r"  Interface source: (\S+) flags: (none|local, source eligible)"
)
_COVER = re.compile(
    rf"    Dependent covered prefix type (cover need deagg|adjfib), cover ({_NET})"
)
_ADJ = re.compile(rf"  Adj source: IP adj out of (\S+), addr ({_ADDR}) [0-9A-F]{{8}}")
_LOCAL = re.compile(r"  local label info: global/([1-9][0-9]{0,6})")
_RR = re.compile(r"  1 RR source \[(non-eos indirection, heavily shared|no flags)\]")
_HOP = re.compile(
    rf"  nexthop ({_ADDR}) (\S+)(?: label (explicit-null|[1-9][0-9]{{0,6}}))?"
)
_CONNECTED = "attached, connected, cover dependents, need deagg"
_LOCAL_RECEIVE = "receive, local, source eligible"
_LOOP = "attached, connected, receive, local, source eligible"
_DEFAULT = "0.0.0.0/0"
# All seven terminal dispositions occur in a complete public NTC display.
_SPECIAL = {
    "0.0.0.0/8": "drop",
    "0.0.0.0/32": "receive",
    "127.0.0.0/8": "drop",
    "224.0.0.0/4": "drop",
    "224.0.0.0/24": "receive",
    "240.0.0.0/4": "drop",
    "255.255.255.255/32": "receive",
}


@dataclass
class _Entry:
    network: ipaddress.IPv4Network
    row: dict
    note: dict
    cover: str = ""
    totals: tuple = ()


def identify(family, name):
    """A default-looking body cannot qualify a different or named-VRF request."""
    return (
        family == "cisco@ios"
        and type(name) is str
        and 0 < len(name) <= 1024
        and name.isascii()
        and sha(name.encode("ascii")) == _SAVED
    )


def _need(condition):
    if not condition:
        raise ValueError("unconfirmed_cef_display")


def _address(token):
    address = ipaddress.IPv4Address(token)
    _need(0 < address.packed[0] < 224 and not address.is_loopback)
    return address


def _port(name, *, subinterface=False, loop=False):
    _need(_PORT.fullmatch(name) and name.startswith("Loopback") == loop)
    _need(subinterface or "." not in name)
    for token in re.findall(r"[0-9]+", name):
        _need(int(token) < 2**32)
    if "." in name:
        _need(name.partition(".")[2] != "0")


def _label(value):
    # All ordinary numeric labels in the supported layout are outside the
    # reserved low range. Retain explicit-null text separately from zero.
    _need(16 <= int(value) < 2**20)


def _prologue(lines):
    _need(len(lines) >= 7)
    _need(lines[:2] == ["IPv4 CEF is enabled and running", "VRF Default"])
    count = _BASE.fullmatch(lines[2])
    epoch = _EPOCH.fullmatch(lines[4])
    _need(count and epoch and lines[3] == " Table id 0x0")
    _need(count[1] == count[2] == epoch[2] and int(epoch[1]) < 2**32)
    return int(count[1]), epoch[1]


def _record_paths(item, lines, default):
    note = item.note
    if not default:
        _need(lines)
        match = _LOCAL.fullmatch(lines[0])
        _need(match)
        local = match[1]
        _label(local)
        note["local_label_info"] = "global/" + local
        lines = lines[1:]
        if lines and (rr := _RR.fullmatch(lines[0])):
            note["rr_source"] = rr[1].split(", ")
            lines = lines[1:]
    shared = note["per_destination_sharing"]
    if shared:
        _need(len(lines) in ((2,) if default else (2, 4)))
    else:
        _need(len(lines) == 1)
    hops = item.row["nexthop"]
    ports = item.row["interface"]
    labels = []
    for line in lines:
        path = _HOP.fullmatch(line)
        _need(path)
        address, port, label = path.groups("")
        _address(address)
        _port(port, subinterface=default and not shared)
        _need(address not in hops and port not in ports)
        if label not in ("", "explicit-null"):
            _label(label)
        if default:
            _need(not label or (not shared and label == "explicit-null"))
        elif shared or "rr_source" in note:
            _need(label and label != "explicit-null")
        hops.append(address)
        ports.append(port)
        labels.append(label)
    note["outgoing_label"] = labels
    note["state"] = (
        "default_route" if default else "shared_nexthops" if shared else "nexthop"
    )


def _dependent(item, line, role):
    found = _COVER.fullmatch(line)
    _need(found and found[1] == role)
    item.cover = found[2]


def _body(item, lines, flags):
    net = item.network
    name = str(net)
    shared = item.note["per_destination_sharing"]
    if name == _DEFAULT:
        _need(flags == "default route")
        return _record_paths(item, lines, True)
    if name in _SPECIAL:
        end = _SPECIAL[name]
        _need(not shared and flags == ("receive" if end == "receive" else ""))
        _need(lines == ["  Special source: " + end, "  " + end])
        item.row["nexthop"] = [end]
        item.note["state"] = "special_" + end
        return
    _address(str(net.network_address))
    if not flags:
        return _record_paths(item, lines, False)
    _need(not shared)
    if flags == _CONNECTED:
        _need(len(lines) == 4 and 1 <= net.prefixlen <= 30)
        counts = []
        for tag, line in zip(
            (
                "  Covered dependent prefixes: ",
                "    need deagg: ",
                "    notify cover updated: ",
            ),
            lines[:-1],
            strict=True,
        ):
            _need(line.startswith(tag) and re.fullmatch(_INDEX, line[len(tag) :]))
            counts.append(int(line[len(tag) :]))
        item.totals = tuple(counts)
        action = "attached"
        port = lines[-1].removeprefix("  attached to ")
        state = "connected_prefix"
    elif flags == "attached":
        _need(len(lines) == 3 and net.prefixlen == 32)
        adj = _ADJ.fullmatch(lines[0])
        _need(adj and adj[2] == str(net.network_address))
        _dependent(item, lines[1], "adjfib")
        port = adj[1]
        action = "attached"
        state = "attached_host"
    else:
        _need(flags in ("receive", _LOCAL_RECEIVE, _LOOP) and net.prefixlen == 32)
        dependent = flags == "receive"
        _need(len(lines) == (3 if dependent else 2))
        source = _INTERFACE.fullmatch(lines[0])
        _need(
            source and source[2] == ("none" if dependent else "local, source eligible")
        )
        if dependent:
            _dependent(item, lines[1], "cover need deagg")
        port = source[1]
        action = "receive"
        state = (
            "covered_receive"
            if dependent
            else "loopback_receive"
            if flags == _LOOP
            else "interface_receive"
        )
    _port(port, loop=flags == _LOOP)
    expected = "  receive for " if action == "receive" else "  attached to "
    _need(lines[-1] == expected + port)
    item.row["nexthop"] = [action]
    item.row["interface"] = [port]
    item.note["state"] = state


def _section(lines, epoch):
    heading = _PREFIX.fullmatch(lines[0])
    _need(heading and heading[2] == epoch)
    prefix, _, flags, shared = heading.groups("")
    network = ipaddress.IPv4Network(prefix)
    _need(str(network) == prefix)
    row = dict(zip(COLUMNS, (*prefix.split("/"), [], []), strict=True))
    note = {
        "vrf": "Default",
        "epoch": epoch,
        "flags": flags.split(", ") if flags else [],
        "per_destination_sharing": bool(shared),
    }
    item = _Entry(network, row, note)
    _body(item, lines[1:], flags)
    return item


def _links(entries):
    # Reconcile each printed cover reference against a separate complete owner.
    owners = {}
    local = {}
    endpoints = defaultdict(set)
    neighbors = defaultdict(set)
    host_ports = {}
    used = set()
    hops = []
    missing = None
    labels = set()
    for item in entries:
        note = item.note
        state = note["state"]
        network = item.network
        port = item.row["interface"]
        ip = network.network_address
        if "local_label_info" in note:
            label = note["local_label_info"]
            _need(label not in labels)
            labels.add(label)
        if state == "connected_prefix":
            _need(port[0] not in owners)
            owners[port[0]] = item
        elif state == "interface_receive":
            _need(port[0] not in local)
            local[port[0]] = ip
        elif state == "covered_receive":
            endpoints[item.cover].add((ip, port[0]))
        elif state == "attached_host":
            neighbors[item.cover].add((ip, port[0]))
            host_ports[str(ip)] = port[0]
        elif state in ("default_route", "shared_nexthops", "nexthop"):
            for address, iface in zip(item.row["nexthop"], port, strict=True):
                if "." in iface:
                    # Only a single default-route subinterface can be checked
                    # against a prior unscoped route when the host is absent.
                    _need(
                        missing is None
                        and state == "default_route"
                        and not note["per_destination_sharing"]
                        and note["outgoing_label"] == [""]
                    )
                    missing = (address, iface)
                else:
                    hops.append((address, iface))
    _need(labels and owners and owners.keys() == local.keys())
    for port, parent in owners.items():
        net = parent.network
        key = str(net)
        required = {net.network_address, net.broadcast_address}
        edges = endpoints.pop(key, set())
        _need(edges == {(addr, port) for addr in required})
        _need(local[port] in net and local[port] not in required)
        children = neighbors.pop(key, set())
        _need(children)
        _need(
            all(
                iface == port and ip in net and ip not in required
                for ip, iface in children
            )
        )
        # The declared per-table counters must agree with both classes of
        # subordinate entries. No connectivity is inferred from these counts.
        _need(parent.totals == (len(edges) + len(children), len(edges), len(children)))
    _need(not endpoints and not neighbors)
    for address, port in hops:
        _need(host_ports.get(address) == port)
        used.add(address)
    _need(used == host_ports.keys())
    if missing:
        address = _address(missing[0])
        _need(
            missing[0] not in host_ports
            and all(address not in p.network for p in owners.values())
        )
        _need(
            all(
                address != entry.network.network_address
                or entry.network.prefixlen != 32
                for entry in entries
            )
        )
    return len(hops), missing


def _corroborate(lines, rows):
    # This one metadata class is outside the pinned template. It has already
    # been independently bounded, parsed and retained with its owning prefix.
    text = "\n".join(s for s in lines if not _LOCAL.fullmatch(s))
    try:
        raw = files("ntc_templates").joinpath("templates", _TEMPLATE).read_bytes()
        _need(hashlib.sha256(raw).hexdigest() == _PIN)
        fsm = textfsm.TextFSM(io.StringIO(raw.decode("utf8")))
        _need(tuple(x.lower() for x in fsm.header) == COLUMNS)
        native = fsm.ParseTextToDicts(text)
    except (ImportError, OSError, textfsm.TextFSMError, textfsm.TextFSMTemplateError):
        raise ValueError("template_unavailable") from None
    _need(len(native) == len(rows))
    for original, independent in zip(native, rows, strict=True):
        _need({k.lower(): v for k, v in original.items()} == independent)


def _read(body):
    _need(type(body) is bytes and 0 < len(body) <= MAX_LINE)
    clean = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not re.search(rb"[^\x20-\x7e\n]", clean))
    text = clean.decode("ascii")
    before(IOS, DETAIL, text)
    lines = []
    starts = []
    for line in text.split("\n"):
        _need(len(line) <= 4096)
        line = line.rstrip()
        if not line:
            continue
        if len(lines) >= 5 and not line.startswith(" "):
            starts.append(len(lines))
        lines.append(line)
        _need(len(lines) <= 65536)
    total, epoch = _prologue(lines)
    _need(total == len(starts) and starts[0] == 5)
    entries = []
    for i, end in zip(starts, starts[1:] + [len(lines)], strict=True):
        item = _section(lines[i:end], epoch)
        if entries:
            _need(entries[-1].network < item.network)
        entries.append(item)
    _need({_DEFAULT, *_SPECIAL} <= {str(v.network) for v in entries})
    count, missing = _links(entries)
    rows = [v.row for v in entries]
    notes = [v.note for v in entries]
    _corroborate(lines, rows)
    return rows, notes, count, missing


def _route(event, prior, rows, notes, count, missing):
    """Compare every earlier unscoped route tuple to its owning CEF prefix."""
    from .checks import columns

    _need(type(event) is int and event > 1 and type(prior) is tuple and len(prior) == 1)
    earlier = prior[0]
    _need(
        type(earlier) is dict
        and set(earlier) == {"event", "rows", "rows_sha256"}
        and type(earlier["event"]) is int
        and 0 < earlier["event"] < event
    )
    table = earlier["rows"]
    expected = Counter()
    prefix_count = 0
    for row, note in zip(rows, notes, strict=True):
        key = row["ip_address"], row["prefix_length"]
        if "outgoing_label" in note:
            prefix_count += 1
            for hop, port in zip(row["nexthop"], row["interface"], strict=True):
                expected[key, hop, port, "via"] += 1
        elif note["state"] in (
            "connected_prefix",
            "loopback_receive",
            "interface_receive",
        ):
            role = "L" if note["state"] == "interface_receive" else "C"
            expected[key, "", row["interface"][0], role] += 1
    # Do not equate the number of route tuples with the number of CEF
    # prefixes. Local actions and multi-path entries change the relationship.
    _need(type(table) is list and table and len(table) == expected.total())
    fields = set(columns(IOS, "routes"))
    actual = Counter()
    position = None
    for n, row in enumerate(table, 1):
        _need(
            type(row) is dict
            and row.keys() == fields
            and all(type(x) is str for x in row.values())
        )
        _need(not row["vrf"] and not row["nexthop_vrf"] and row["protocol"])
        key = row["network"], row["prefix_length"]
        hop, port = row["nexthop_ip"], row["nexthop_if"]
        if hop:
            _need(row["protocol"] not in ("C", "L"))
            role = "via"
        else:
            _need(row["protocol"] in ("C", "L"))
            role = row["protocol"]
        actual[key, hop, port, role] += 1
        if missing and key == ("0.0.0.0", "0") and (hop, port) == missing:
            position = n
    _need(actual == expected)
    pin = sha(encoded(table))
    _need(pin == earlier["rows_sha256"])
    proof = {
        "basis": "prior_route_paths",
        "route_event": earlier["event"],
        "route_rows_sha256": pin,
        "route_prefixes": prefix_count,
        "route_paths": count + int(missing is not None),
        "adjacent_paths": count,
        "prior_paths": int(missing is not None),
    }
    if missing:
        _need(position)
        proof["route_row"] = position
    return proof


def qualified(profile, body, reason, event, prior):
    """Return (table, masked receipt) or (None, None).

    The caller establishes the complete saved-request identity and the single
    device log. Agreement of printed tuples cannot establish scope or delivery.
    """
    if profile != IOS or reason != "unrecognized_output":
        return None, None
    try:
        rows, notes, count, missing = _read(body)
        proof = _route(event, prior, rows, notes, count, missing)
    except (ValueError, TypeError, RecursionError, OverflowError):
        return None, None
    return rows, proof


def recover(profile, body, reason, *, event=None, prior=()):
    """Hold a body-only request. Even a balanced prefix count can lose paths."""
    return qualified(profile, body, reason, event, prior)[0]


def annotations(body, rows):
    """Re-derive the layout and retain its row and path order, including labels."""
    values, notes, _, _ = _read(body)
    _need(values == rows)
    return notes
