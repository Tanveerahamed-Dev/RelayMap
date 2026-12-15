"""Verify complete supported Cisco IOS tree detail sections from an offline log.

Port status is the printed phrase. A separate comparison can use an already
parsed summary. It never supplies evidence to this parser or changes a row.
See docs/recorded-tree.md for the exact field sources and covered layouts.
"""

import hashlib
import re
from collections import Counter, defaultdict, deque

DATASET = "stp_detail"
_REQUEST = "381f50670896bf39ee087a9b65b77e86b7922bf88c9097d70c96ddc7abc2fce9"

# Raw detail captures from Genie. The four printed root cells use the
# corresponding NTC root field names. No scoped or summary request is sent.
_BRIDGE = (
    "inst",
    "mode",
    "bridge_priority",
    "bridge_sysid",
    "bridge_address",
    "root_of_spanning_tree",
    "priority",
    "root_id",
    "root_port",
    "root_cost",
    "topology_change_flag",
    "topology_detected_flag",
    "topology_changes",
    "time_since_topology_change",
    "topology_from_port",
)
_PORT = (
    "port_num",
    "name",
    "status",
    "cost",
    "port_priority",
    "port_identifier",
    "designated_root_priority",
    "designated_root_address",
    "designated_bridge_priority",
    "designated_bridge_address",
    "designated_port_id",
    "designated_path_cost",
    "message_age",
    "forward_delay",
    "hold",
    "number_of_forward_transitions",
    "link_type",
    "peer",
    "internal",
    "boundary",
    "loop_guard",
    "bpdu_sent",
    "bpdu_received",
)
COLUMNS = _BRIDGE + _PORT
_COUNT = ("blocking", "listening", "learning", "forwarding")
_SUMMARY = frozenset(("id", *_COUNT, "stp_active"))
_VLAN = r"VLAN[0-9]{4}"
_KEY = rf"(?:G0:{_VLAN}|{_VLAN}|MST0)"
_NUM = r"(?:0|[1-9][0-9]{0,19})"
_ID = r"(?:0|[1-9][0-9]{0,9})"
_NAME = rf"(?:(?:GigabitEthernet|Ethernet|TenGigabitEthernet|FiveGigabitEthernet){_ID}(?:/{_ID}){{0,4}}|Port-channel{_ID})"
_MAC = r"[0-9A-Fa-f]{4}(?:\.[0-9A-Fa-f]{4}){2}"
_AGE = r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]|[0-9]{1,5}w[0-6]d|[0-9]{1,5}d(?:[01]?[0-9]|2[0-3])h"
_INSTANCE = re.compile(
    rf" ?({_KEY}) is executing the (rstp|ieee|mstp) compatible Spanning Tree protocol"
)
_CURRENT = re.compile(rf"  Current root has priority ({_ID}), address ({_MAC})")
_POSITION = re.compile(
    rf"  Root port is ({_ID}) \(({_NAME})\), cost of root path is ({_ID})"
)
_LOCAL = "We are the root of the spanning tree"
_VLAN_BROKEN = "broken  (Port VLAN ID Mismatch)"
_MST_BROKEN = "broken  (PVST Sim. Inconsistent)"
_STATES = {
    "root forwarding": "forwarding",
    "designated forwarding": "forwarding",
    "designated learning": "learning",
    "alternate blocking": "blocking",
}
_PORT_HEADER = re.compile(rf" Port ({_ID}) \(({_NAME})\) of ({_KEY}) is (.+)")
_BRIDGE_LINE = re.compile(
    rf"  Bridge Identifier has priority ({_ID}), sysid ({_ID}), address ({_MAC})"
)
_CONFIG = re.compile(
    rf"  Configured hello time ({_ID}), max age ({_ID}), forward delay ({_ID})(?:, (?:transmit|tranmsit) hold-count ({_ID}))?"
)
_PORT_COST = re.compile(
    rf"   Port path cost ({_ID}), Port priority ({_ID}), Port Identifier ({_ID}\.{_ID}\.)"
)
_DES_ROOT = re.compile(rf"   Designated root has priority ({_ID}), address ({_MAC})")
_DES_BRIDGE = re.compile(
    rf"   Designated bridge has priority ({_ID}), address ({_MAC})"
)
_DES_PORT = re.compile(
    rf"   Designated port id is ({_ID}\.{_ID}), designated path cost ({_ID})"
)
_LINK = re.compile(
    r"   Link type is (point-to-point|shared)(?: by default)?(?:, Peer is (STP))?"
)
_LINK_MST = re.compile(
    r"   Link type is (point-to-point) by default, (?:(Internal(?: Pre-STD)?)|Boundary (PVST))"
)
_COUNTERS = re.compile(rf"   BPDU: sent ({_NUM}), received ({_NUM})")


def identify(family, name):
    return (
        family in ("cisco@ios", "cisco@ios-xe")
        and type(name) is str
        and 0 < len(name) <= 64
        and name.isascii()
        and hashlib.sha256(name.encode("ascii")).hexdigest() == _REQUEST
    )


def _need(value, code="incomplete_tree_detail"):
    if not value:
        raise ValueError(code)


def _number(raw, minimum=0, high=2**32 - 1):
    _need(re.fullmatch(_NUM, raw) and minimum <= int(raw) <= high, "invalid_value")
    return int(raw)


def _port(value):
    _need(re.fullmatch(_NAME, value), "unconfirmed_tree_interface")
    for part in re.findall(r"[0-9]+", value):
        _number(part)
    if value.startswith("Port-channel"):
        _number(value.removeprefix("Port-channel"), 1)


def _address(value):
    _need(re.fullmatch(_MAC, value), "invalid_value")
    number = int(value.replace(".", ""), 16)
    _need(number and not number & (1 << 40), "invalid_value")
    return number


def _index(key):
    _need(re.fullmatch(_KEY, key))
    if key == "MST0":
        return 0
    value = int(key[-4:])
    _need(1 <= value <= 4094, "invalid_value")
    return value


def _port_id(value):
    priority, sep, number = value.partition(".")
    _need(sep and _number(priority, 0, 240) % 16 == 0, "invalid_value")
    _number(number, 1, 4095)
    return priority, number


def _take(lines, regex):
    _need(lines)
    found = re.fullmatch(regex, lines.popleft())
    _need(found)
    return found.groups("")


def _timers(cells):
    for value in cells:
        if value:
            _number(value, 0, 65535)


def _ranking(bridge):
    """Keep explicit root statements separate from local and remote IDs."""
    sysid = _index(bridge["inst"])
    priority = _number(bridge["bridge_priority"], 0, 61440)
    _need(
        priority % 4096 == 0 and bridge["bridge_sysid"] == str(sysid),
        "tree_bridge_conflict",
    )
    local = priority + sysid, _address(bridge["bridge_address"])
    if bridge["root_of_spanning_tree"]:
        _need(
            bridge["root_of_spanning_tree"] == _LOCAL
            and not any(
                bridge[key] for key in ("priority", "root_id", "root_port", "root_cost")
            ),
            "tree_root_conflict",
        )
        return local
    other = _number(bridge["priority"], 0, 65535), _address(bridge["root_id"])
    _need(
        other[0] % 4096 == sysid and other < local and other[1] != local[1],
        "tree_root_conflict",
    )
    return other


def _instance(lines):
    key, mode = _take(lines, _INSTANCE)
    sysid = _index(key)
    mst = key == "MST0"
    _need(mst == (mode == "mstp"))
    base, suffix, local = _take(lines, _BRIDGE_LINE)
    _need(
        _number(base, 0, 61440) % 4096 == 0 and sysid == int(suffix),
        "tree_bridge_conflict",
    )
    _address(local)
    configured = _take(lines, _CONFIG)
    _need(bool(configured[3]) == (mode != "ieee"))
    for value in configured:
        if value:
            _number(value, 1, 65535)
    own = priority = remote = root_name = path_cost = number = ""
    if lines and lines[0] == "  " + _LOCAL:
        own = lines.popleft().strip()
    else:
        _need(not mst)
        priority, remote = _take(lines, _CURRENT)
        _need(_number(priority, 0, 65535) % 4096 == sysid, "tree_root_conflict")
        _need(_address(local) != _address(remote), "tree_root_conflict")
        number, root_name, path_cost = _take(lines, _POSITION)
        _port(root_name)
        _number(number, 1, 4095)
        _number(path_cost, 1)
    first, detected = _take(
        lines, r"  Topology change flag (set|not set), detected flag (set|not set)"
    )
    changes, elapsed = _take(
        lines,
        rf"  Number of topology changes ({_NUM}) last change occurred ({_AGE}) ago",
    )
    _number(changes, 0, 2**64 - 1)
    origin = ""
    if lines and lines[0].startswith("          from "):
        (origin,) = _take(lines, rf"          from ({_NAME})")
        _port(origin)
        _need(changes != "0")
    _timers(
        _take(
            lines,
            rf"  Times: +hold ({_ID}), topology change ({_ID}), notification ({_ID})",
        )
    )
    _timers(
        _take(
            lines, rf"          hello ({_ID}), max age ({_ID}), forward delay ({_ID})"
        )
    )
    timers = _take(
        lines,
        rf"  Timers: hello ({_ID}), topology change ({_ID}), notification ({_ID})(?:, aging ({_ID}))?",
    )
    _need(bool(timers[3]) != mst)
    _timers(timers)
    fields = (
        key,
        mode,
        base,
        suffix,
        local,
        own,
        priority,
        remote,
        root_name,
        path_cost,
        first,
        detected,
        changes,
        elapsed,
        origin,
    )
    details = dict(zip(_BRIDGE, fields, strict=True))
    _ranking(details)
    return details, number


def _links(lines, mst):
    edge = internal = boundary = guard = peer = ""
    if mst:
        kind, internal, boundary = _take(lines, _LINK_MST)
        if internal:
            _take(lines, "   PVST Simulation is enabled by default")
        (guard,) = _take(lines, r"   Loop guard is (enabled) by default on the port")
    else:
        if lines and lines[0] == "   The port is in the portfast edge trunk mode":
            edge = lines.popleft().strip()
        kind, peer = _take(lines, _LINK)
        _need(not peer or kind == "point-to-point")
    return (kind, peer, internal, boundary, guard), edge


def _one_port(lines, bridge, root_number):
    number, name, instance, status = _take(lines, _PORT_HEADER)
    _need(instance == bridge["inst"], "tree_instance_mismatch")
    mst = instance == "MST0"
    broken = status == (_MST_BROKEN if mst else _VLAN_BROKEN)
    _need(status in _STATES or broken, "unsupported_tree_status")
    _port(name)
    cost, priority, port_id = _take(lines, _PORT_COST)
    _number(cost, 1, 200000000)
    _need(_port_id(port_id[:-1]) == (priority, number), "tree_port_conflict")
    root, root_mac = _take(lines, _DES_ROOT)
    designated, designated_mac = _take(lines, _DES_BRIDGE)
    designated_port, designated_cost = _take(lines, _DES_PORT)
    _port_id(designated_port)
    _number(designated_cost)
    for value in (root, designated):
        _need(
            _number(value, 0, 65535) % 4096 == int(bridge["bridge_sysid"]),
            "tree_bridge_conflict",
        )
    local = int(bridge["bridge_priority"]) + int(bridge["bridge_sysid"])
    expected = (
        (local, _address(bridge["bridge_address"]))
        if bridge["root_of_spanning_tree"]
        else (int(bridge["priority"]), _address(bridge["root_id"]))
    )
    same = (int(root), _address(root_mac)) == expected
    _need(same or broken, "tree_root_conflict")
    designated_pair = int(designated), _address(designated_mac)
    if not broken:
        _need(
            designated_pair >= expected
            and (designated_pair == expected) == (designated_cost == "0"),
            "tree_designated_conflict",
        )
    if status.startswith("designated "):
        _need(
            int(designated) == local
            and designated_mac.lower() == bridge["bridge_address"].lower()
            and designated_port == port_id[:-1]
            and int(designated_cost) == int(bridge["root_cost"] or 0),
            "tree_designated_conflict",
        )
    if status == "root forwarding":
        _need(
            designated_mac.lower() != bridge["bridge_address"].lower()
            and root_number == number
            and bridge["root_port"] == name
            and int(designated_cost) + int(cost) == int(bridge["root_cost"]),
            "tree_root_conflict",
        )
    timings = _take(
        lines, rf"   Timers: message age ({_ID}), forward delay ({_ID}), hold ({_ID})"
    )
    _timers(timings)
    (transitions,) = _take(
        lines, rf"   Number of transitions to forwarding state: ({_NUM})"
    )
    _number(transitions, 0, 2**64 - 1)
    traits, edge = _links(lines, mst)
    sent, received = _take(lines, _COUNTERS)
    for value in (sent, received):
        _number(value, 0, 2**64 - 1)
    values = (
        number,
        name,
        status,
        cost,
        priority,
        port_id,
        root,
        root_mac,
        designated,
        designated_mac,
        designated_port,
        designated_cost,
        *timings,
        transitions,
        *traits,
        sent,
        received,
    )
    row = {**bridge, **dict(zip(_PORT, values, strict=True))}
    if not same:
        state = "broken_root_differs"
    elif broken:
        state = "broken"
    elif edge:
        state = "edge_trunk_marker"
    else:
        state = status.replace(" ", "_")
    return row, {"state": state}


def _read(body):
    _need(type(body) is bytes and body, "empty_output")
    _need(len(body) <= 4 << 20, "response_limit")
    clean = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not re.search(rb"[^\x20-\x7e\n]", clean), "unsupported_control")
    lines = deque()
    for raw in clean.decode("ascii").split("\n"):
        _need(len(raw) <= 4096, "line_too_long")
        if raw.rstrip():
            lines.append(raw.rstrip())
            _need(len(lines) <= 65536, "response_limit")
    _need(lines, "empty_output")
    if len(lines) == 1 and lines[0] == "No spanning tree instance exists.":
        raise ValueError("no_spanning_tree_instance")
    if any(line.lstrip().startswith("%") for line in lines):
        raise ValueError("command_rejected")
    rows, notes, seen = [], [], set()
    mode = None
    port_names, port_numbers = {}, {}
    while lines:
        bridge, root_number = _instance(lines)
        key = bridge["inst"]
        _need(
            key not in seen and mode in (None, bridge["mode"]),
            "ambiguous_tree_instance",
        )
        mode = bridge["mode"]
        if seen:
            _need(
                key.startswith("G0:") == next(iter(seen)).startswith("G0:"),
                "ambiguous_tree_instance",
            )
        seen.add(key)
        root_matches = 0
        members = set()
        while lines and lines[0].startswith(" Port "):
            row, note = _one_port(lines, bridge, root_number)
            name, number = row["name"], row["port_num"]
            _need(
                name not in members
                and port_names.setdefault(number, name) == name
                and port_numbers.setdefault(name, number) == number,
                "ambiguous_tree_port",
            )
            members.add(name)
            root_matches += int(row["status"] == "root forwarding")
            rows.append(row)
            notes.append(note)
        _need(members, "missing_tree_port")
        _need(root_matches == int(bool(root_number)), "tree_root_unconfirmed")
    return rows, notes


def parse(body):
    """One independently framed row per displayed port within an instance."""
    return _read(body)[0]


def annotations(body, rows):
    actual, notes = _read(body)
    _need(actual == rows, "tree_projection_mismatch")
    return notes


def _detail_counts(rows):
    # The caller provides parsed observations from one display. Recheck the
    # identities and status vocabulary used for counting, without pairing
    # devices or establishing eligibility from another table.
    totals = defaultdict(Counter)
    used = set()
    names, numbers, headers = {}, {}, {}
    scope = None
    for row in rows:
        _need(type(row) is dict and row.keys() == set(COLUMNS))
        _need(all(type(v) is str and len(v) <= 256 for v in row.values()))
        key, mode = row["inst"], row["mode"]
        _index(key)
        _need(not key.startswith("G0:") and mode in ("ieee", "rstp", "mstp"))
        _need((key == "MST0") == (mode == "mstp") and scope in (None, mode))
        scope = mode
        port, name = row["port_num"], row["name"]
        _number(port, 1, 4095)
        _port(name)
        _need(names.setdefault(port, name) == name and (key, port) not in used)
        _need(numbers.setdefault(name, port) == port and (key, name) not in used)
        _need(row["port_identifier"] == f"{row['port_priority']}.{port}.")
        _port_id(row["port_identifier"][:-1])
        header = tuple(row[k] for k in _BRIDGE)
        _need(headers.setdefault(key, header) == header)
        _ranking(row)
        used.update(((key, port), (key, name)))
        status = row["status"]
        _need(
            status in _STATES
            or status == (_MST_BROKEN if mode == "mstp" else _VLAN_BROKEN)
        )
        totals[key][_STATES.get(status, "unclassified")] += 1
    return totals


def _summary_counts(rows):
    result = {}
    for row in rows:
        _need(type(row) is dict and row.keys() == _SUMMARY)
        _need(all(type(v) is str and len(v) <= 9 for v in row.values()))
        key = row["id"]
        _index(key)
        _need(key not in result and not key.startswith("G0:"))
        values = {k: _number(row[k]) for k in _COUNT}
        _need(sum(values.values()) == _number(row["stp_active"]))
        result[key] = values
    return result


def compare_summary(rows, summary_rows):
    """Compare already qualified, same-device observations after both parses.

    The caller resolves unique device, log and event provenance. An aggregate
    count cannot certify port identities, determine a missing role or confirm
    that the device state stayed constant between the two observations.
    """
    result = {
        "state": "unknown",
        "reason": "no_comparable_rows",
        "ports": None,
        "detail_instances": None,
        "summary_instances": None,
        "matched_instances": None,
        "different_instances": None,
        "unclassified_instances": None,
        "detail_only": None,
        "summary_only": None,
    }
    if not (
        type(rows) is list and type(summary_rows) is list and rows and summary_rows
    ):
        return result
    try:
        _need(len(rows) <= 65536 and len(summary_rows) <= 4095)
        detail = _detail_counts(rows)
        summary = _summary_counts(summary_rows)
        _need(("MST0" in detail) == ("MST0" in summary))
        _need("MST0" not in summary or len(summary) == 1)
    except ValueError:
        return {**result, "reason": "invalid_or_unsupported_scope"}
    common = detail.keys() & summary.keys()
    changed = unknown = 0
    for key in common:
        actual, reference = detail[key], summary[key]
        if actual.total() != sum(reference.values()) or any(
            actual[k] > reference[k] for k in _COUNT
        ):
            changed += 1
        elif actual["unclassified"]:
            # Never coerce broken or inconsistent states to blocking.
            unknown += 1
    result.update(
        ports=len(rows),
        detail_instances=len(detail),
        summary_instances=len(summary),
        matched_instances=len(common) - changed - unknown,
        different_instances=changed,
        unclassified_instances=unknown,
        detail_only=len(detail.keys() - summary.keys()),
        summary_only=len(summary.keys() - detail.keys()),
    )
    if result["detail_only"] or result["summary_only"]:
        result.update(state="disagreement", reason="different_instance_sets")
    elif changed:
        result.update(state="disagreement", reason="different_counts")
    elif unknown:
        result.update(reason="unclassified_port_status")
    else:
        result.update(state="agreement", reason="same_displayed_counts")
    return result
