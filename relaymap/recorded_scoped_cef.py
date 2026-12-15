"""Recorded named IOS CEF tables. No transport or live request builder.

Validate the printed VRF against earlier evidence. Treat a route's
recursive next hop and the indented terminal paths as different levels.
See docs/recorded-scoped-cef.md for the field sources and limits.
"""

import ipaddress
import re
from collections import Counter, defaultdict
from dataclasses import dataclass

from . import recorded_cef as cef
from . import recorded_vrf as vrf
from .archive_reader import MAX_LINE, encoded, sha
from .forwarding_tables import DETAIL as DATASET
from .forwarding_tables import IOS
from .scopes import match_vrf

COLUMNS = cef.COLUMNS
_NAME = r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}"
_REQUEST = re.compile(rf"show ip cef vrf ({_NAME}) detail")
_TABLE = re.compile(rf"VRF ({_NAME})")
_ID = re.compile(r" Table id 0x[1-9A-F][0-9A-F]{0,7}")
_VIA = re.compile(rf"  recursive via ({cef._ADDR})(?: label ([1-9][0-9]{{0,6}}))?")
_OTHER = re.compile(r"  local label info: other/([1-9][0-9]{0,6})")
_RR = re.compile(r"  1 RR source \[(heavily shared|no flags)\]")
_ATTACHMENT = re.compile(r"    attached to (\S+)")
_INTEREST = ("  Interest List:", "     - exported attached prefix tracking")
_DEFAULT_FLAGS = "default route handler, default route"
_RIB = "rib defined all labels"
_NO_LABEL = "rib only nolabel, rib defined all labels"
_VIA_LABEL = "recursive via"


@dataclass
class _Item:
    net: ipaddress.IPv4Network
    row: dict
    note: dict
    cover: str = ""
    totals: tuple = ()


def identify(family, name):
    """Only the whole saved form can select a reader. Never print its argument."""
    if (
        family != "cisco@ios"
        or type(name) is not str
        or not 8 < len(name) <= 80
        or not vrf.has_filter(name)
    ):
        return None
    header = _REQUEST.fullmatch(name[:-8])
    if header and vrf._valid_scope(header[1]):
        return vrf.Selection(DATASET, header[1])
    return None


def _need(value, code="incomplete_scoped_cef"):
    if not value:
        raise ValueError(code)


def _local(item, lines):
    _need(lines)
    value = _OTHER.fullmatch(lines[0])
    _need(value)
    cef._label(value[1])
    item.note["local_label_info"] = "other/" + value[1]
    return lines[1:]


def _attached_port(port, *, allow_loop=False):
    if allow_loop and port.startswith("Loopback"):
        cef._port(port, loop=True)
    else:
        cef._port(port, subinterface=True)
        _need("." in port)


def _recursive(item, lines, flags):
    _need(flags in (_RIB, _NO_LABEL))
    matched = _VIA.fullmatch(lines[0])
    _need(matched)
    address, tag = matched.groups("")
    cef._address(address)
    item.note[_VIA_LABEL] = address
    if flags == _NO_LABEL:
        _need(len(lines) == 2 and not tag)
        port = _ATTACHMENT.fullmatch(lines[1])
        _need(port)
        _attached_port(port[1])
        item.row["nexthop"] = [address]
        item.row["interface"] = [port[1]]
        item.note.update(state="recursive_attachment", outgoing_label=[""])
        return
    _need(tag and len(lines) in (2, 3))
    cef._label(tag)
    labels = []
    for line in lines[1:]:
        _need(line.startswith("    "))
        child = cef._HOP.fullmatch(line[2:])
        _need(child and child[3] and child[3] != "explicit-null")
        hop, port, label = child.groups()
        cef._address(hop)
        cef._port(port)
        cef._label(label)
        _need(hop not in item.row["nexthop"] and port not in item.row["interface"])
        item.row["nexthop"].append(hop)
        item.row["interface"].append(port)
        labels.append(label)
    item.note.update(state="recursive_nexthops", label=tag, outgoing_label=labels)


def _connected(item, lines, flags):
    exported = flags.endswith(", " + _NO_LABEL)
    if exported:
        flags = flags.removesuffix(", " + _NO_LABEL)
        _need(tuple(lines[:2]) == _INTEREST)
        lines = lines[2:]
    else:
        lines = _local(item, lines)
    if flags == cef._LOOP:
        _need(len(lines) == 2 and item.net.prefixlen == 32)
        source = cef._INTERFACE.fullmatch(lines[0])
        _need(source and source[2] == "local, source eligible")
        port = source[1]
        cef._port(port, loop=True)
        _need(lines[1] == "  receive for " + port)
        item.note["state"] = "loopback_receive"
        item.row["nexthop"] = ["receive"]
    else:
        _need(
            flags == cef._CONNECTED
            and len(lines) in (3, 4)
            and 1 <= item.net.prefixlen <= 30
        )
        labels = (
            "  Covered dependent prefixes: ",
            "    need deagg: ",
            "    notify cover updated: ",
        )
        numbers = []
        for prefix, line in zip(labels[: len(lines) - 1], lines[:-1], strict=True):
            _need(line.startswith(prefix))
            v = line[len(prefix) :]
            _need(re.fullmatch(cef._INDEX, v))
            numbers.append(int(v))
        if len(numbers) == 3:
            _need(numbers[-1] > 0)
        else:
            numbers.append(0)
        item.totals = tuple(numbers)
        port = lines[-1].removeprefix("  attached to ")
        _need("  attached to " + port == lines[-1])
        _attached_port(port, allow_loop=True)
        item.note["state"] = "connected_prefix"
        item.row["nexthop"] = ["attached"]
    item.row["interface"] = [port]


def _interface(item, lines, flags):
    _need(item.net.prefixlen == 32)
    if flags == "attached":
        _need(len(lines) in (3, 4))
        source = cef._ADJ.fullmatch(lines[0])
        _need(source and source[2] == str(item.net.network_address))
        cover = cef._COVER.fullmatch(lines[1])
        _need(cover and cover[1] == "adjfib")
        item.cover = cover[2]
        if len(lines) == 4:
            rr = _RR.fullmatch(lines[2])
            _need(rr)
            item.note["rr_source"] = [rr[1]]
        _need(lines[-1] == "  attached to " + source[1])
        item.note["state"] = "attached_host"
        item.row["nexthop"] = ["attached"]
    else:
        _need(flags in ("receive", cef._LOCAL_RECEIVE))
        dependent = flags == "receive"
        _need(len(lines) == (3 if dependent else 2))
        source = cef._INTERFACE.fullmatch(lines[0])
        _need(
            source and source[2] == ("none" if dependent else "local, source eligible")
        )
        if dependent:
            cover = cef._COVER.fullmatch(lines[1])
            _need(cover and cover[1] == "cover need deagg")
            item.cover = cover[2]
        _need(lines[-1] == "  receive for " + source[1])
        item.note["state"] = "covered_receive" if dependent else "interface_receive"
        item.row["nexthop"] = ["receive"]
    _attached_port(source[1], allow_loop=flags != "attached")
    item.row["interface"] = [source[1]]


def _section(block, epoch, name):
    head = cef._PREFIX.fullmatch(block[0])
    _need(head and head[2] == epoch and not head[4] and len(block) > 1)
    prefix, _, flags, _ = head.groups("")
    net = ipaddress.IPv4Network(prefix)
    _need(str(net) == prefix)
    row = dict(zip(COLUMNS, (*prefix.split("/"), [], []), strict=True))
    note = {"vrf": name, "epoch": epoch, "flags": flags.split(", ") if flags else []}
    item = _Item(net, row, note)
    lines = block[1:]
    if prefix == cef._DEFAULT:
        _need(flags == _DEFAULT_FLAGS and lines == ["  no route"])
        note["state"] = "no_route"
        row["nexthop"] = ["no route"]
    elif prefix in cef._SPECIAL:
        action = cef._SPECIAL[prefix]
        _need(flags == ("receive" if action == "receive" else ""))
        _need(lines == ["  Special source: " + action, "  " + action])
        row["nexthop"] = [action]
        note["state"] = "special_" + action
    else:
        cef._address(str(net.network_address))
        if flags.startswith("attached, connected, "):
            _connected(item, lines, flags)
        elif flags in ("receive", "attached", cef._LOCAL_RECEIVE):
            _interface(item, lines, flags)
        else:
            if lines[0].startswith("  local label info:"):
                _need(flags in ("", _NO_LABEL))
                lines = _local(item, lines)
                _need(lines)
            if lines[0].startswith("  recursive via "):
                _recursive(item, lines, flags)
            else:
                _need(len(lines) == 1 and flags in ("", _NO_LABEL))
                _need(("local_label_info" in note) == (flags == ""))
                path = cef._HOP.fullmatch(lines[0])
                _need(path and not path[3])
                cef._address(path[1])
                cef._port(path[2])
                row.update(nexthop=[path[1]], interface=[path[2]])
                note.update(state="direct_nexthop", outgoing_label=[""])
    return item


def _links(items):
    owners = {}
    locals_ = {}
    ends = defaultdict(set)
    adjs = defaultdict(set)
    hosts = {}
    attached = []
    repeats = {}
    tags = set()
    for item in items:
        note = item.note
        role = note["state"]
        ports = item.row["interface"]
        ip = item.net.network_address
        if "local_label_info" in note:
            tag = note["local_label_info"]
            _need(tag not in tags)
            tags.add(tag)
        if role == "connected_prefix":
            _need(ports[0] not in owners)
            owners[ports[0]] = item
        elif role == "interface_receive":
            _need(ports[0] not in locals_)
            locals_[ports[0]] = ip
        elif role == "covered_receive":
            ends[item.cover].add((ip, ports[0]))
        elif role == "attached_host":
            adjs[item.cover].add((ip, ports[0]))
            hosts[str(ip)] = ports[0]
        elif role == "recursive_attachment":
            attached.append((note[_VIA_LABEL], ports[0]))
        elif role == "recursive_nexthops":
            # Preserve path order, but check all repetitions independent
            # of order. Never move a label onto a different path.
            paths = sorted(
                zip(item.row["nexthop"], ports, note["outgoing_label"], strict=True)
            )
            _need(
                repeats.setdefault(note[_VIA_LABEL], paths) == paths,
                "scoped_cef_path_conflict",
            )
    _need(owners.keys() == locals_.keys())
    for port, owner in owners.items():
        net = owner.net
        boundary = {net.network_address, net.broadcast_address}
        _need(locals_[port] in net and locals_[port] not in boundary)
        edge = ends.pop(str(net), set())
        _need(edge == {(a, port) for a in boundary})
        neighbors = adjs.pop(str(net), set())
        if port.startswith("Loopback"):
            # The supported non-host loopback has a connected prefix,
            # both endpoint receives and its own address, never an adjacency.
            _need(net.prefixlen == 24 and not neighbors)
        _need(
            all(
                p == port and addr in net and addr not in boundary
                for addr, p in neighbors
            )
        )
        _need(owner.totals == (len(edge) + len(neighbors), len(edge), len(neighbors)))
    _need(not ends and not adjs)
    for address, port in attached:
        _need(
            hosts.get(address) == port and address not in repeats,
            "scoped_cef_attachment_conflict",
        )


def _read(body):
    _need(type(body) is bytes and 0 < len(body) <= MAX_LINE)
    stripped = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not re.search(rb"[^\x20-\x7e\n]", stripped))
    lines = []
    starts = []
    for text in stripped.decode("ascii").split("\n"):
        _need(len(text) <= 4096)
        if not text.strip():
            continue
        # Terminal whitespace cannot turn a different printed scope
        # or a partial annotation into a supported line.
        _need(text == text.rstrip())
        if len(lines) >= 5 and not text.startswith(" "):
            starts.append(len(lines))
        lines.append(text)
        _need(len(lines) <= 65536)
    _need(len(lines) > 5 and lines[0] == "IPv4 CEF is enabled and running")
    marker = _TABLE.fullmatch(lines[1])
    _need(marker and vrf._valid_scope(marker[1]), "scoped_cef_header_mismatch")
    name = marker[1]
    count = cef._BASE.fullmatch(lines[2])
    epoch = cef._EPOCH.fullmatch(lines[4])
    _need(count and epoch and _ID.fullmatch(lines[3]))
    _need(
        int(epoch[1]) < 2**32
        and count[1] == count[2] == epoch[2]
        and int(count[1]) == len(starts)
        and starts[0] == 5,
        "scoped_cef_count_mismatch",
    )
    items = []
    material = lines[:5]
    for a, b in zip(starts, starts[1:] + [len(lines)], strict=True):
        section = lines[a:b]
        item = _section(section, epoch[1], name)
        if items:
            _need(items[-1].net < item.net, "ambiguous_scoped_cef")
        items.append(item)
        # The template has no carrier for local labels or both levels
        # of a labeled recursive section. Only independently checked
        # metadata leaves this second view. The physical paths stay intact.
        for text in section:
            if _OTHER.fullmatch(text):
                continue
            if item.note["state"] == "recursive_nexthops" and _VIA.fullmatch(text):
                continue
            material.append(text)
    _need({cef._DEFAULT, *cef._SPECIAL} <= {str(v.net) for v in items})
    _links(items)
    cef._corroborate(material, [v.row for v in items])
    return name, items


def _receipt(records, event, fields, *, scoped):
    _need(
        type(records) is tuple and len(records) == 1,
        "scoped_cef_routes_unavailable" if scoped else "scoped_cef_base_unavailable",
    )
    prior = records[0]
    keys = {"event", "rows", "rows_sha256"}
    if scoped:
        keys.add("scope")
    _need(type(prior) is dict and prior.keys() == keys)
    _need(type(prior["event"]) is int and 0 < prior["event"] < event)
    rows = prior["rows"]
    _need(type(rows) is list and rows)
    _need(
        all(
            type(r) is dict
            and r.keys() == fields
            and all(type(x) is str for x in r.values())
            for r in rows
        )
    )
    _need(sha(encoded(rows)) == prior["rows_sha256"], "scoped_cef_route_digest")
    return prior


def _evidence(scope, event, prior, prior_routes, base_routes, context):
    from .checks import columns

    inventory = vrf._inventory(prior, scope, context)
    _need(type(event) is int and event > 1)
    fields = set(columns(IOS, "routes"))
    named = _receipt(prior_routes, event, fields, scoped=True)
    base = _receipt(base_routes, event, fields, scoped=False)
    proof = named["scope"]
    _need(type(proof) is dict and proof.get("basis") == "native_heading")
    for key in ("scope_key", "inventory_event", "inventory_row", "inventory_sha256"):
        _need(
            type(proof.get(key)) is type(context[key]) and proof[key] == context[key],
            "scoped_cef_inventory_mismatch",
        )
    _need(
        proof.get("linked_rows") == len(named["rows"])
        and type(proof["linked_rows"]) is int
    )
    _need(
        context["inventory_event"] < base["event"] < named["event"] < event,
        "scoped_cef_event_order",
    )
    _need(all(r["vrf"] == scope for r in named["rows"]), "scoped_cef_route_scope")
    _need(all(not r["vrf"] for r in base["rows"]), "scoped_cef_route_scope")
    return inventory, named, base


def _memberships(inventory, claims):
    """Check comparable claims only. Absence from an inventory proves nothing."""
    owners = defaultdict(list)
    for member in inventory:
        labels = member.get("interfaces")
        _need(type(labels) is list and all(type(v) is str and v for v in labels))
        for label in labels:
            key = vrf._port(label)
            if key:
                owners[key].append((member["vrf"], label))
    checked = short = 0
    for port, (scope, n) in claims.items():
        labels = owners.get(vrf._port(port), [])
        if not labels:
            continue
        _need(len(labels) == 1 and labels[0][0] == scope, "scoped_cef_owner_conflict")
        _, label = labels[0]
        if label != port:
            start, number = vrf._PORT.fullmatch(label).groups()
            _need(
                start in vrf._SHORT and vrf._SHORT[start] + number == port,
                "scoped_cef_owner_conflict",
            )
            short += n
        checked += n
    return checked, short


def _correlate(items, inventory, named, base):
    routes = {}
    underlay = defaultdict(list)
    for row in named["rows"]:
        key = row["network"] + "/" + row["prefix_length"]
        _need(key not in routes, "ambiguous_scoped_cef_route")
        routes[key] = row
    for row in base["rows"]:
        if row["prefix_length"] == "32":
            underlay[row["network"]].append(row)
    counts = {
        "recursive_rows": 0,
        "recursive_paths": 0,
        "attached_rows": 0,
        "cross_scope_rows": 0,
        "direct_paths": 0,
    }
    referenced = set()
    owners = {}
    claims = {}

    def claim(port, scope):
        prior, n = claims.get(port, (scope, 0))
        _need(prior == scope, "scoped_cef_owner_conflict")
        claims[port] = (scope, n + 1)

    for item in items:
        note = item.note
        role = note["state"]
        if role in (
            "no_route",
            "special_drop",
            "special_receive",
            "attached_host",
            "covered_receive",
        ):
            continue
        route = routes.pop(str(item.net), None)
        _need(route, "scoped_cef_route_missing")
        proto = route["protocol"]
        port = route["nexthop_if"]
        hop = route["nexthop_ip"]
        other = route["nexthop_vrf"]
        local = "local_label_info" in note
        if other:
            _need(
                role == "recursive_attachment"
                and not local
                and other != note["vrf"]
                and vrf._valid_scope(other),
                "scoped_cef_route_scope",
            )
            if other not in referenced:
                _, issue = match_vrf(IOS, other, inventory)
                _need(not issue, "scoped_cef_route_scope")
                referenced.add(other)
            counts["cross_scope_rows"] += 1
        if role in ("recursive_nexthops", "recursive_attachment"):
            _need(
                proto == "B" and not port and hop == note[_VIA_LABEL],
                "scoped_cef_recursive_mismatch",
            )
            if role == "recursive_nexthops":
                witnesses = underlay.get(hop, [])
                _need(
                    witnesses
                    and all(
                        v["protocol"] == "O" and not v["nexthop_vrf"] for v in witnesses
                    ),
                    "scoped_cef_path_unconfirmed",
                )
                baseline = Counter(
                    (v["nexthop_ip"], v["nexthop_if"]) for v in witnesses
                )
                paths = Counter(
                    zip(item.row["nexthop"], item.row["interface"], strict=True)
                )
                _need(baseline == paths, "scoped_cef_path_mismatch")
                counts["recursive_rows"] += 1
                counts["recursive_paths"] += len(witnesses)
            else:
                _need(local != bool(other), "scoped_cef_route_scope")
                claim(item.row["interface"][0], other or note["vrf"])
                counts["attached_rows"] += 1
        elif role == "direct_nexthop":
            _need(
                proto == ("S" if local else "B")
                and item.row["interface"] == [port]
                and item.row["nexthop"] == [hop],
                "scoped_cef_route_mismatch",
            )
            counts["direct_paths"] += 1
        else:
            expected = "L" if role == "interface_receive" else "C" if local else "B"
            if role == "connected_prefix":
                owners[port] = expected
            if expected == "C":
                claim(port, note["vrf"])
            _need(
                proto == expected and not hop and item.row["interface"] == [port],
                "scoped_cef_route_mismatch",
            )
    _need(not routes and counts["recursive_rows"], "scoped_cef_route_mismatch")
    # An imported BGP prefix cannot establish ownership of the interface
    # in the containing VRF. A separate explicit next-hop VRF may do so.
    for port, (scope, _) in claims.items():
        if port in owners:
            _need(
                (owners[port] == "C") == (scope == items[0].note["vrf"]),
                "scoped_cef_owner_conflict",
            )
    checked, short = _memberships(inventory, claims)
    counts["membership_rows"] = checked
    counts["abbreviation_rows"] = short
    return counts


def validate(profile, selection, body, event, prior, prior_routes, base_routes):
    """Check an attributed named response and return only masked proof in context."""
    context = {
        "scope_key": None,
        "basis": "unconfirmed",
        "inventory_event": None,
        "inventory_row": None,
        "inventory_sha256": None,
        "linked_rows": 0,
        "abbreviation_rows": 0,
    }
    if (
        profile != IOS
        or type(selection) is not vrf.Selection
        or selection.dataset != DATASET
        or not vrf._valid_scope(selection.scope)
    ):
        return None, context, "invalid_recorded_scope"
    context["scope_key"] = selection.scope_key
    try:
        inventory, named, base = _evidence(
            selection.scope, event, prior, prior_routes, base_routes, context
        )
        name, items = _read(body)
        _need(name == selection.scope, "scoped_cef_header_mismatch")
        counts = _correlate(items, inventory, named, base)
    except (
        TypeError,
        ValueError,
        KeyError,
        AttributeError,
        RecursionError,
        OverflowError,
    ) as exc:
        code = str(exc)
        if code not in {
            "scoped_cef_header_mismatch",
            "scoped_cef_path_conflict",
            "scoped_cef_attachment_conflict",
            "scoped_cef_count_mismatch",
            "ambiguous_scoped_cef",
            "scoped_cef_routes_unavailable",
            "scoped_cef_base_unavailable",
            "scoped_cef_route_digest",
            "scoped_cef_inventory_mismatch",
            "scoped_cef_owner_conflict",
            "scoped_cef_event_order",
            "scoped_cef_route_scope",
            "ambiguous_scoped_cef_route",
            "scoped_cef_route_missing",
            "scoped_cef_recursive_mismatch",
            "scoped_cef_path_unconfirmed",
            "scoped_cef_path_mismatch",
            "scoped_cef_route_mismatch",
            "vrf_inventory_unavailable",
            "vrf_inventory_ambiguous",
            "vrf_inventory_digest",
            "vrf_not_observed",
            "vrf_ambiguous",
            "vrf_spelling_mismatch",
        }:
            code = "unconfirmed_scoped_cef"
        return None, context, code
    context.update(
        basis="named_cef_and_route_paths",
        linked_rows=len(items),
        route_event=named["event"],
        route_rows_sha256=named["rows_sha256"],
        base_route_event=base["event"],
        base_route_rows_sha256=base["rows_sha256"],
        **counts,
    )
    return [item.row for item in items], context, None


def annotations(body, rows):
    """Retain the two label roles only in the verified private table projection."""
    _, items = _read(body)
    _need([item.row for item in items] == rows, "scoped_cef_projection_mismatch")
    return [item.note for item in items]
