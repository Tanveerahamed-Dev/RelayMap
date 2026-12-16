"""A narrow reader for saved IOS XE IPv6 RIB displays, not a collector.

Shape references: Cisco IOS XE 17.x IP Routing Configuration Guide, BGP
IPv6 Admin Distance, p. 3; 4000 Series ISR Basic Router Configuration;
Catalyst 9500 17.15.x IP Addressing Services, Table 82; and the IOS/IOS XE
seven-entry display in Cisco's IPv6 remote black-hole example. A printed
route count cannot certify the upstream capture, or any forwarding state.
"""

import re
from io import BytesIO
from ipaddress import IPv6Address, IPv6Network


_MAX_BYTES = 16 << 20
_MAX_LINE = 4096
_MAX_PREFIXES = 65536
_MAX_PATHS = 131072
_MAX_VIAS = 256
_TITLE = re.compile(
    r"IPv6 Routing Table - (?:(\S{1,64}) - )?(0|[1-9][0-9]{0,6}) (entry|entries)"
)
_PREFIX = re.compile(
    r"([A-Z][A-Z0-9]{0,3})[ \t]+([a-fA-F0-9:]{2,39}/(?:0|[1-9][0-9]{0,2}))"
    r"[ \t]+\[(0|[1-9][0-9]{0,2})/(0|[1-9][0-9]{0,9})\]"
)
_VIA = re.compile(r"[ \t]+via[ \t]+([^, \t]+)(?:,[ \t]+(.+))?")
_ADDRESS = re.compile(r"[a-fA-F0-9:]{2,39}")
_PART = r"(?:0|[1-9][0-9]{0,3})"
_PORT = re.compile(
    rf"(?:Ethernet|FastEthernet|GigabitEthernet|TenGigabitEthernet|Serial){_PART}(?:/{_PART}){{1,2}}"
    rf"|(?:Loopback|Tunnel){_PART}|Vlan[1-9][0-9]{{0,3}}|Null0?"
)
_LOCAL = {"C", "L", "LC"}
_SPECIAL = {"fe80::/10", "ff00::/8"}
_ALLOWED = _LOCAL | {"B", "S", "O", "OE2"}
_NULL = {"Null", "Null0"}


# Check the *whole* code legend, including codes outside this reader's
# admitted route subset. Unknown lines must not disappear as "banner text".
_LABELS = {
    "B": "BGP", "C": "Connected", "D": "EIGRP", "DCE": "Destination",
    "EX": "EIGRP external", "H": "NHRP", "I1": "ISIS L1", "I2": "ISIS L2",
    "IA": "ISIS interarea", "IS": "ISIS summary", "L": "Local", "ND": "ND Default",
    "NDp": "ND Prefix", "NDr": "Redirect", "O": "OSPF Intra", "OI": "OSPF Inter",
    "OE1": "OSPF ext 1", "OE2": "OSPF ext 2", "ON1": "OSPF NSSA ext 1",
    "ON2": "OSPF NSSA ext 2", "R": "RIP", "S": "Static", "U": "Per-user Static route",
    "a": "Application", "lA": "LISP away", "la": "LISP alt", "ld": "LISP dyn-eid",
    "lr": "LISP site-registrations", "ls": "LISP site",
}


def _layout(groups, **variants):
    labels = _LABELS | variants
    return tuple(", ".join(f"{key} - {labels[key]}" for key in group.split()) for group in groups)


_XE = ("C L S U", "B R H I1", "I2 IA IS D", "EX ND NDp DCE", "NDr O OI OE1", "OE2 ON1 ON2")
_SHORT = ("C L S R B", "I1 I2 IA")
_CATALYST = ("C L S R B", "U", "I1 I2 IA IS", "O OI OE1 OE2")
_INTRA = {"O": "OSPF intra", "OI": "OSPF inter"}
_ISR = _layout(_XE + ("ls ld a",), ld="LISP dyn-EID")
_LEGENDS = (
    _layout(_XE + ("la lr ld", "lA a")),
    _ISR,
    # The 4000 series guide wraps the DCE name onto its own physical line.
    _ISR[:3] + (_ISR[3].removesuffix(" Destination"), "Destination") + _ISR[4:],
    _layout(("C L S U", "B R I1 I2", "IA IS D EX", "ND", "O OI OE1 OE2", "ON1 ON2"),
            ND="Neighbor Discovery"),
    _layout(_CATALYST, **_INTRA),
    _layout(_CATALYST + ("ON1 ON2",), **_INTRA),
    _layout(_SHORT),
    _layout(_SHORT, IA="IIS interarea"),  # Literal spelling in Table 82's example.
)


class _Hold(Exception):
    """Only fixed reasons may be surfaced. Never include response bytes."""


def _lines(body):
    if type(body) is not bytes or not body:
        raise _Hold("missing_response")
    if len(body) > _MAX_BYTES:
        raise _Hold("response_limit")
    if not body.endswith(b"\n"):
        raise _Hold("unterminated_line")
    stream = BytesIO(body)
    line = 0
    while value := stream.readline(_MAX_LINE + 3):
        line += 1
        if line > 1 << 20:
            raise _Hold("line_count_limit")
        value = value.removesuffix(b"\n").removesuffix(b"\r")
        if len(value) > _MAX_LINE:
            raise _Hold("line_limit")
        if not re.fullmatch(rb"[\t -~]*", value):
            raise _Hold("unsupported_bytes")
        if text := value.rstrip(b" \t"):
            yield line, text.decode("ascii")


def _legend(lines):
    _, first = next(lines, (None, ""))
    if not first.startswith("Codes:"):
        raise _Hold("missing_legend")
    items = [" ".join(first[6:].split())]
    while True:
        choices = [parts for parts in _LEGENDS if parts[:len(items)] == tuple(items)]
        if not choices:
            raise _Hold("unsupported_legend")
        first_route = next(lines, None)
        text = " ".join(first_route[1].split()) if first_route else ""
        if any(len(parts) > len(items) and parts[len(items)] == text for parts in choices):
            items.append(text)
        elif tuple(items) in choices:
            codes = {pair.split()[0] for item in items for pair in item.split(", ")}
            return codes | {"LC"}, first_route
        else:
            raise _Hold("unsupported_legend")


def _route(match, line, number, codes):
    code, value, distance, metric = match.groups()
    if code not in _ALLOWED or code not in codes:
        raise _Hold("unsupported_code")
    try:
        network = IPv6Network(value, strict=True)
    except ValueError:
        raise _Hold("invalid_prefix") from None
    prefix = str(network)
    if network.network_address.ipv4_mapped is not None:
        raise _Hold("invalid_prefix")
    if prefix in _SPECIAL:
        if code != "L":
            raise _Hold("unsupported_prefix")
    elif (network.network_address.is_multicast or network.network_address.is_link_local
          or (network.prefixlen == 128 and network.network_address.is_unspecified)
          or (code in {"L", "LC"} and network.prefixlen != 128)):
        raise _Hold("unsupported_prefix")
    distance, metric = int(distance), int(metric)
    if (distance >= 255 or metric > 0xffffffff
            or (code in _LOCAL and (distance or metric)) or (code not in _LOCAL and not distance)):
        raise _Hold("invalid_distance_metric")
    return {
        "row_number": number, "prefix": prefix, "code": code, "distance": distance,
        "metric": metric, "prefix_line": line, "paths": [],
    }


def _path(match, route, line):
    value, tail = match.groups()
    code = route["code"]
    if tail in {"directly connected", "receive"}:
        form = "receive" if tail == "receive" else "directly_connected"
        if code not in ({"L", "LC"} if form == "receive" else {"C", "S"}):
            raise _Hold("inconsistent_path")
        via, interface = None, value
    else:
        form, interface = "address", tail
        if not _ADDRESS.fullmatch(value):
            raise _Hold("invalid_via")
        try:
            hop = IPv6Address(value)
        except ValueError:
            raise _Hold("invalid_via") from None
        if hop.ipv4_mapped is not None or hop.is_multicast or hop.is_loopback:
            raise _Hold("invalid_via")
        if hop.is_link_local and (not interface or interface in _NULL):
            raise _Hold("link_local_interface_required")
        if not interface and code not in {"B", "S"}:
            raise _Hold("missing_interface")
        if hop.is_unspecified:
            if code not in _LOCAL and not (code == "O" and interface == "Null0"):
                raise _Hold("inconsistent_path")
        elif code in _LOCAL:
            raise _Hold("inconsistent_path")
        via = str(hop)
    if interface is not None and (
        not _PORT.fullmatch(interface) or (interface.startswith("Vlan") and int(interface[4:]) > 4094)
    ):
        raise _Hold("unsupported_interface")
    null = interface in _NULL
    if ((route["prefix"] in _SPECIAL and not null) or (null and code not in {"S", "L", "O"})
            or (null and code == "L" and route["prefix"] not in _SPECIAL)):
        raise _Hold("inconsistent_path")
    return {
        "path_position": len(route["paths"]) + 1, "via": via, "interface": interface,
        "null_interface": null, "form": form, "via_line": line,
    }


def read_ios_xe_ipv6_rib(body: bytes) -> dict:
    """Read one labelled default table. Never expose a partial route set.

    One prefix heading is one row; its vias are ordered observations, not
    inferred ECMP. Positions and physical lines are one-based. An interface-
    only via has a null address; a printed :: token stays explicit. Null
    interface names are labels, not an inferred discard or packet result.
    """
    report = {
        "status": "unqualified", "reason": None, "vrf": None, "declared_count": None,
        "prefix_count": None, "path_count": None, "rows": [],
    }
    try:
        lines = _lines(body)
        title = _TITLE.fullmatch(next(lines, (None, ""))[1])
        if not title:
            raise _Hold("unsupported_header")
        scope, count, noun = title.groups()
        declared = int(count)
        report["declared_count"] = declared
        if scope is None:
            raise _Hold("unlabelled_scope")
        if scope != "default":
            raise _Hold("unsupported_scope")
        report["vrf"] = scope
        if declared > _MAX_PREFIXES:
            raise _Hold("prefix_limit")
        if noun == "entry" and declared != 1:
            raise _Hold("invalid_count")
        codes, pending = _legend(lines)
        rows = []
        prefixes = set()
        seen = set()
        paths = 0
        while pending:
            line, text = pending
            if match := _PREFIX.fullmatch(text):
                if rows and not rows[-1]["paths"]:
                    raise _Hold("missing_via")
                if len(rows) == _MAX_PREFIXES:
                    raise _Hold("prefix_limit")
                row = _route(match, line, len(rows) + 1, codes)
                if row["prefix"] in prefixes:
                    raise _Hold("duplicate_prefix")
                prefixes.add(row["prefix"])
                rows.append(row)
                seen.clear()
            elif match := _VIA.fullmatch(text):
                if not rows:
                    raise _Hold("orphan_via")
                if paths == _MAX_PATHS or len(seen) == _MAX_VIAS:
                    raise _Hold("path_limit")
                current = rows[-1]
                item = _path(match, current, line)
                key = (item["via"], item["interface"])
                if key in seen:
                    raise _Hold("duplicate_via")
                if seen and (current["code"] in _LOCAL
                             or item["form"] != current["paths"][0]["form"]):
                    raise _Hold("mixed_paths")
                seen.add(key)
                current["paths"].append(item)
                paths += 1
            else:
                raise _Hold("unsupported_line")
            pending = next(lines, None)
        if rows and not rows[-1]["paths"]:
            raise _Hold("missing_via")
        report.update(prefix_count=len(rows), path_count=paths)
        if len(rows) != declared:
            raise _Hold("declared_count_mismatch")
        if not rows:
            raise _Hold("no_data_rows")
        report.update(status="qualified", rows=rows)
    except _Hold as exc:
        report["reason"] = str(exc)
    return report
