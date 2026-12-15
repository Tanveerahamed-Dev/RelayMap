"""Offline IOS-family BGP detail observations. No command builder or transport.

Read only full, framed, independently attributed replies. Never infer scope,
normalize an elapsed counter into a date, or authorize a peer as a target.
See docs/recorded-bgp.md for the observed grammar and explicit hold conditions.
"""

import ipaddress
import re
from collections import deque

from .archive_reader import MAX_LINE, sha
from .catalog import _REJECTION, PAGER

DATASET = "bgp_peer_detail"

# Raw Cisco Genie ShowBgpNeighborSuperParser capture names. Retain separate
# roles for session_state and the optional up/down duration qualifier.
COLUMNS = (
    "af",
    "neighbor",
    "vrf",
    "remote_as",
    "local_as",
    "no_prepend",
    "replace_as",
    "link",
    "bgp_version",
    "router_id",
    "session_state",
    "state",
    "time",
    "last_read",
    "last_write",
    "hold_time",
    "keepalive",
    "sessions",
    "established",
    "dropped",
    "reset",
    "local_host",
)
_MAPPED = "8cf0716c23daf82bb789feb27a42538e434104cdd11df279b464cfc400c99ee9"
_LEGACY = "2f638450d007fcb08c3bda86eae8c600d71a7a039a4743cb5a889c51a2b8ef2b"

_FAMILIES = {
    "IPv4 Unicast",
    "IPv6 Unicast",
    "IPv4 Multicast",
    "VPNv4 Unicast",
    "VPNv4 Multicast",
    "VPNv6 Unicast",
    "L2VPN E-VPN",
    "L2VPN Vpls",
    "MVPNv4 Unicast",
    "MVPNv6 Unicast",
    "VPNv4 Flowspec",
}
# Require complete observed family-header sequences, including empty blocks.
# A suffix of empty families can otherwise be lost without damaging a peer.
_SHORT = ("IPv4 Unicast", "IPv4 Multicast")
_OVERLAY = ("L2VPN E-VPN", "MVPNv4 Unicast")
_VPN = ("IPv4 Unicast", "IPv6 Unicast", "VPNv4 Unicast")
_TAIL = ("IPv4 Multicast", "L2VPN E-VPN", "VPNv4 Multicast", "MVPNv4 Unicast")
_LAYOUTS = {
    ("IPv4 Unicast",),
    _SHORT,
    (*_SHORT, "L2VPN E-VPN"),
    _SHORT + _OVERLAY,
    (*_VPN, "VPNv6 Unicast", *_TAIL),
    (*_VPN, *_TAIL, "MVPNv6 Unicast", "VPNv4 Flowspec"),
}
_IP = r"[0-9.]{7,15}"
_COUNT = r"(?:0|[1-9][0-9]{0,9})"
_CLOCK = r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
_ELAPSED = rf"(?:{_CLOCK}|[1-9][0-9]{{0,3}}d(?:[01]?[0-9]|2[0-3])h)"
_NAME = r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}"
_PORT = r"[A-Za-z][A-Za-z-]{0,31}[0-9]{1,8}(?:[./:][0-9]{1,8}){0,8}"
_AS = rf"{_COUNT}(?:\.{_COUNT})?"
_HEADER = re.compile(
    rf"BGP neighbor is ({_IP}),(?: vrf ({_NAME}),)? remote AS ({_AS}),"
    rf"(?: local AS ({_AS}) (no-prepend) (replace-as),)? (external|internal) link"
)
_STATE = re.compile(
    rf"BGP state = (Established|Idle|Active)(?:, (up|down) for ({_ELAPSED}|never))?"
)
_ACTIVITY = re.compile(
    rf"Last read ({_CLOCK}), last write ({_CLOCK}), hold time is ({_COUNT}), keepalive interval is ({_COUNT}) seconds"
)
_COLUMNS = ("Opens", "Notifications", "Updates", "Keepalives", "Route Refresh", "Total")
_TIMERS = (
    "Retrans",
    "TimeWait",
    "AckHold",
    "SendWnd",
    "KeepAlive",
    "GiveUp",
    "PmtuAger",
    "DeadWait",
    "Linger",
    "ProcessQ",
)
_HEX = r"0x[0-9a-fA-F]{1,16}"


def identify(family, name):
    """Check the whole recorded request. No generic suffix or prefix expansion."""
    if (
        family not in ("cisco@ios", "cisco@ios-xe")
        or type(name) is not str
        or not (0 < len(name) <= 128)
        or not name.isascii()
    ):
        return False
    token = sha(name.encode("ascii"))
    return token == _MAPPED or (family == "cisco@ios" and token == _LEGACY)


def _need(condition, code="incomplete_bgp_peer"):
    if not condition:
        raise ValueError(code)


def _ip(value, *, identifier=False):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("invalid_value") from None
    if identifier:
        _need(
            address.version == 4
            and (address.is_unspecified or 0 < address.packed[0] < 224),
            "invalid_value",
        )
    else:
        _need(
            not (address.is_multicast or address.is_loopback or address.is_unspecified),
            "invalid_value",
        )
        if address.version == 4:
            _need(0 < address.packed[0] < 224, "invalid_value")
    return address


def _take(lines, expr):
    _need(lines)
    match = re.fullmatch(expr, lines.popleft())
    _need(match)
    return match.groups("")


def _line(lines, text):
    _need(lines and lines.popleft() == text)


def _asn(value):
    if "." in value:
        hi, lo = map(int, value.split("."))
        _need(
            1 <= hi <= 65535 and 0 <= lo <= 65535 and (hi, lo) != (65535, 65535),
            "invalid_value",
        )
    else:
        _need(0 < int(value) < 2**32 - 1, "invalid_value")


def _at(lines, prefix):
    return bool(lines and lines[0].startswith(prefix))


def _labels(lines, expected):
    """Consume ordered ancillary lines with bounded decimal cells."""
    for label in expected:
        pattern = re.escape(label).replace(r"\#", rf"({_COUNT})")
        cells = _take(lines, pattern)
        _need(all(int(value) < 2**32 for value in cells), "invalid_value")


def _capabilities(lines):
    _line(lines, "Neighbor capabilities:")
    _line(lines, "Route refresh: advertised and received(new)")
    _line(lines, "Four-octets ASN Capability: advertised and received")
    families = set()
    while _at(lines, "Address family "):
        (family,) = _take(
            lines,
            r"Address family ([A-Za-z0-9 -]+): (?:advertised and received|advertised|received)",
        )
        _need(family in _FAMILIES and family not in families, "ambiguous_bgp_family")
        families.add(family)
    _need(families)
    restart = _at(lines, "Graceful Restart Capability:")
    if restart:
        _line(lines, "Graceful Restart Capability: advertised and received")
        _labels(lines, ("Remote Restart timer is # seconds",))
        _line(lines, "Address families advertised by peer:")
        _line(lines, "IPv4 Unicast (was not preserved)")
        _need("IPv4 Unicast" in families, "bgp_scope_mismatch")
    _take(lines, r"Enhanced Refresh Capability: advertised(?: and received)?")
    _line(lines, "Multisession Capability:")
    return restart, families


def _statistics(lines):
    _line(lines, "Message statistics:")
    _labels(lines, ("InQ depth is #", "OutQ depth is #"))
    _line(lines, "Sent Rcvd")
    values = []
    for role in _COLUMNS:
        sent, recv = _take(lines, rf"{role}: ({_COUNT}) ({_COUNT})")
        _need(max(int(sent), int(recv)) < 2**32, "invalid_value")
        values.append((int(sent), int(recv)))
    # The visible categories can fall short of the printed total. Never
    # invent additional messages or overwrite a counter to make it balance.
    delta = [field[-1] - sum(field[:-1]) for field in zip(*values, strict=True)]
    _need(min(delta) >= 0, "bgp_message_mismatch")
    return "unreconciled" if any(delta) else "balanced"


def _transport(lines, row, peer, layout):
    # The transport section corroborates the peer. Its transient counters,
    # host ports and internal addresses are not added to the observation.
    _labels(lines, ("Connection state is ESTAB, I/O status: #, unread input bytes: #",))
    incoming, outgoing = _take(
        lines,
        rf"Connection is ECN Disabled, Mininum incoming TTL ({_COUNT}), Outgoing TTL ({_COUNT})",
    )
    _need(int(incoming) <= 255 and 0 < int(outgoing) <= 255, "invalid_value")
    row["local_host"], local_port = _take(
        lines, rf"Local host: ({_IP}), Local port: ({_COUNT})"
    )
    remote, foreign_port = _take(
        lines, rf"Foreign host: ({_IP}), Foreign port: ({_COUNT})"
    )
    local = _ip(row["local_host"])
    _need(
        local != peer and local.version == peer.version and _ip(remote) == peer,
        "bgp_peer_mismatch",
    )
    ports = (int(local_port), int(foreign_port))
    _need(
        all(1 <= n <= 65535 for n in ports) and ports.count(179) == 1,
        "bgp_transport_mismatch",
    )
    (table_id,) = _take(lines, rf"Connection tableid \(VRF\): ({_COUNT})")
    _need(
        int(table_id) < 2**32 and (table_id != "0") == bool(row["vrf"]),
        "bgp_scope_mismatch",
    )
    _labels(
        lines,
        (
            "Maximum output segment queue size: #",
            "Enqueued packets for retransmit: #, input: # mis-ordered: # (# bytes)",
        ),
    )
    _take(lines, rf"Event Timers \(current time is {_HEX}\):")
    _line(lines, "Timer Starts Wakeups Next")
    for key in _TIMERS:
        starts, wakes = _take(lines, rf"{key} ({_COUNT}) ({_COUNT}) {_HEX}")
        _need(int(wakes) <= int(starts) < 2**32, "bgp_timer_mismatch")
    _labels(
        lines,
        (
            "iss: # snduna: # sndnxt: #",
            "irs: # rcvnxt: #",
            "sndwnd: # scale: # maxrcvwnd: #",
            "rcvwnd: # scale: # delrcvwnd: #",
            "SRTT: # ms, RTTO: # ms, RTV: # ms, KRTT: # ms",
            "minRTT: # ms, maxRTT: # ms, ACK hold: # ms",
        ),
    )
    # The two-family profile ends its timing panel at ACK hold. Requiring
    # the distinct panel shape avoids accepting a clipped four-family reply.
    if layout != 2:
        _labels(lines, ("uptime: # ms, Sent idletime: # ms, Receive idletime: # ms",))
    (direction,) = _take(lines, r"Status Flags: (active open|passive open, gen tcbs)")
    _need(
        direction.startswith("passive") == (ports[0] == 179), "bgp_transport_mismatch"
    )
    (named,) = _take(lines, r"Option Flags: (VRF id set, )?nagle, path mtu capable")
    _need(bool(named) == bool(row["vrf"]), "bgp_scope_mismatch")
    _take(lines, r"IP Precedence value : [0-7]")
    optimised = _at(lines, "Window update Optimisation")
    if optimised:
        _line(lines, "Window update Optimisation : Disabled")
        _line(lines, "ACK Optimisation : Disabled")
    _labels(lines, ("Datagrams (max data segment is # bytes):",))
    if optimised:
        _labels(lines, ("Peer MSS: #",))
    _labels(
        lines,
        (
            "Rcvd: # (out of order: #), with data: #, total data bytes: #",
            "Sent: # (retransmit: #, fastretransmit: #, partialack: #, Second Congestion: #), with data: #, total data bytes: #",
            "Packets received in fast path: #, fast processed: #, slow path: #",
            "fast lock acquisition failures: #, slow path: #",
        ),
    )
    _take(lines, r"TCP Semaphore 0x(?:[a-fA-F0-9]{8}|[a-fA-F0-9]{12}) FREE")


def _section(af, lines, layout):
    row = dict.fromkeys(COLUMNS, "")
    row["af"] = af
    (
        row["neighbor"],
        row["vrf"],
        row["remote_as"],
        row["local_as"],
        row["no_prepend"],
        row["replace_as"],
        row["link"],
    ) = _take(lines, _HEADER)
    peer = _ip(row["neighbor"])
    _need(af in ("IPv4 Unicast", "VPNv4 Unicast"), "bgp_scope_mismatch")
    _need(("." in row["remote_as"]) == (layout == 1), "bgp_scope_mismatch")
    _need(bool(row["local_as"]) == (layout == 9), "bgp_scope_mismatch")
    _asn(row["remote_as"])
    if row["local_as"]:
        _need(
            row["link"] == "external"
            and row["local_as"] != row["remote_as"]
            and "." not in row["local_as"]
            and "." not in row["remote_as"],
            "bgp_peer_mismatch",
        )
        _asn(row["local_as"])
    if row["vrf"]:
        _need(af == "VPNv4 Unicast" and row["link"] == "external", "bgp_scope_mismatch")
    elif af == "VPNv4 Unicast":
        _need(row["link"] == "internal", "bgp_scope_mismatch")
    shut = _at(lines, "Administratively shut down")
    if shut:
        _line(lines, "Administratively shut down")
    row["bgp_version"], row["router_id"] = _take(
        lines, rf"BGP version (4), remote router ID ({_IP})"
    )
    router = _ip(row["router_id"], identifier=True)
    row["session_state"], row["state"], row["time"] = _take(lines, _STATE)
    state = row["session_state"]
    connected = state == "Established"
    _need(not shut or state == "Idle", "bgp_session_mismatch")
    if connected:
        _need(
            row["state"] == "up"
            and row["time"] != "never"
            and not router.is_unspecified,
            "bgp_session_mismatch",
        )
        row["last_read"], row["last_write"], row["hold_time"], row["keepalive"] = _take(
            lines, _ACTIVITY
        )
        _need(
            0 < int(row["keepalive"]) <= int(row["hold_time"]) <= 65535
            and int(row["hold_time"]) >= 3,
            "bgp_timer_mismatch",
        )
        if _at(lines, "Last update received:"):
            _take(lines, rf"Last update received: {_ELAPSED}")
    else:
        _need(
            row["state"] in ("", "down") and router.is_unspecified,
            "bgp_session_mismatch",
        )
    _line(lines, "Neighbor sessions:")
    (row["sessions"],) = _take(
        lines, r"([01]) active, is not multisession capable \(disabled\)"
    )
    _need(int(row["sessions"]) == int(connected), "bgp_session_mismatch")
    restart = False
    if connected:
        restart, advertised = _capabilities(lines)
        # A named VPN peer can advertise plain IPv4 Unicast.
        _need(
            ("IPv4 Unicast" if row["vrf"] else af) in advertised, "bgp_scope_mismatch"
        )
    has_stats = state != "Idle"
    _take(
        lines,
        r"Stateful switchover support enabled: NO"
        + (r" for session [0-9]{1,10}" if has_stats else ""),
    )
    stats = _statistics(lines) if has_stats else "not_displayed"
    notify = _at(lines, "Do log neighbor ")
    if notify:
        _take(
            lines,
            r"Do log neighbor state changes \(via (?:global|neighbor) configuration\)",
        )
    _labels(lines, ("Default minimum time between advertisement runs is # seconds",))
    (route,) = _take(
        lines, rf"Address tracking is enabled, the RIB does have a route to ({_IP})"
    )
    _need(_ip(route) == peer, "bgp_peer_mismatch")
    if _at(lines, "Route to peer address reachability "):
        _labels(lines, ("Route to peer address reachability Up: #; Down: #",))
        _take(lines, rf"Last notification (?:never|{_ELAPSED})")
    row["established"], row["dropped"] = _take(
        lines, rf"Connections established ({_COUNT}); dropped ({_COUNT})"
    )
    up, down = int(row["established"]), int(row["dropped"])
    _need(up < 2**32 and up - down == int(row["sessions"]), "bgp_connection_mismatch")
    if _at(lines, "Last reset never"):
        _line(lines, "Last reset never")
        row["reset"] = "never"
    else:
        (row["reset"],) = _take(
            lines,
            rf"Last reset ({_ELAPSED}), due to (?:Active open failed|Peer closed the session of session [0-9]{{1,10}}|Neighbor reset)",
        )
    associated = _at(lines, "External ") or _at(lines, "Interface associated:")
    # Both panels occur together in the reviewed layouts. Losing one must
    # never cause an established session to fall into an older profile.
    _need(associated == notify)
    if associated:
        if row["link"] == "external":
            if _at(lines, "External BGP neighbor not "):
                _line(lines, "External BGP neighbor not directly connected.")
            _line(
                lines,
                "External BGP neighbor configured for connected checks (single-hop no-disable-connected-check)",
            )
        (interface,) = _take(
            lines,
            rf"Interface associated: (\(none\)|{_PORT}) \(peering address (?:NOT )?in same link\)",
        )
        if interface.casefold().startswith("vlan"):
            _need(
                re.fullmatch(r"Vlan[1-9][0-9]{0,3}", interface)
                and int(interface[4:]) <= 4094,
                "invalid_value",
            )
    _line(lines, "Transport(tcp) path-mtu-discovery is enabled")
    if restart:
        _labels(
            lines,
            (
                "Graceful-Restart is enabled, restart-time # seconds, stalepath-time # seconds",
            ),
        )
    else:
        _line(lines, "Graceful-Restart is disabled")
    modern = _at(lines, "SSO is ")
    if layout == 3:
        _need(state == "Idle" and not associated and modern, "unconfirmed_bgp_family")
    elif layout == 2:
        _need(connected and not associated and not modern, "unconfirmed_bgp_family")
    else:
        _need(
            (associated and modern)
            or (layout == 4 and connected and not modern and not associated),
            "incomplete_bgp_peer",
        )
    if associated or modern:
        _line(lines, "SSO is disabled")
    if connected:
        _transport(lines, row, peer, layout)
    else:
        _line(lines, "No active TCP connection")
    _need(not lines, "unrecognized_output")
    return row, {"state": state.lower(), "statistics": stats}, peer


def _read(body):
    _need(type(body) is bytes and len(body) <= MAX_LINE, "response_limit")
    _need(body.strip(b" \r\n\t"), "empty_output")
    _need(not PAGER.search(body), "pager")
    clean = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not re.search(rb"[^\x20-\x7e\n\t]", clean), "unsupported_control")
    data = clean.decode("ascii")
    _need(not _REJECTION.search(data), "command_rejected")
    families = []
    blocks = []
    section = None
    for index, raw in enumerate(data.split("\n")):
        _need(index < 65536 and len(raw) <= 4096, "response_limit")
        text = " ".join(raw.split())
        if not text:
            continue
        if text.startswith("For address family: "):
            name = text.removeprefix("For address family: ")
            _need(name in _FAMILIES and name not in families, "ambiguous_bgp_family")
            families.append(name)
            section = None
        elif text.startswith("BGP neighbor is "):
            _need(families, "unconfirmed_bgp_family")
            section = deque([text])
            blocks.append((families[-1], section))
        else:
            _need(section is not None, "unrecognized_output")
            section.append(text)
    _need(blocks, "unrecognized_output")
    _need(tuple(families) in _LAYOUTS, "unconfirmed_bgp_family")
    results = []
    notes = []
    keys = set()
    for family, section in blocks:
        row, note, ip = _section(family, section, len(families))
        key = (family, row["vrf"].casefold(), ip)
        _need(key not in keys, "ambiguous_bgp_peer")
        keys.add(key)
        results.append(row)
        notes.append(note)
    return results, notes


def parse(body):
    return _read(body)[0]


def annotations(body, rows):
    observed, notes = _read(body)
    _need(rows == observed, "recorded_cell_mismatch")
    return notes
