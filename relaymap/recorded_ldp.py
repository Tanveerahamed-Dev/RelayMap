"""Private replay of saved, single-source IOS LDP neighbor detail.

Only the archive caller can establish framing and device attribution.
Keep the printed peer, local, discovery and session roles separate.
See docs/recorded-ldp.md for the accepted subset and public field sources.
"""

import ipaddress
import re
from collections import deque

from .archive_reader import MAX_LINE, ensure, sha

DATASET = "ldp_peers"
COLUMNS = (
    "peer_ldp",
    "label_space_id",
    "local_ldp_ident",
    "state",
    "msg_sent",
    "msg_rcvd",
    "last_tib_rev_sent",
    "uptime",
    "interface",
    "ip_address",
    "holdtime_ms",
    "hello_interval_ms",
    "address_bound",
    "peer_holdtime_ms",
    "ka_interval_ms",
    "peer_state",
)
_MAPPED = "7bb72c378f85f0e811140425e7362270474534223ec42daf58118a15fe2100f9"
_LEGACY = "86645323fbc51a7d01a73c27737ce6365d1c4108c7d48ae34bdf100fe181225c"
_IP = r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
_NUM = r"(?:0|[1-9][0-9]{0,9})"
_PORT = r"[1-9][0-9]{0,4}"
_HOURS = r"(?:[01][0-9]|2[0-3])"
_AGE = rf"(?:{_HOURS}:[0-5][0-9]:[0-5][0-9]|[1-9][0-9]?d{_HOURS}h)"
_HEADER = re.compile(rf"    Peer LDP Ident: ({_IP}):(0); Local LDP Ident ({_IP}:0)")
_TCP = re.compile(rf"\tTCP connection: ({_IP})\.({_PORT}) - ({_IP})\.({_PORT})")
_STATE = re.compile(
    rf"\tState: (Oper); Msgs sent/rcvd: ({_NUM})/({_NUM}); Downstream; Last TIB rev sent ({_NUM})"
)
_UP = re.compile(rf"\tUp time: ({_AGE}); UID: ({_NUM}); Peer Id ({_NUM});")
_SOURCE = re.compile(rf"\t  (Ethernet{_NUM}/{_NUM}); Src IP addr: ({_IP}) ?")
_DISCOVERY = re.compile(rf"\t    holdtime: ({_NUM}) ms, hello interval: ({_NUM}) ms")
_SESSION = re.compile(
    rf"\tPeer holdtime: ({_NUM}) ms; KA interval: ({_NUM}) ms; Peer state: (estab)"
)
_CAPABILITIES = (
    "\t  [Dynamic Announcement (0x0506)]",
    "\t  [mLDP Point-to-Multipoint (0x0508)]",
    "\t  [mLDP Multipoint-to-Multipoint (0x0509)]",
    "\t  [Typed Wildcard (0x050B)]",
)
_INCOMPLETE = "incomplete_ldp_display"


def identify(family, name):
    """Exact saved text. The archive caller also checks the frame kind."""
    return (
        type(family) is str
        and family == "cisco@ios"
        and type(name) is str
        and 0 < len(name) <= 128
        and name.isascii()
        and sha(name.encode("ascii")) in (_MAPPED, _LEGACY)
    )


def _literal(lines, expected):
    ensure(lines and lines.popleft() == expected, _INCOMPLETE)


def _take(lines, pattern):
    ensure(lines, _INCOMPLETE)
    match = pattern.fullmatch(lines.popleft())
    ensure(match, _INCOMPLETE)
    return match.groups()


def _address(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError("invalid_ldp_address") from None
    ensure(0 < ip.packed[0] < 224 and not ip.is_loopback, "invalid_ldp_address")
    return ip


def _transport(lines, peer, local):
    # The supported layout repeats both router addresses on the transport
    # line. Other transport choices need their own evidence.
    remote, rport, here, lport = _take(lines, _TCP)
    ensure((remote, here) == (peer, local) and peer != local, "ldp_endpoint_mismatch")
    # RFC 5036 sections 2.5.2 and 3.10.1. Compare transport addresses numerically.
    passive, active = (
        (rport, lport) if _address(remote) < _address(here) else (lport, rport)
    )
    ensure(passive == "646" and 1024 <= int(active) <= 65535, "ldp_port_mismatch")


def _addresses(lines, peer, source, local, claimed):
    _literal(lines, "        Addresses bound to peer LDP Ident:")
    addresses = []
    while lines and lines[0].startswith("          "):
        line = lines.popleft()[10:]
        ensure(len(line) in (32, 48, 64), "ldp_address_layout")
        for offset in range(0, len(line), 16):
            cell = line[offset : offset + 16]
            address = cell.rstrip(" ")
            _address(address)
            ensure(address != local and address not in claimed, "ldp_address_conflict")
            claimed.add(address)
            addresses.append(address)
        ensure(len(addresses) <= 11, "ldp_address_layout")
        if len(line) < 64:
            break
    # Only the three witnessed physical layouts. The display has no total.
    ensure(len(addresses) in (2, 4, 11), "ldp_address_layout")
    ensure(
        source != peer and peer in addresses and source in addresses,
        "ldp_address_mismatch",
    )
    return addresses


def _section(lines, position, claimed):
    peer, space, ident = _take(lines, _HEADER)
    local = ident.removesuffix(":0")
    _transport(lines, peer, local)
    # One fixed status marker only. Never project authentication text.
    _literal(lines, "\tPassword: not required, none, in use")
    state, sent, received, revision = _take(lines, _STATE)
    uptime, uid, peer_id = _take(lines, _UP)
    ensure(
        all(0 < int(n) < 2**32 for n in (sent, received, revision, uid)),
        "invalid_ldp_value",
    )
    ensure(int(peer_id) == position, "ldp_peer_sequence")
    _literal(lines, "\tLDP discovery sources:")
    interface, source = _take(lines, _SOURCE)
    ensure(
        all(int(n) < 2**32 for n in interface.removeprefix("Ethernet").split("/")),
        "invalid_ldp_value",
    )
    hold, hello = _take(lines, _DISCOVERY)
    bound = _addresses(lines, peer, source, local, claimed)
    session_hold, keepalive, peer_state = _take(lines, _SESSION)
    # Finite holds only. The protocol encodes whole seconds and reserves
    # the maximum discovery hold value for infinity (RFC 5036 3.5.2–3.5.3).
    for interval, limit, maximum in (
        (hello, hold, 65_534_000),
        (keepalive, session_hold, 65_535_000),
    ):
        ensure(
            0 < int(interval) < int(limit) <= maximum and int(limit) % 1000 == 0,
            "invalid_ldp_timer",
        )
    for title in ("\tCapabilities Sent:", "\tCapabilities Received:"):
        _literal(lines, title)
        for item in _CAPABILITIES:
            _literal(lines, item)
    return uid, {
        "peer_ldp": peer,
        "label_space_id": space,
        "local_ldp_ident": ident,
        "state": state,
        "msg_sent": sent,
        "msg_rcvd": received,
        "last_tib_rev_sent": revision,
        "uptime": uptime,
        "interface": interface,
        "ip_address": source,
        "holdtime_ms": hold,
        "hello_interval_ms": hello,
        "address_bound": bound,
        "peer_holdtime_ms": session_hold,
        "ka_interval_ms": keepalive,
        "peer_state": peer_state,
    }


def parse(body):
    """Accept whole, internally consistent peer displays only."""
    ensure(type(body) is bytes and body, "empty_output")
    ensure(len(body) <= MAX_LINE and body.count(b"\n") <= 65536, "response_limit")
    clean = re.sub(rb"\r{1,2}\n", b"\n", body)
    ensure(not re.search(rb"[^\x20-\x7e\n\t]", clean), "unsupported_control")
    ensure(clean.endswith(b"\n"), _INCOMPLETE)
    clean = clean.removesuffix(b"\n").removesuffix(b"\n")
    lines = deque(clean.decode("ascii").split("\n"))
    ensure(all(len(line) <= 256 for line in lines), "line_too_long")
    rows = []
    claimed = set()
    uids = set()
    interfaces = set()
    while lines:
        uid, row = _section(lines, len(rows), claimed)
        ensure(
            not rows or row["local_ldp_ident"] == rows[0]["local_ldp_ident"],
            "ldp_local_mismatch",
        )
        ensure(
            uid not in uids and row["interface"] not in interfaces,
            "ambiguous_ldp_peer",
        )
        uids.add(uid)
        interfaces.add(row["interface"])
        rows.append(row)
    return rows


def annotations(body, rows):
    ensure(type(rows) is list and rows == parse(body), "ldp_projection_mismatch")
    return [{"state": "oper_estab_displayed"} for _ in rows]
