"""Bounded replay of recorded IOS IPv4 label forwarding detail.

No device transport, alternate command or learned target. Pop text does not
prove a packet action. Compare only the independently printed global paths.
See docs/recorded-mpls.md for sources and scope.
"""

import ipaddress
import re
from collections import deque

from .archive_reader import MAX_LINE, encoded, sha

DATASET = "mpls_forwarding_detail"
COLUMNS = (
    "local_label",
    "outgoing_label",
    "prefix_or_tunnel_id",
    "bytes_label_switched",
    "interface",
    "next_hop",
    "mac",
    "encaps",
    "mru",
    "label_stack",
    "vpn_route",
    "method",
    "slots",
)
_MAPPED = "ea7983110e4fce73838c3a7658fdbb7223bb7e503e3bb9b173fc6ea7e9f8b776"
_LEGACY = "b666bc5295f6c4c6f6062e3be0a800f05bed9486db7201babe3cd433305ef870"
_TOP = "Local      Outgoing   Prefix           Bytes Label   Outgoing   Next Hop"
_SUB = "Label      Label      or Tunnel Id     Switched      interface"
_END = "\tNo output feature configured"
_LOCAL = re.compile(r"[1-9][0-9]{1,6}")
_COUNT = re.compile(r"0|[1-9][0-9]{0,19}")
_NUM = r"(?:0|[1-9][0-9]{0,9})"
_PORT = re.compile(rf"Et({_NUM})/({_NUM})(?:\.({_NUM}))?")
_CEF = re.compile(rf"Ethernet({_NUM})/({_NUM})")
_VPN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
_META = re.compile(
    r"\tMAC/Encaps=([0-9]{1,2})/([0-9]{1,2}), MRU=([0-9]{1,5}), Label Stack\{([0-9]{0,7})\}"
)
_SHARING = re.compile(
    r"    (Per-destination) load-sharing, slots: ([0-9]{1,2}(?: [0-9]{1,2}){0,3})"
)
_ACTIONS = {
    "Pop Label": "pop_displayed",
    "No Label": "no_label_displayed",
    "explicit-n": "explicit_marker",
}


def identify(family, name):
    """Complete recorded spelling only. The legacy digest was observed on IOS."""
    if (
        family not in ("cisco@ios", "cisco@ios-xe")
        or type(name) is not str
        or not 0 < len(name) <= 128
        or not name.isascii()
    ):
        return False
    digest = sha(name.encode("ascii"))
    return digest == _MAPPED or (family == "cisco@ios" and digest == _LEGACY)


def _need(ok, code="incomplete_mpls_display"):
    if not ok:
        raise ValueError(code)


def _label(text):
    _need(_LOCAL.fullmatch(text) and 16 <= int(text) < 2**20, "invalid_value")


def _uint(text, upper):
    _need(_COUNT.fullmatch(text) and int(text) < upper, "invalid_value")
    return int(text)


def _prefix(text):
    try:
        prefix = ipaddress.IPv4Network(text)
    except ValueError:
        raise ValueError("invalid_value") from None
    _need(
        str(prefix) == text
        and 0 < prefix.network_address.packed[0] < 224
        and not prefix.network_address.is_loopback,
        "invalid_value",
    )


def _address(text):
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        raise ValueError("invalid_value") from None
    _need(0 < addr.packed[0] < 224 and not addr.is_loopback, "invalid_value")


def _selector(lines, row, initial):
    line = lines.popleft()
    first = line[:11].rstrip()
    outgoing = line[11:22].rstrip()
    _need(line[:22] == first.ljust(11) + outgoing.ljust(11))
    if initial:
        _label(first)
        row["local_label"] = first
    else:
        _need(not first)
    if outgoing not in _ACTIONS:
        _label(outgoing)
    row["outgoing_label"] = outgoing

    # Only the exact physical wrap after a long VPN prefix is supported.
    # Never strip all backslashes or join unrelated terminal lines.
    wrapped = line.endswith("\\")
    if wrapped:
        prefix = line[22:-4]
        _need(
            line.endswith("   \\")
            and len(prefix) >= 17
            and prefix.endswith("[V]")
            and lines
        )
        line = lines.popleft()
        _need(line.startswith(" " * 39))
    else:
        prefix = line[22:39].rstrip()
        _need(0 < len(prefix) < 17 and line[22:39] == prefix.ljust(17))
    vpn = prefix.endswith("[V]")
    _prefix(prefix.removesuffix("[V]"))
    row["prefix_or_tunnel_id"] = prefix
    amount = line[39:53].rstrip()
    _uint(amount, 2**64)
    _need(line[39:53] == amount.ljust(14))
    row["bytes_label_switched"] = amount
    target = line[53:]
    if target.startswith("aggregate/"):
        scope = target.removeprefix("aggregate/")
        _need(vpn and outgoing in ("No Label", "Pop Label") and _VPN.fullmatch(scope))
        row["interface"] = target
        return 0
    parts = target.split()
    _need(len(parts) == 2)
    port, peer = parts
    _need(
        target == port.ljust(12 if len(port) == 10 else 11) + peer and len(port) <= 10
    )
    record = _PORT.fullmatch(port)
    _need(record, "unconfirmed_mpls_interface")
    _uint(record[1], 2**32)
    _uint(record[2], 2**32)
    sub = record[3]
    if sub:
        _need(vpn and 1 <= int(sub) <= 4094, "invalid_value")
    _need(vpn == (outgoing == "No Label"), "mpls_scope_mismatch")
    _address(peer)
    row["interface"] = port
    row["next_hop"] = peer
    return int(sub or 0)


def _header_bytes(line, width, vlan, outgoing, stack):
    """Cross-check displayed byte counts and encoded label, never retain MACs."""
    words = line.removeprefix("\t").split(" ")
    _need(
        line.startswith("\t")
        and len(words) == (2 if stack or outgoing == "explicit-n" else 1)
    )
    head = words[0]
    _need(
        len(head) == width * 2 and re.fullmatch(r"[0-9A-F]+", head),
        "mpls_encoding_mismatch",
    )
    _need(head[:12] != head[12:24], "mpls_encoding_mismatch")
    for start in (0, 12):
        _need(
            int(head[start : start + 12], 16)
            and not int(head[start : start + 2], 16) & 1,
            "mpls_encoding_mismatch",
        )
    if vlan:
        _need(
            head[24:28] == "8100" and int(head[28:32], 16) == vlan,
            "mpls_encoding_mismatch",
        )
    _need(
        head[-4:] == ("0800" if outgoing == "No Label" else "8847"),
        "mpls_encoding_mismatch",
    )
    if len(words) == 2:
        _need(re.fullmatch(r"[0-9A-F]{8}", words[1]), "mpls_encoding_mismatch")
        # In this recorded layout the remaining twelve bits are zero.
        # An explicit marker has an empty printed stack, which stays empty.
        _need(int(words[1], 16) == int(stack or 0) << 12, "mpls_encoding_mismatch")


def _details(lines, row, vlan):
    _need(lines)
    header = _META.fullmatch(lines.popleft())
    _need(header)
    mac, encaps, mru, stack = header.groups()
    counts = (_uint(mac, 100), _uint(encaps, 100), _uint(mru, 65536))
    row.update(mac=mac, encaps=encaps, mru=mru, label_stack=stack)
    outgoing = row["outgoing_label"]
    aggregate = row["interface"].startswith("aggregate/")
    if aggregate:
        _need(counts == (0, 0, 0) and not stack, "mpls_encoding_mismatch")
    else:
        width = 18 if vlan else 14
        label_bytes = 4 if outgoing.isdigit() or outgoing == "explicit-n" else 0
        _need(
            counts[:2] == (width, width + label_bytes) and counts[2] > 0,
            "mpls_encoding_mismatch",
        )
        _need(
            stack == (outgoing if outgoing.isdigit() else ""), "mpls_encoding_mismatch"
        )
        _need(lines)
        _header_bytes(lines.popleft(), width, vlan, outgoing, stack)
    if row["prefix_or_tunnel_id"].endswith("[V]"):
        _need(lines and lines[0].startswith("\tVPN route: "), "mpls_scope_mismatch")
        name = lines.popleft().removeprefix("\tVPN route: ")
        _need(
            _VPN.fullmatch(name)
            and name.casefold() not in ("default", "global", "all"),
            "mpls_scope_mismatch",
        )
        if aggregate:
            _need(row["interface"] == "aggregate/" + name, "mpls_scope_mismatch")
        row["vpn_route"] = name
    _need(lines and lines.popleft() == _END)
    if lines and lines[0].startswith("    Per-destination "):
        sharing = _SHARING.fullmatch(lines.popleft())
        _need(
            sharing and outgoing.isdigit() and not row["vpn_route"],
            "mpls_sharing_mismatch",
        )
        row["method"], row["slots"] = sharing.groups()


def _paths(group):
    """Corroborate one local label before admitting any of its paths."""
    if len(group) == 1:
        _need(not group[0]["slots"], "mpls_sharing_mismatch")
        return
    _need(len(group) in (2, 4), "mpls_sharing_mismatch")
    _need(
        len({row["prefix_or_tunnel_id"] for row in group}) == 1, "mpls_prefix_mismatch"
    )
    _need(
        len({(row["interface"], row["next_hop"]) for row in group}) == len(group),
        "ambiguous_mpls_path",
    )
    count = 1 if len(group) == 2 else 4
    slots = []
    for row in group:
        values = [_uint(x, 16) for x in row["slots"].split()]
        _need(
            len(values) == count and values == sorted(values), "mpls_sharing_mismatch"
        )
        slots.extend(values)
    _need(sorted(slots) == list(range(count * len(group))), "mpls_sharing_mismatch")


def _read(body):
    _need(type(body) is bytes and body, "empty_output")
    _need(len(body) <= MAX_LINE, "response_limit")
    clean = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not re.search(rb"[^\x20-\x7e\n\t]", clean), "unsupported_control")
    lines = deque()
    for line in clean.decode("ascii").split("\n"):
        _need(len(line) <= 4096, "line_too_long")
        if line.rstrip(" "):
            lines.append(line.rstrip(" "))
            _need(len(lines) <= 65536, "response_limit")
    _need(lines, "empty_output")
    _need(
        len(lines) >= 2 and lines.popleft() == _TOP and lines.popleft() == _SUB,
        "unconfirmed_mpls_header",
    )
    _need(lines, "mpls_header_only")
    rows, notes = [], []
    labels = set()
    seen = set()
    group = []
    while lines:
        initial = not lines[0].startswith(" ")
        if initial and group:
            _paths(group)
            group = []
        _need(initial or group)
        before = len(lines)
        row = dict.fromkeys(COLUMNS, "")
        if not initial:
            row["local_label"] = group[0]["local_label"]
        vlan = _selector(lines, row, initial)
        if initial:
            _need(row["local_label"] not in labels, "ambiguous_mpls_label")
            labels.add(row["local_label"])
        _details(lines, row, vlan)
        key = tuple(
            row[k]
            for k in ("prefix_or_tunnel_id", "interface", "next_hop", "vpn_route")
        )
        _need(key not in seen, "ambiguous_mpls_path")
        seen.add(key)
        group.append(row)
        _need(len(group) <= 4, "mpls_sharing_mismatch")
        rows.append(row)
        state = (
            "aggregate_displayed"
            if row["interface"].startswith("aggregate/")
            else _ACTIONS.get(row["outgoing_label"], "numeric_label")
        )
        notes.append({"state": state})
        _need(len(lines) < before)
    _paths(group)
    return rows, notes


def parse(body):
    """Project physical paths. The archive caller must then call confirm_cef."""
    return _read(body)[0]


def annotations(body, rows):
    actual, notes = _read(body)
    _need(rows == actual, "mpls_projection_mismatch")
    return notes


def _cef_paths(items, notes):
    """Read only labeled default-scope paths from an earlier qualified CEF table."""
    expected = {}
    local_labels = set()
    prefixes = set()
    missing = "cef_evidence_invalid"
    _need(
        type(items) is list
        and type(notes) is list
        and 0 < len(items) == len(notes) <= 65536,
        missing,
    )
    for item, note in zip(items, notes, strict=True):
        _need(
            type(item) is dict and type(note) is dict and note.get("vrf") == "Default",
            missing,
        )
        _need(
            set(item) == {"ip_address", "prefix_length", "nexthop", "interface"},
            missing,
        )
        if "local_label_info" not in note:
            _need(
                note.get("state")
                in (
                    "default_route",
                    "special_drop",
                    "special_receive",
                    "connected_prefix",
                    "attached_host",
                    "covered_receive",
                    "loopback_receive",
                    "interface_receive",
                ),
                missing,
            )
            continue
        _need(note.get("state") in ("nexthop", "shared_nexthops"), missing)
        token = note["local_label_info"]
        _need(type(token) is str and token.startswith("global/"), missing)
        local = token.removeprefix("global/")
        _label(local)
        _need(local not in local_labels, missing)
        local_labels.add(local)
        _need(
            type(item["ip_address"]) is str and type(item["prefix_length"]) is str,
            missing,
        )
        prefix = item["ip_address"] + "/" + item["prefix_length"]
        _prefix(prefix)
        _need(prefix not in prefixes, missing)
        prefixes.add(prefix)
        hops, ports, labels = (
            item["nexthop"],
            item["interface"],
            note.get("outgoing_label"),
        )
        _need(all(type(v) is list for v in (hops, ports, labels)), missing)
        shared = note["state"] == "shared_nexthops"
        _need(note.get("per_destination_sharing") is shared, missing)
        _need(
            len(hops) == len(ports) == len(labels)
            and (len(hops) in (2, 4) if shared else len(hops) == 1),
            missing,
        )
        _need(len(set(hops)) == len(set(ports)) == len(hops), missing)
        for address, port, label in zip(hops, ports, labels, strict=True):
            _need(all(type(v) is str for v in (address, port, label)), missing)
            found = _CEF.fullmatch(port)
            _need(found, missing)
            _address(address)
            if shared:
                _need(label.isdigit(), missing)
            if label not in ("", "explicit-null"):
                _label(label)
            identity = (local, prefix, *found.groups(), address)
            _need(identity not in expected, missing)
            expected[identity] = label
    _need(expected, missing)
    return expected


def confirm_cef(body, rows, event, prior):
    """Require one earlier qualified CEF observation on the same device.

    The caller proves identity and passes a single previous observation.
    Digests bind its rows and annotations, never the device identity itself.
    No VPN path participates, including entries with explicit scope labels.
    """
    _need(
        type(event) is int
        and event > 1
        and type(prior) is dict
        and type(prior.get("event")) is int
        and 0 < prior["event"] < event,
        "cef_evidence_unavailable",
    )
    _need(
        set(prior) == {"event", "rows", "rows_sha256", "notes", "context_sha256"},
        "cef_evidence_invalid",
    )
    _need(type(rows) is list and rows == parse(body), "mpls_projection_mismatch")
    try:
        expected = _cef_paths(prior["rows"], prior["notes"])
        rows_sha = sha(encoded(prior["rows"]))
        notes_sha = sha(encoded(prior["notes"]))
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        raise ValueError("cef_evidence_invalid") from None
    _need(
        prior["rows_sha256"] == rows_sha and prior["context_sha256"] == notes_sha,
        "cef_evidence_digest",
    )
    numeric = explicit = pop = named = 0
    for row in rows:
        if row["vpn_route"]:
            named += 1
            continue
        port = _PORT.fullmatch(row["interface"])
        _need(port and not port[3], "mpls_path_mismatch")
        key = (
            row["local_label"],
            row["prefix_or_tunnel_id"],
            port[1],
            port[2],
            row["next_hop"],
        )
        _need(key in expected, "mpls_path_mismatch")
        observed = expected.pop(key)
        displayed = row["outgoing_label"]
        if displayed.isdigit() and observed == displayed:
            numeric += 1
        elif displayed == "explicit-n" and observed == "explicit-null":
            explicit += 1
        elif displayed == "Pop Label" and observed == "":
            # This only records co-occurrence on a matching path. Absence of
            # a label in CEF cannot independently confirm a pop operation.
            pop += 1
        else:
            raise ValueError("mpls_label_mismatch")
    _need(not expected, "mpls_path_mismatch")
    return {
        "basis": "earlier_unscoped_cef",
        "cef_event": prior["event"],
        "cef_rows_sha256": rows_sha,
        "cef_context_sha256": notes_sha,
        "global_paths": numeric + explicit + pop,
        "numeric_label_matches": numeric,
        "explicit_marker_pairs": explicit,
        "pop_with_absent_label": pop,
        "vpn_paths": named,
        "vpn_check": "outside_comparison",
    }
