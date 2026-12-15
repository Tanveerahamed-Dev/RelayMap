"""Optional same-log comparison of accepted default CEF, LDP and MPLS rows.

The caller establishes device identity, reader eligibility and one attempt per
role. Digests bind projections, not their origin. Never use this comparison
to authorize a table, suppress an observation or infer packet forwarding.
"""

import ipaddress
import re
from itertools import groupby

from . import recorded_cef, recorded_ldp, recorded_mpls
from .archive_reader import MAX_EVENTS, encoded, sha


def _require(value):
    if not value:
        raise ValueError("invalid_ldp_comparison")


def _table(receipt, columns, *extras):
    _require(
        type(receipt) is dict
        and receipt.keys() == {"event", "rows", "rows_sha256", *extras}
        and type(receipt["event"]) is int
        and 0 < receipt["event"] <= MAX_EVENTS
    )
    rows = receipt["rows"]
    _require(type(rows) is list and 0 < len(rows) <= 65536)
    fields = set(columns)
    for row in rows:
        _require(type(row) is dict and row.keys() == fields)
        for key, value in row.items():
            if key in ("address_bound", "nexthop") or (
                key == "interface" and "nexthop" in row
            ):
                _require(type(value) is list and len(value) <= 11)
                _require(all(type(v) is str and len(v) <= 64 for v in value))
            else:
                _require(type(value) is str and len(value) <= 64)
    _require(
        type(receipt["rows_sha256"]) is str
        and receipt["rows_sha256"] == sha(encoded(rows))
    )
    return rows


def _sources(rows):
    sources = set()
    addresses = set()
    local = rows[0]["local_ldp_ident"]
    _require(local.endswith(":0"))
    recorded_ldp._address(local[:-2])
    for row in rows:
        peer, address, port = row["peer_ldp"], row["ip_address"], row["interface"]
        bound = row["address_bound"]
        _require(
            row["local_ldp_ident"] == local
            and row["label_space_id"] == "0"
            and row["state"] == "Oper"
            and row["peer_state"] == "estab"
            and re.fullmatch(recorded_ldp._AGE, row["uptime"])
            and len(bound) in (2, 4, 11)
            and peer != address
            and peer in bound
            and address in bound
        )
        for key in (
            "msg_sent",
            "msg_rcvd",
            "last_tib_rev_sent",
            "holdtime_ms",
            "hello_interval_ms",
            "peer_holdtime_ms",
            "ka_interval_ms",
        ):
            _require(
                re.fullmatch(recorded_ldp._NUM, row[key]) and 0 < int(row[key]) < 2**32
            )
        for period, hold, maximum in (
            ("hello_interval_ms", "holdtime_ms", 65_534_000),
            ("ka_interval_ms", "peer_holdtime_ms", 65_535_000),
        ):
            _require(
                int(row[period]) < int(row[hold]) <= maximum
                and int(row[hold]) % 1000 == 0
            )
        recorded_cef._port(port)
        for item in bound:
            recorded_ldp._address(item)
            _require(item != local[:-2] and item not in addresses)
            addresses.add(item)
        sources.add((address, port))
    _require(len({port for _, port in sources}) == len(rows))
    return sources


def _terminal(prefix, state, flags, hops, ports):
    special = recorded_cef._SPECIAL.get(prefix)
    if special:
        _require(state == "special_" + special and not ports and hops == [special])
        _require(flags == ([] if special == "drop" else ["receive"]))
        return
    expected = {
        "attached_host": "attached",
        "connected_prefix": recorded_cef._CONNECTED,
        "loopback_receive": recorded_cef._LOOP,
        "interface_receive": recorded_cef._LOCAL_RECEIVE,
        "covered_receive": "receive",
    }[state]
    _require(flags == expected.split(", ") and len(ports) == 1)
    attached = state in ("connected_prefix", "attached_host")
    _require(hops == (["attached"] if attached else ["receive"]))
    recorded_cef._port(ports[0], loop=state == "loopback_receive")
    _require(prefix.endswith("/32") == (state != "connected_prefix"))


def _cef(rows, notes, digest):
    """Read physical next hops separately from the attached /32s."""
    expected = recorded_mpls._cef_paths(rows, notes)
    hosts = set()
    owners = {}
    local = {}
    endpoints = set()
    paths = []
    prefixes = set()
    epoch = notes[0]["epoch"]
    _require(
        type(epoch) is str
        and re.fullmatch(recorded_cef._INDEX, epoch)
        and int(epoch) < 2**32
    )
    previous = None
    for row, note in zip(rows, notes, strict=True):
        ip, length = row["ip_address"], row["prefix_length"]
        prefix = ip + "/" + length
        network = ipaddress.IPv4Network(prefix)
        _require(str(network) == prefix and (previous is None or previous < network))
        previous = network
        prefixes.add(prefix)
        state = note["state"]
        hops, ports = row["nexthop"], row["interface"]
        keys = {"vrf", "state", "flags", "epoch", "per_destination_sharing"}
        _require(
            note["epoch"] == epoch and type(note["per_destination_sharing"]) is bool
        )
        _require((state == "default_route") == (prefix == recorded_cef._DEFAULT))
        if state != "default_route" and prefix not in recorded_cef._SPECIAL:
            recorded_cef._address(ip)
        if state in ("nexthop", "shared_nexthops", "default_route"):
            default = state == "default_route"
            shared = note["per_destination_sharing"]
            labels = note["outgoing_label"]
            keys.add("outgoing_label")
            if default:
                _require(
                    labels == [""] * len(hops)
                    or (not shared and labels == ["explicit-null"])
                )
                _require(
                    0 < len(ports) <= 2 and ("." not in ports[0] or labels == [""])
                )
            else:
                keys.add("local_label_info")
                if "rr_source" in note:
                    keys.add("rr_source")
                    _require(
                        note["rr_source"]
                        in (["no flags"], ["non-eos indirection", "heavily shared"])
                    )
                    _require(all(value.isdigit() for value in labels))
            _require(
                note["flags"] == (["default route"] if default else [])
                and len(hops) == len(ports) == len(labels)
                and (len(hops) in (2, 4) if shared else len(hops) == 1)
                and len(set(hops)) == len(set(ports)) == len(hops)
            )
            for hop, port in zip(hops, ports, strict=True):
                recorded_cef._address(hop)
                recorded_cef._port(port, subinterface=default and not shared)
                paths.append((hop, port))
        else:
            _require(not note["per_destination_sharing"])
            _terminal(prefix, state, note["flags"], hops, ports)
            if state == "connected_prefix":
                _require(1 <= network.prefixlen <= 30 and ports[0] not in owners)
                owners[ports[0]] = network
            elif state == "interface_receive":
                _require(ports[0] not in local)
                local[ports[0]] = network.network_address
            elif state == "covered_receive":
                endpoints.add((network.network_address, ports[0]))
            elif state == "attached_host":
                hosts.add((ip, ports[0]))
        _require(note.keys() == keys)
    _require(type(digest) is str and digest == sha(encoded(notes)))
    _require({recorded_cef._DEFAULT, *recorded_cef._SPECIAL} <= prefixes)
    # Reconcile the ownership visible in the projection. The original
    # per-cover totals and cover references remain the CEF reader's job.
    _require(owners.keys() == local.keys() == {port for _, port in hosts})
    _require(
        endpoints
        == {
            (edge, port)
            for port, net in owners.items()
            for edge in (net.network_address, net.broadcast_address)
        }
    )
    _require(all(ip in owners[port] for port, ip in local.items()))
    _require(all(ipaddress.IPv4Address(ip) in owners[port] for ip, port in hosts))
    # Preserve the qualified default-route subinterface exception in via
    # counts. It has no attached host in this CEF layout.
    _require(hosts and hosts == {pair for pair in paths if "." not in pair[1]})
    for hop, port in paths:
        if "." in port:
            address = ipaddress.IPv4Address(hop)
            _require(
                hop + "/32" not in prefixes
                and all(address not in net for net in owners.values())
            )
    return hosts, paths, expected


def _mpls(rows, check, cef, expected):
    """Bind every global path to the very CEF receipt cited by the MPLS proof."""
    paths = []
    labels = set()
    seen = set()
    numeric = explicit = pop = vpn = 0
    for label, group in groupby(rows, key=lambda row: row["local_label"]):
        recorded_mpls._label(label)
        _require(label not in labels)
        labels.add(label)
        members = list(group)
        _require(len(members) in (1, 2, 4))
        recorded_mpls._paths(members)
        for row in members:
            prefix, port, hop = (
                row["prefix_or_tunnel_id"],
                row["interface"],
                row["next_hop"],
            )
            scope, outgoing = row["vpn_route"], row["outgoing_label"]
            recorded_mpls._uint(row["bytes_label_switched"], 2**64)
            _require(len(row["bytes_label_switched"]) <= 14)
            _require(row["method"] == ("Per-destination" if len(members) > 1 else ""))
            if row["slots"]:
                _require(re.fullmatch(r"[0-9]{1,2}(?: [0-9]{1,2}){0,3}", row["slots"]))
            _require(row["label_stack"] == (outgoing if outgoing.isdigit() else ""))
            if port.startswith("aggregate/"):
                _require(row["mac"] == row["encaps"] == row["mru"] == "0")
            else:
                width = 18 if "." in port else 14
                labelled = outgoing.isdigit() or outgoing == "explicit-n"
                _require(
                    row["mac"] == str(width)
                    and row["encaps"] == str(width + 4 * labelled)
                )
                _require(recorded_mpls._uint(row["mru"], 65536) > 0)
            key = (prefix, port, hop, scope)
            _require(key not in seen and bool(scope) == prefix.endswith("[V]"))
            seen.add(key)
            if scope:
                _require(
                    recorded_mpls._VPN.fullmatch(scope)
                    and scope.casefold() not in ("all", "global", "default")
                    and len(members) == 1
                )
                recorded_mpls._prefix(prefix[:-3])
                if port.startswith("aggregate/"):
                    _require(
                        port == "aggregate/" + scope
                        and not hop
                        and outgoing in ("No Label", "Pop Label")
                    )
                else:
                    match = recorded_mpls._PORT.fullmatch(port)
                    _require(match and outgoing == "No Label" and len(port) <= 10)
                    _require(not match[3] or 1 <= int(match[3]) <= 4094)
                    recorded_mpls._address(hop)
                vpn += 1
                continue
            match = recorded_mpls._PORT.fullmatch(port)
            _require(match and not match[3] and len(port) <= 10 and len(prefix) < 17)
            observed = expected.pop((label, prefix, match[1], match[2], hop))
            if outgoing.isdigit() and outgoing == observed:
                numeric += 1
            elif outgoing == "explicit-n" and observed == "explicit-null":
                explicit += 1
            else:
                _require(outgoing == "Pop Label" and observed == "")
                pop += 1
            paths.append((hop, "Ethernet" + port[2:]))
    proof = {
        "basis": "earlier_unscoped_cef",
        "cef_event": cef["event"],
        "cef_rows_sha256": cef["rows_sha256"],
        "cef_context_sha256": cef["context_sha256"],
        "global_paths": len(paths),
        "numeric_label_matches": numeric,
        "explicit_marker_pairs": explicit,
        "pop_with_absent_label": pop,
        "vpn_paths": vpn,
        "vpn_check": "outside_comparison",
    }
    _require(
        not expected
        and type(check) is dict
        and check == proof
        and all(type(check[k]) is type(v) for k, v in proof.items())
    )
    return paths, vpn


def _counts(items, sources):
    def partition(left, right):
        addresses = {address for address, _ in right}
        paired = sum(pair in right for pair in left)
        absent = sum(address not in addresses for address, _ in left)
        return paired, len(left) - paired - absent, absent

    # Count every printed path in one direction but each source only once
    # in the other, even when it occurs on many prefixes.
    matched, different, absent = partition(items, sources)
    paired, mismatch, missing = partition(sources, set(items))
    return {
        "total": len(items),
        "paired": matched,
        "different_interface": different,
        "address_absent": absent,
        "sources_paired": paired,
        "sources_different_interface": mismatch,
        "sources_address_absent": missing,
    }


def compare(cef, ldp, mpls):
    """Return a masked comparison or None. Unavailable evidence is not zero."""
    try:
        cef_rows = _table(cef, recorded_cef.COLUMNS, "notes", "context_sha256")
        ldp_rows = _table(ldp, recorded_ldp.COLUMNS)
        mpls_rows = _table(mpls, recorded_mpls.COLUMNS, "cef_check")
        _require(cef["event"] < ldp["event"] < mpls["event"])
        sources = _sources(ldp_rows)
        hosts, via, expected = _cef(cef_rows, cef["notes"], cef["context_sha256"])
        paths, excluded = _mpls(mpls_rows, mpls["cef_check"], cef, expected)
    except (ValueError, TypeError, KeyError, IndexError, OverflowError, RecursionError):
        return None
    return {
        "cef_event": cef["event"],
        "cef_rows_sha256": cef["rows_sha256"],
        "cef_context_sha256": cef["context_sha256"],
        "ldp_event": ldp["event"],
        "ldp_rows_sha256": ldp["rows_sha256"],
        "mpls_event": mpls["event"],
        "mpls_rows_sha256": mpls["rows_sha256"],
        "ldp_sources": len(sources),
        "sources_in_all_three": len(sources.intersection(hosts, via, paths)),
        "mpls_vpn_paths_excluded": excluded,
        "cef_adjacencies": _counts(hosts, sources),
        "cef_via_paths": _counts(via, sources),
        "mpls_global_paths": _counts(paths, sources),
    }
