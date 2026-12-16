"""Offline comparison of independent IPv4 route and forwarding observations."""

import base64
import ipaddress
from collections import Counter, defaultdict

from . import forwarding_tables as tables
from .refresh import retained_names
from .routing import prefix, terminal_route

LIMIT = 256
MATCH = "same_observations"


def available(snapshot):
    return any(
        tables.has(d["platform"], r["dataset"])
        for d in snapshot["devices"]
        for r in d["results"]
    )


def _origin(snapshot, index, name, review_continuation):
    if name in retained_names(snapshot):
        return {"basis": "retained"}
    if snapshot["source"] == "recovery":
        return {"basis": "recovery"}
    if review_continuation:
        continuation = snapshot.get("continuation", {})
        record = continuation.get("retained", {}).get(str(index))
        if record is not None:
            return {"basis": "continued",
                    "origin": {"snapshot": continuation["parent_id"],
                               "snapshot_sha256": continuation["parent_sha256"],
                               "device_record_sha256": record}}
    return {"basis": "current"}


def _address(value):
    try:
        if not isinstance(value, str):
            raise TypeError
        return ipaddress.IPv4Address(value)
    except (TypeError, ValueError):
        raise ValueError("select one numeric IPv4 destination") from None


def _receipt(table):
    if not table:
        return {"status": "not_selected", "error": None, "rows": None, "sha256": None}
    return {
        "status": table["status"],
        "error": table["error"],
        "rows": len(table["rows"]) if table["status"] == "ok" else None,
        "sha256": table["sha256"],
        "captured": table["captured"],
        "delivery": table["delivery"],
    }


def _markers(table):
    return base64.b64decode(
        table.get("forwarding_proof", {}).get("starred", ""), validate=True
    )


def marked(table, offset=0, end=None):
    """Yield one-based numbers with a literal asterisk, never an inferred role."""
    bits = _markers(table)
    if not bits:
        return
    for idx in range(offset, len(table["rows"]) if end is None else end):
        if bits[idx // 8] & (1 << (idx % 8)):
            yield idx + 1


def marked_records(table):
    bits = _markers(table)
    for index, row in enumerate(table["rows"]):
        yield bool(bits and bits[index // 8] & (1 << (index % 8))), row


def marker_change(left, right):
    if not any("starred" in t.get("forwarding_proof", {}) for t in (left, right)):
        return {}

    def index(table):
        return {
            row["ip_address"] + "/" + row["prefix_length"]: n
            for n, (flag, row) in enumerate(marked_records(table), 1)
            if flag
        }

    before, after = index(left), index(right)
    if before.keys() == after.keys():
        return {}

    def delta(source, other):
        keys = source.keys() - other.keys()
        return {
            "count": len(keys),
            "sample": [{"prefix": key, "row": source[key]} for key in sorted(keys)[:8]],
        }

    return {
        "forwarding_markers": {
            "before": delta(before, after),
            "after": delta(after, before),
        }
    }


def summary(snapshot, *, review_continuation=False):
    # Sealed report HTML embeds the legacy projection and must replay byte-exactly.
    # Use the explicit saved-evidence review for present provenance questions.
    output = []
    incomplete = False
    for index, d in enumerate(snapshot["devices"]):
        platform = d["platform"]
        if platform not in tables.COMMANDS:
            continue
        origin = _origin(snapshot, index, d["name"], review_continuation)
        for table in d["results"]:
            key = table["dataset"]
            if not tables.has(platform, key):
                continue
            proof = table.get("forwarding_proof", {})
            marks = _markers(table)
            output.append(
                {
                    "device": d["name"],
                    "platform": platform,
                    "dataset": key,
                    **origin,
                    **_receipt(table),
                    "scope": proof.get("scope"),
                    "declared": proof.get("declared"),
                    "slots": proof.get("slots"),
                    "prefix_lines": proof.get("prefix_lines"),
                    "starred_rows": sum(v.bit_count() for v in marks)
                    if marks
                    else None,
                }
            )
            incomplete = incomplete or table["status"] != "ok" or origin["basis"] != "current"
    if not output:
        raise ValueError("choose a snapshot with Cisco forwarding evidence")
    return {
        "snapshot": snapshot["id"],
        "coverage": output,
        "incomplete": incomplete,
        "requested": len(output),
        "accepted": sum(t["status"] == "ok" for t in output),
    }


def _path(n, hop, interface, marked=False):
    value = hop.casefold() if hop else ""
    action = (
        value.replace(" ", "_")
        if value in tables.ALIGNED
        else "via"
        if hop
        else "unknown"
    )
    return {
        "row": n,
        "action": action,
        "token": hop or None,
        "interface": interface or None,
        "marked": marked,
    }


def _best(platform, table, ip, rib):
    result = {
        **_receipt(table),
        "prefix": None,
        "paths": [],
        "state": "unavailable",
        "scope": None,
        "candidates": 0,
    }
    if result["status"] != "ok":
        return result
    wanted = "" if platform == tables.IOS else "default"
    result["scope"] = (
        (wanted or "unlabelled") if rib else table["forwarding_proof"]["scope"]
    )
    best = -1
    have_scope = False
    paths = []
    count = 0
    winner = None
    marked = _markers(table)
    for n, row in enumerate(table["rows"], 1):
        if rib and row["vrf"] != wanted:
            continue
        have_scope = True
        network = (
            prefix(platform, row)
            if rib
            else ipaddress.IPv4Network((row["ip_address"], int(row["prefix_length"])))
        )
        if network.prefixlen < best or ip not in network:
            continue
        if network.prefixlen > best:
            best = network.prefixlen
            paths = []
            count = 0
            winner = str(network)
        if rib:
            count += 1
            if count > LIMIT:
                continue
            terminal = terminal_route(platform, row)
            hint = row["nexthop_ip"]
            item = _path(n, hint, row["nexthop_if"])
            if terminal:
                item["action"] = (
                    "attached" if terminal == "connected_route" else "receive"
                )
            elif (
                row.get("nexthop_vrf")
                or row.get("tunnelid")
                or row.get("segid")
                or row.get("encap")
            ):
                item["action"] = "other_context"
            elif hint:
                try:
                    ipaddress.IPv4Address(hint)
                except ValueError:
                    item["action"] = "unknown"
            item["protocol"] = row["protocol"]
            paths.append(item)
        else:
            star = bool(marked and marked[(n - 1) // 8] & (1 << ((n - 1) % 8)))
            for index, hop in enumerate(row["nexthop"]):
                count += 1
                if count > LIMIT:
                    continue
                interface = row["interface"][index] if row["interface"] else None
                paths.append(_path(n, hop, interface, star))
    result.update(prefix=winner, candidates=count)
    if not have_scope:
        result["scope"] = None
        result["state"] = "scope_unavailable"
    elif count > LIMIT:
        result["state"] = "candidate_limit"
    elif winner is None:
        result["state"] = "no_matching_prefix"
    else:
        result.update(state="matched", paths=paths)
    return result


def _difference(rib, fib):
    if rib["state"] != "matched" or fib["state"] != "matched":
        return "insufficient_evidence"
    if rib["prefix"] != fib["prefix"]:
        return "different_prefixes"
    r, f = rib["paths"], fib["paths"]
    if any(p["action"] in ("other_context", "unknown") for p in r):
        return "unresolved_route"

    def actions(paths):
        return Counter(
            (p["action"], p["token"] if p["action"] == "via" else None) for p in paths
        )

    if actions(r) != actions(f):
        return (
            "different_next_hops"
            if all(p["action"] == "via" for p in (*r, *f))
            else "different_actions"
        )
    if any(not p["interface"] for p in (*r, *f)):
        return "interface_unknown"

    def signature(paths):
        return Counter(
            (p["action"], p["token"] if p["action"] == "via" else None, p["interface"])
            for p in paths
        )

    return MATCH if signature(r) == signature(f) else "different_interfaces"


def _joins(fib, table):
    result = {
        **_receipt(table),
        "observations": [],
        "state": "not_selected",
        "scope": "unlabelled",
    }
    if not table:
        return result
    if table["status"] != "ok":
        result["state"] = "unavailable"
        return result
    lookups = {
        (p["token"], p["interface"])
        for p in fib["paths"]
        if p["action"] == "via" and p["interface"]
    }
    if not lookups:
        result["state"] = "no_joinable_pair"
        return result
    found = defaultdict(list)
    total = 0
    for n, row in enumerate(table["rows"], 1):
        key = row["nexthop"], row["interface"]
        if key not in lookups:
            continue
        total += 1
        if total > LIMIT:
            result["state"] = "candidate_limit"
            return result
        found[key].append(
            {"row": n, "rewrite": row["rewrite"], "slot": row["slot"] or None}
        )
    result["state"] = "observed"
    for hop, port in sorted(lookups):
        rows = found[(hop, port)]
        if not rows:
            state = "unobserved"
        elif len({v["slot"] for v in rows}) != len(rows):
            state = "duplicate_slot"
        elif len({v["rewrite"].casefold() for v in rows}) != 1:
            state = "different_rewrites"
        else:
            state = "observed"
        if state != "observed":
            result["state"] = "needs_review"
        result["observations"].append(
            {"hop": hop, "interface": port, "state": state, "rows": rows}
        )
    return result


def lookup(snapshot, name, address, selection=None, *, review_continuation=False):
    # The directional path review binds its own origins and embeds the legacy
    # wire projection. Only explicit single-device review requests opt in.
    ip = _address(address)
    index, d = next(((i, d) for i, d in enumerate(snapshot["devices"]) if d["name"] == name),
                    (-1, None))
    if d is None or d["platform"] not in tables.COMMANDS:
        raise ValueError("choose a Cisco forwarding device")
    datasets = {t["dataset"]: t for t in d["results"]}
    choices = [key for key in datasets if key in (tables.FIB, tables.DETAIL)]
    if selection is None and len(choices) == 1:
        selection = choices[0]
    if selection not in choices:
        raise ValueError("choose one requested forwarding table by its local key")
    rib = _best(d["platform"], datasets.get("routes"), ip, True)
    fib = _best(d["platform"], datasets[selection], ip, False)
    adjacency = _joins(fib, datasets.get(tables.ADJ))
    difference = _difference(rib, fib)
    issues = []
    origin = _origin(snapshot, index, name, review_continuation)
    if origin["basis"] != "current":
        issues.append("earlier_or_recovered")
    if difference != MATCH:
        issues.append(difference)
    if any(p["marked"] for p in fib["paths"]):
        issues.append("marked_prefix")
    if any(p["interface"] == "Null0" for p in fib["paths"]):
        issues.append("null_interface")
    if "unlabelled" in (rib["scope"], fib["scope"]):
        issues.append("routing_context_unverified")
    if adjacency["state"] not in ("not_selected", "observed", "no_joinable_pair"):
        issues.append("adjacency_" + adjacency["state"])
    return {
        "snapshot": snapshot["id"],
        "device": name,
        "address": str(ip),
        **origin,
        "table": selection,
        "comparison": difference,
        "review": issues,
        "routing": rib,
        "forwarding": fib,
        "adjacency": adjacency,
        "scope": "Comparison of captured fields only. Delivery, current forwarding and hardware programming are unknown.",
    }
