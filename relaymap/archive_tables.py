"""Independent, deliberately narrow comparisons with processed archive tables."""

import ipaddress
import re
from collections import defaultdict

from .archive_reader import encoded, sha, text
from .routing import prefix as route_prefix

# Observed keys only. No alternative spellings or inferred empty tables.
TABLES = {
    "arp": ("arp",),
    "mac": ("mac",),
    "vlans": ("vlan",),
    "routes": ("routingTable", "routes"),
    "ports": ("l2Interfaces",),
    "addresses": ("l3Interfaces",),
    "neighbors": ("neighbors",),
}
PROJECTIONS = {
    "arp": "IPv4 and MAC",
    "mac": "VLAN ID and MAC",
    "vlans": "VLAN ID and name",
    "routes": "IPv4 network and mask",
}


def listing(device, key):
    value = device
    for label in TABLES[key]:
        if not isinstance(value, dict):
            return "invalid", []
        if label not in value:
            return "absent", []
        value = value[label]
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        return "invalid", []
    return "present", value


def _decimal(value, low, high):
    if isinstance(value, str) and re.fullmatch("[0-9]{1,4}", value):
        value = int(value)
    if type(value) is not int or not low <= value <= high:
        raise ValueError
    return value


def _ip(value):
    if not isinstance(value, str):
        raise TypeError
    return str(ipaddress.IPv4Address(value))


def _mac(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"(?:[0-9a-fA-F]{12}|(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}|"
        r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}|(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2})",
        value,
    ):
        raise ValueError
    return re.sub(r"[:.-]", "", value).lower()


def _key(row, dataset, profile):
    # None selects the saved device JSON. Otherwise the keys come from the
    # reviewed reader. No VRF, next-hop, port, state or protocol equivalence.
    saved = profile is None
    if dataset == "arp":
        return _ip(row["ip" if saved else "ip_address"]), _mac(
            row["mac" if saved else "mac_address"]
        )
    if dataset == "mac":
        if saved:
            field = "mac"
        elif profile in ("cisco_ios", "cisco_s300"):
            field = "destination_address"
        elif profile == "alcatel_aos":
            field = "mac"
        else:
            field = "mac_address"
        return _decimal(row["vlanId" if saved else "vlan_id"], 1, 4094), _mac(
            row[field]
        )
    if dataset == "vlans":
        name = row["name" if saved else "vlan_name"]
        if not text(name, 256):
            raise ValueError
        return _decimal(row["id" if saved else "vlan_id"], 1, 4094), name
    if dataset == "routes":
        if saved:
            network = _ip(row["prefix"])
            prefix = _decimal(row["mask"], 0, 32)
            route = ipaddress.IPv4Network((network, prefix), strict=True)
            for field, number in (
                ("netLong", int(route.network_address)),
                ("broadLong", int(route.broadcast_address)),
            ):
                if field in row and (
                    type(row[field]) is not int or row[field] != number
                ):
                    raise ValueError
        else:
            route = route_prefix(profile, row)
            if not isinstance(route, ipaddress.IPv4Network):
                raise ValueError
        return (str(route),)
    raise ValueError


def keys(rows, dataset, profile=None):
    result = defaultdict(list)
    skipped = 0
    for position, row in enumerate(rows, 1):
        try:
            token = _key(row, dataset, profile)
        except (ValueError, TypeError, KeyError):
            skipped += 1
        else:
            result[token].append(position)
    return result, skipped


def measures(device):
    """Keep missing, empty, invalid and repeated rows distinct."""
    tables = {}
    indexes = {}
    for name in TABLES:
        status, rows = listing(device, name)
        item = {"status": status, "rows": len(rows) if status == "present" else None}
        if status == "present":
            item["sha256"] = sha(encoded(rows))
            if name in PROJECTIONS:
                index, omitted = keys(rows, name)
                indexes[name] = index
                item.update(
                    distinct=len(index),
                    skipped=omitted,
                    duplicates=len(rows) - omitted - len(index),
                    keys_sha256=sha(encoded(sorted(index))),
                )
        tables[name] = item
    return tables, indexes


def overlap(tables, indexes, name, rows, profile):
    if name not in indexes:
        return None
    parsed, omitted = keys(rows, name, profile)
    saved = indexes[name]
    shared = parsed.keys() & saved.keys()
    # A matching key need not represent the same row in different scopes.
    complete = not omitted and not tables[name]["skipped"]
    return {
        "projection": PROJECTIONS[name],
        "shared": len(shared),
        "parsed_only": len(parsed) - len(shared),
        "saved_only": len(saved) - len(shared),
        "parsed_skipped": omitted,
        "saved_skipped": tables[name]["skipped"],
        "parsed_duplicates": len(rows) - len(parsed) - omitted,
        "saved_duplicates": tables[name]["duplicates"],
        "state": "partial"
        if not complete
        else (
            "different"
            if len(shared) != len(parsed) or len(shared) != len(saved)
            else "same_keys"
            if shared
            else "empty"
        ),
    }


def compare_keys(previous, current, first, second):
    """Exact pairs only. A missing table cannot establish removals."""
    result = {}
    for k in PROJECTIONS:
        if k not in previous or k not in current:
            continue
        before, after = previous[k].keys(), current[k].keys()
        left = first[k]["skipped"]
        right = second[k]["skipped"]
        partial = bool(left or right)
        result[k] = {
            "shared": len(before & after),
            "earlier_only": None if partial else len(before - after),
            "later_only": None if partial else len(after - before),
            "earlier_skipped": left,
            "later_skipped": right,
            "state": "partial" if partial else "compared",
        }
    return result


def crosswalk(original, candidates, *, limit=100):
    """Bounded one-based row positions, never raw names or address values."""
    examples = []
    for key in sorted(original.keys() | candidates.keys()):
        if len(examples) == limit:
            break
        saved = original.get(key, [])
        parsed = candidates.get(key, [])
        examples.append(
            {
                "state": "shared"
                if saved and parsed
                else "saved_only"
                if saved
                else "parsed_only",
                "saved": saved[:8],
                "parsed": parsed[:8],
                "saved_rows": len(saved),
                "parsed_rows": len(parsed),
            }
        )
    return examples
