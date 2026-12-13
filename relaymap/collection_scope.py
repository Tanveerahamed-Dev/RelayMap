"""RelayMap-local, reduction-only collection scope for an explicit device list.

A scope is data. Its filters can remove addresses and tasks but cannot add
credentials, command text, new inventory entries, profiles or follow-ups.
"""

import hashlib
import ipaddress
import json
import os
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from . import junos_tables, tree_scopes
from .catalog import COMMANDS, command_for
from .inventory import Device, inventory, read_json
from .scopes import name_of
from .storage import local_output

FILE_LIMIT = 8 << 20
FORMAT = 1
RULE_LIMIT = 128
NETWORK_LIMIT = 256
FIXED = frozenset(k for v in COMMANDS.values() for k in v).union(junos_tables.COMMANDS)


def _bytes(value):
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")
    ).encode()


def _digest(value):
    return hashlib.sha256(_bytes(value)).hexdigest()


def _strings(values, what, maximum, permitted=None):
    if (
        not isinstance(values, list)
        or not 1 <= len(values) <= maximum
        or any(
            not isinstance(v, str)
            or not v
            or len(v) > 128
            or v.strip() != v
            or not v.isascii()
            or not v.isprintable()
            or (permitted is not None and v not in permitted)
            for v in values
        )
        or len(set(values)) != len(values)
    ):
        raise ValueError(f"invalid or duplicate collection filter for {what}")
    return frozenset(values)


def _networks(values):
    result = []
    for expression in _strings(values, "networks", NETWORK_LIMIT):
        if "%" in expression or not re.fullmatch(
            r"[0-9a-fA-F:.]+(?:/[0-9]{1,3})?", expression
        ):
            raise ValueError("use literal IP addresses or CIDR network boundaries")
        try:
            prefix = ipaddress.ip_network(expression, strict=True)
        except ValueError:
            raise ValueError(
                "use literal IP addresses or CIDR network boundaries"
            ) from None
        if prefix in result:
            raise ValueError("duplicate network boundary")
        result.append(prefix)
    return tuple(
        sorted(result, key=lambda n: (n.version, int(n.network_address), n.prefixlen))
    )


def _contains(address, prefixes):
    return any(address in network for network in prefixes)


@dataclass(frozen=True)
class _Rule:
    name: str
    devices: frozenset
    platforms: frozenset
    accounts: frozenset
    networks: tuple
    omit: frozenset
    omit_device: bool

    def matches(self, d, ip):
        return (
            (not self.devices or d.name in self.devices)
            and (not self.platforms or d.platform in self.platforms)
            and (not self.accounts or d.account in self.accounts)
            and (not self.networks or _contains(ip, self.networks))
        )


def _filters(policy, devices):
    if (
        not isinstance(policy, dict)
        or not policy
        or set(policy) - {"include", "exclude", "rules"}
        or len(_bytes(policy)) > (1 << 20)
    ):
        raise ValueError("use include, exclude or rules in a collection filter")
    included = _networks(policy["include"]) if "include" in policy else ()
    excluded = _networks(policy["exclude"]) if "exclude" in policy else ()
    items = policy.get("rules", [])
    if "rules" in policy and (
        not isinstance(items, list) or not 1 <= len(items) <= RULE_LIMIT
    ):
        raise ValueError("use 1 to 128 collection rules")
    known = {
        "devices": {d.name for d in devices},
        "platforms": set(COMMANDS) | {"auto"},
        "accounts": {d.account for d in devices},
        "omit": FIXED | {k for d in devices for k in d.datasets},
    }
    names = set()
    filters = []
    count = len(included) + len(excluded)
    for row in items:
        if (
            not isinstance(row, dict)
            or set(row)
            - {
                "name",
                "devices",
                "platforms",
                "networks",
                "accounts",
                "omit",
                "omit_device",
            }
            or not isinstance(row.get("name"), str)
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_. -]{0,63}", row["name"])
            or row["name"].strip() != row["name"]
            or row["name"].casefold() in names
        ):
            raise ValueError(
                "choose distinct plain-text collection rule names and supported selectors"
            )
        names.add(row["name"].casefold())
        if ("omit" in row) == ("omit_device" in row) or (
            "omit_device" in row and row["omit_device"] is not True
        ):
            raise ValueError("choose an omit list or omit_device set to true")
        parsed = {
            key: _strings(row[key], key, 4096, values) if key in row else frozenset()
            for key, values in known.items()
        }
        networks = _networks(row["networks"]) if "networks" in row else ()
        count += len(networks)
        filters.append(
            _Rule(
                name=row["name"],
                networks=networks,
                omit_device=row.get("omit_device", False),
                **parsed,
            )
        )
    if count > NETWORK_LIMIT:
        raise ValueError("use at most 256 network boundaries across a collection scope")
    return included, excluded, filters


def _causes(key, blocked):
    if key in blocked:
        return "omitted", blocked[key]
    if key.startswith("route_summary.") and "route_summary" in blocked:
        return "omitted", blocked["route_summary"]
    if name_of(key):
        if "routes" in blocked:
            return "omitted", blocked["routes"]
        if "vrfs" in blocked:
            return "requires_vrfs", blocked["vrfs"]
    if tree_scopes.tag(key):
        if "stp" in blocked:
            return "omitted", blocked["stp"]
        if "vlans" in blocked:
            return "requires_vlans", blocked["vlans"]
    return None


def selections(d):
    for key in d.datasets:
        yield d.platform, key
    for profile, followups in d.branches:
        for key in followups:
            yield profile, key


def _literals(device, profile, key):
    if profile != "auto":
        return {profile: command_for(profile, key)}
    if key == "version":
        return {"auto": device.commands[key]}
    return {p: command_for(p, key) for p in device.candidates}


def _apply(device, included, excluded, rules, counters):
    ip = ipaddress.ip_address(device.host)
    reasons = []
    if included and not _contains(ip, included):
        reasons.append("outside_include")
    if _contains(ip, excluded):
        reasons.append("excluded_address")
    matched = []
    blocked = {}
    for rule in rules:
        if not rule.matches(device, ip):
            continue
        matched.append(rule.name)
        counters[rule.name] += 1
        if rule.omit_device:
            reasons.append("omitted_device")
        for key in rule.omit:
            blocked.setdefault(key, []).append(rule.name)
    # Both Junos readers use the same literal request. A scope exclusion on
    # either local name must not leave the other name available on this device.
    if device.platform == junos_tables.PROFILE:
        causes = list(
            dict.fromkeys(
                name
                for key in ("version", junos_tables.VERSIONS)
                for name in blocked.get(key, ())
            )
        )
        if causes:
            blocked["version"] = blocked[junos_tables.VERSIONS] = causes
    if "version" in blocked and (device.platform == "auto" or device.confirm_platform):
        reasons.append("requires_identification")

    attempted = list(selections(device))
    # The required summary and its table are one conditional selection.
    # Dropping either cannot release an unguarded expensive request.
    for constraint in device.route_limits:
        trigger = _causes(constraint.target, blocked)
        probe = _causes(constraint.summary, blocked)
        if trigger or probe:
            blocked.setdefault(constraint.summary, (trigger or probe)[1])
            blocked.setdefault(constraint.target, (trigger or probe)[1])
    dropped = []
    kept = {}
    for profile, key in attempted:
        action = _causes(key, blocked)
        if action or reasons:
            reason, names = action or ("excluded_device", [])
            dropped.append(
                {
                    "profile": profile,
                    "dataset": key,
                    "reason": reason,
                    "rules": names,
                    "commands": _literals(device, profile, key),
                }
            )
        else:
            kept.setdefault(profile, []).append(key)
    base = tuple(kept.get(device.platform, ()))
    if not base and not reasons:
        reasons.append("no_remaining_tasks")
    adjusted = None
    if not reasons:
        adjusted = replace(
            device,
            datasets=base,
            require_vlan_layout=device.require_vlan_layout
            and tree_scopes.layout_applies(device.platform, base),
            route_limits=tuple(
                rule for rule in device.route_limits if rule.target in base
            ),
            branches=tuple(
                (profile, tuple(kept.get(profile, ())))
                for profile, _ in device.branches
            ),
        )
    state = "excluded" if reasons else "reduced" if dropped else "unchanged"
    return adjusted, {
        "device": device.name,
        "host": device.host,
        "platform": device.platform,
        "seed": device.seed,
        "account": device.account,
        "state": state,
        "reasons": list(dict.fromkeys(reasons)),
        "matched": matched,
        "before": len(attempted),
        "after": 0 if reasons else len(attempted) - len(dropped),
        "omitted": dropped,
    }


@dataclass(frozen=True)
class Selection(Sequence):
    """Immutable plan, including negative identity evidence for excluded names."""

    effective: tuple[Device, ...]
    document: bytes
    analysis: bytes

    def __len__(self):
        return len(self.effective)

    def __getitem__(self, index):
        return self.effective[index]

    def review(self):
        return json.loads(self.analysis)

    def receipt(self):
        return json.loads(self.document)

    def reserved(self):
        return {
            r["device"].casefold(): r["host"]
            for r in self.review()["entries"]
            if r["state"] == "excluded"
        }


def prepare(devices, policy):
    if isinstance(devices, Selection):
        raise TypeError("start from the original inventory when changing a saved scope")
    original = inventory({"devices": [d.record() for d in devices]})
    included, excluded, rules = _filters(policy, original)
    entries = []
    active = []
    counts = Counter()
    total = 0
    for device in original:
        new, record = _apply(device, included, excluded, rules, counts)
        total += len(_bytes(record))
        if total > 12 << 20:
            raise ValueError(
                "scope review too large. Reduce overlapping rules or split the inventory"
            )
        entries.append(record)
        if new:
            active.append(new)
    if not any(d.seed for d in active):
        raise ValueError(
            "scope leaves no active seed. Review address and task exclusions"
        )
    effective = inventory({"devices": [d.record() for d in active]})
    if effective != active:
        raise ValueError("effective inventory changed during validation")
    source = [d.record() for d in original]
    before = sum(r["before"] for r in entries)
    after = sum(r["after"] for r in entries)
    report = {
        "original_devices": len(original),
        "active_devices": len(active),
        "excluded_devices": len(original) - len(active),
        "reduced_devices": sum(r["state"] == "reduced" for r in entries),
        "original_selections": before,
        "active_selections": after,
        "removed_selections": before - after,
        "rule_matches": {r.name: counts[r.name] for r in rules},
        "unmatched_rules": [r.name for r in rules if not counts[r.name]],
        "entries": entries,
    }
    document = {"scope_format": FORMAT, "source": source, "filters": policy}
    # Bind both original and effective command text. A changed catalog must
    # never silently expand the authority of a previously reviewed document.
    proof = _digest(
        {
            "selection": document,
            "original": [d.preview() for d in original],
            "effective": [d.preview() for d in effective],
            "report": report,
        }
    )
    document["sha256"] = proof
    report["sha256"] = proof
    raw = _bytes(document)
    if len(raw) + len(_bytes([d.record() for d in effective])) > FILE_LIMIT - (
        512 << 10
    ):
        raise ValueError(
            "combined scope and inventory exceed the plan limit. Split the inventory"
        )
    return Selection(tuple(effective), raw, _bytes(report))


def verify_document(document, expected=None):
    if (
        not isinstance(document, dict)
        or set(document) != {"scope_format", "source", "filters", "sha256"}
        or type(document["scope_format"]) is not int
        or document["scope_format"] != FORMAT
    ):
        raise ValueError("invalid RelayMap collection scope")
    raw = inventory({"devices": document["source"]})
    selected = prepare(raw, document["filters"])
    if selected.document != _bytes(document) or (
        expected is not None and expected != document["sha256"]
    ):
        raise ValueError(
            "collection scope differs from its recorded or expected digest"
        )
    return selected


def frozen(devices):
    return devices if isinstance(devices, Selection) else tuple(devices)


def validated(devices):
    if isinstance(devices, Selection):
        selected = verify_document(devices.receipt())
        if selected != devices:
            raise ValueError("collection scope differs from effective inventory")
        return selected
    return inventory({"devices": [d.record() for d in devices]})


def bind(record):
    if "collection_scope" not in record:
        return inventory({"devices": record["inventory"]})
    scope = verify_document(record["collection_scope"])
    if [d.record() for d in scope] != record["inventory"]:
        raise ValueError("effective inventory differs from the collection scope")
    return scope


def same_receipt(record, devices):
    return record.get("collection_scope") == (
        devices.receipt() if isinstance(devices, Selection) else None
    )


def save(selection, destination):
    if not isinstance(selection, Selection):
        raise TypeError("a saved scope needs a reviewed collection filter")
    selected = validated(selection)
    dest = Path(destination)
    if dest.suffix.casefold() != ".json":
        raise ValueError("choose a new .json file for the scope")
    dest = local_output(dest)
    with dest.open("xb") as output:
        output.write(selected.document + b"\n")
        output.flush()
        os.fsync(output.fileno())
    return verify_document(read_json(dest, FILE_LIMIT), selected.receipt()["sha256"])


def summary(devices):
    if not isinstance(devices, Selection):
        return {}
    return {
        "collection_scope": {
            k: v for k, v in devices.review().items() if k != "entries"
        }
    }


def decisions(snapshot):
    if "collection_scope" not in snapshot:
        raise ValueError("this run has no saved collection filters")
    selection = bind(snapshot)
    review = selection.review()
    active = {d["name"]: d for d in snapshot["devices"]}
    for entry in review["entries"]:
        official = active.get(entry["device"])
        entry["outcome"] = official["status"] if official else "excluded"
        entry["requested"] = len(official["results"]) if official else 0
        entry["parsed"] = (
            sum(r["status"] == "ok" for r in official["results"]) if official else 0
        )
        entry["depth"] = official["depth"] if official else None
    return {
        **review,
        "filters": selection.receipt()["filters"],
        "snapshot": snapshot["id"],
    }


class Difference:
    """Identify deliberate omissions without converting gaps into removals."""

    def __init__(self, before, after):
        self.policies = []
        for snap in (before, after):
            if "collection_scope" not in snap:
                self.policies.append({})
                continue
            rows = bind(snap).review()["entries"]
            self.policies.append({(r["host"], r["device"]): r for r in rows})

    def device(self, left, right):
        item = right or left
        if item.get("transport") == "meraki":
            return None
        entry = self.policies[0 if right else 1].get((item["host"], item["name"]))
        if entry and entry["state"] == "excluded":
            return "device_reselected" if right else "device_excluded"
        return None

    def dataset(self, first, second, key, left, right):
        if (left is None) == (right is None) or first.get("transport") == "meraki":
            return None
        item = second if right is None else first
        entry = self.policies[1 if right is None else 0].get(
            (item["host"], item["name"])
        )
        if entry and any(
            r["dataset"] == key
            and r["profile"] in {item["platform"], item.get("declared_platform")}
            for r in entry["omitted"]
        ):
            return "task_excluded" if right is None else "task_reselected"
        return None
