"""Optional count checks before a planned IPv4 routing table.

Everything in Limit, the inventory and the decision report is RelayMap-local.
See docs/route-limits.md for the command and response references.
"""

import re
from dataclasses import dataclass

from .scopes import MAX_SCOPES, ROUTE_PREFIX, name_of

IOS = "cisco_ios"
XR = "cisco_xr"
NX = "cisco_nxos"
SUPPORTED = (IOS, NX, XR)
SUMMARY = "route_summary"
MAX_COUNT = 2**53 - 1
UNRELIABLE = {
    "summary_scope_unconfirmed",
    "summary_count_mismatch",
    "summary_transient_routes",
    "invalid_route_summary",
}


@dataclass(frozen=True)
class Limit:
    target: str
    total: int | None
    bgp: int | None

    @property
    def summary(self):
        name = name_of(self.target)
        return SUMMARY + "." + name if name else SUMMARY

    def settings(self):
        return {
            k: v for k, v in (("total", self.total), ("bgp", self.bgp)) if v is not None
        }


def record(limits):
    return {item.target: item.settings() for item in limits}


def special(platform, key):
    """Only the extra summary requests. Keep prior unguarded IOS and Junos tables intact."""
    return isinstance(key, str) and (
        key.startswith(SUMMARY + ".") or (key == SUMMARY and platform in (NX, XR))
    )


def target_for(key):
    if key == SUMMARY:
        return "routes"
    name = name_of(key, SUMMARY + ".")
    if not name:
        raise ValueError("unknown route summary selector")
    return ROUTE_PREFIX + name


def command(platform, key):
    name = name_of(target_for(key))
    if platform == IOS:
        return (
            "show ip route vrf " + name + " summary"
            if name
            else "show ip route summary"
        )
    if platform == NX:
        return "show ip route summary vrf " + name if name else "show ip route summary"
    if platform == XR and not name:
        return "show route summary"
    raise ValueError("unsupported route summary selection")


def prepare(platform, keys, policy):
    """Compile a reviewed threshold into one summary plus one dependent route."""
    if not isinstance(keys, (list, tuple)) or not all(isinstance(k, str) for k in keys):
        raise ValueError("invalid dataset selection")
    if (
        not isinstance(policy, dict)
        or len(policy) > MAX_SCOPES + 1
        or (policy and platform not in SUPPORTED)
    ):
        raise ValueError(
            "route limits require IOS, NX-OS or IOS XR and selected IPv4 tables"
        )
    configured = {}
    for target, obj in policy.items():
        if (
            not isinstance(target, str)
            or target not in keys
            or (target != "routes" and not name_of(target))
            or not isinstance(obj, dict)
            or not obj
            or set(obj) - {"total", "bgp"}
            or any(type(v) is not int or not 0 <= v <= MAX_COUNT for v in obj.values())
        ):
            raise ValueError(
                "each selected route limit needs a nonnegative integer total or bgp ceiling"
            )
        item = Limit(target, obj.get("total"), obj.get("bgp"))
        command(platform, item.summary)
        configured[target] = item
    probes = {v.summary: v.target for v in configured.values()}
    ordered = []
    rules = []
    for key in keys:
        if special(platform, key) and key not in probes:
            raise ValueError(
                "a conditional summary needs its corresponding route limit"
            )
        if item := configured.get(key):
            if item.summary not in ordered:
                if item.summary in keys:
                    raise ValueError(
                        "a route summary must come before the guarded table"
                    )
                ordered.append(item.summary)
            rules.append(item)
        ordered.append(key)
    if len(set(ordered)) != len(ordered):
        raise ValueError("duplicate route selection")
    for item in rules:
        if (
            name_of(item.target)
            and "vrfs" not in ordered[: ordered.index(item.summary)]
        ):
            raise ValueError("a named summary requires vrfs first")
    return tuple(ordered), tuple(rules)


def limits_for(device):
    """Revalidate direct Python callers, including frozen plans reconstructed for replay."""
    current = device.route_limits
    if not current and not any(
        special(device.platform, key) for key in device.datasets
    ):
        return ()
    if type(current) is not tuple or not all(type(i) is Limit for i in current):
        raise ValueError("invalid route limits")
    keys, expected = prepare(device.platform, device.datasets, record(current))
    if keys != device.datasets or expected != current:
        raise ValueError("route limits do not match device selections")
    return current


def relevant(limits, key):
    return next((c for c in limits if key in (c.target, c.summary)), None)


def _require(test, reason="invalid_route_summary"):
    if not test:
        raise ValueError(reason)


def _value(raw):
    _require(isinstance(raw, str) and bool(re.fullmatch(r"\d{1,16}", raw, re.ASCII)))
    value = int(raw)
    _require(0 <= value <= MAX_COUNT)
    return value


def _ios_scope(rows, wanted):
    names = {r["name"].strip() for r in rows}
    if len(names) != 1:
        return False
    name = next(iter(names))
    if wanted is None:
        return name in ("default (0x0)", "Default-IP-Routing-Table(0)")
    # One explicit name and the numeric identifier displayed by the device.
    match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9_-]{0,31}) \(0x[0-9a-fA-F]+\)", name)
    return bool(match and match[1] == wanted)


def _ios(rows, wanted):
    _require(_ios_scope(rows, wanted), "summary_scope_unconfirmed")
    _require(len(rows) > 1 and rows[-1]["route_source"] == "Total")
    _require(len({r["route_source"].casefold() for r in rows}) == len(rows))
    totals = rows[-1]
    declared = [_value(totals[k]) for k in ("networks", "subnets")]
    combined = [0, 0]
    bgp = None
    for r in rows[:-1]:
        name = r["route_source"]
        network = _value(r["networks"])
        subnets = (
            0 if name == "internal" and r["subnets"] == "" else _value(r["subnets"])
        )
        combined[0] += network
        combined[1] += subnets
        if name.lower().startswith("bgp"):
            _require(re.fullmatch(r"bgp \d+(?:\.\d+)?", name))
            bgp = (bgp or 0) + network + subnets
    _require(combined == declared, "summary_count_mismatch")
    _require(sum(declared) <= MAX_COUNT)
    return sum(declared), bgp


def _xr(text):
    lines = [s.strip() for s in text.splitlines() if s.strip()]
    if lines and re.fullmatch(
        r"[A-Za-z]{3} [A-Za-z]{3} +\d{1,2} \d\d:\d\d:\d\d\.\d+ \S+", lines[0]
    ):
        lines = lines[1:]
    _require(
        len(lines) >= 3
        and lines[0].split()
        == ["Route", "Source", "Routes", "Backup", "Deleted", "Memory(bytes)"]
    )
    names = ("routes", "backup", "deleted", "memory_bytes")
    sources = {}
    total = None
    for number, line in enumerate(lines[1:], 1):
        columns = line.split()
        _require(len(columns) in (5, 6))
        values = dict(zip(names, (_value(v) for v in columns[-4:]), strict=True))
        name = columns[0]
        if name == "Total":
            _require(number == len(lines) - 1 and len(columns) == 5)
            total = values
        elif len(columns) == 5:
            _require(name not in sources and name.casefold() != "bgp")
            sources[name] = values
        else:
            group = columns[1]
            _require(not set(names).intersection(sources.get(name, {})))
            _require(group not in (*names, *sources.get(name, {})))
            if name.casefold() == "bgp":
                _require(name == "bgp" and re.fullmatch(r"\d+(?:\.\d+)?", group))
            sources.setdefault(name, {})[group] = values
    _require(total and sources)
    return [{"route_source": sources, "total_route_source": total}]


def _xr_counts(rows):
    (row,) = rows
    counter = row["total_route_source"]
    sums = {key: 0 for key in ("routes", "backup", "deleted")}
    bgp = None
    for name, block in row["route_source"].items():
        for item in [block] if "routes" in block else block.values():
            for key in sums:
                sums[key] += item[key]
            if name == "bgp":
                bgp = (bgp or 0) + item["routes"] + item["backup"]
    _require(all(counter[k] == v for k, v in sums.items()), "summary_count_mismatch")
    _require(counter["deleted"] == 0, "summary_transient_routes")
    total = counter["routes"] + counter["backup"]
    _require(total <= MAX_COUNT)
    return total, bgp


def _nx(text):
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    _require(len(lines) >= 5)
    header = re.fullmatch(r'IP Route Table for VRF "([^"\s]+)"', lines[0])
    _require(header, "summary_scope_unconfirmed")
    _require(
        sum(l.startswith("IP Route Table for VRF ") for l in lines) == 1,
        "summary_scope_unconfirmed",
    )
    payload = {"best_paths": {}, "backup_paths": {}}
    for line, label, key in zip(
        lines[1:3], ("routes", "paths"), ("total_routes", "total_paths"), strict=True
    ):
        label_match = re.fullmatch("Total number of " + label + r":\s+(\d+)", line)
        _require(label_match)
        payload[key] = _value(label_match[1])
    _require(
        lines[3].split()
        == ["Best", "paths", "per", "protocol:", "Backup", "paths", "per", "protocol:"]
    )
    protocol = re.compile(
        r"([A-Za-z0-9_.-]+)\s*:\s*(\d+)(?:\s+(?:(None)|([A-Za-z0-9_.-]+)\s*:\s*(\d+)))?"
    )
    cidr = re.compile(r"(/\d+)\s*:\s*(\d+)")
    none = False
    for value in lines[4:]:
        if value == "Number of routes per mask-length:":
            _require("num_routes_per_mask" not in payload and payload["best_paths"])
            payload["num_routes_per_mask"] = {}
        elif "num_routes_per_mask" in payload:
            masks = payload["num_routes_per_mask"]
            _require(not cidr.sub("", value).strip())
            for match in cidr.finditer(value):
                _require(match[1] not in masks and _value(match[1][1:]) <= 32)
                masks[match[1]] = _value(match[2])
        else:
            part = protocol.fullmatch(value)
            _require(part and part[1] not in payload["best_paths"])
            payload["best_paths"][part[1]] = _value(part[2])
            if part[3]:
                _require(not payload["backup_paths"] and not none)
                none = True
            if part[4]:
                _require(not none and part[4] not in payload["backup_paths"])
                payload["backup_paths"][part[4]] = _value(part[5])
    _require(payload["best_paths"])
    return [{"vrf": {header[1]: payload}}]


def _nx_counts(rows, wanted):
    (row,) = rows
    ((label, values),) = row["vrf"].items()
    _require(label == (wanted or "default"), "summary_scope_unconfirmed")
    count = 0
    bgp = None
    for category in ("best_paths", "backup_paths"):
        for source, quantity in values[category].items():
            count += quantity
            if source.casefold().startswith("bgp"):
                _require(re.fullmatch(r"bgp-\d+(?:\.\d+)?", source))
                bgp = (bgp or 0) + quantity
    if "num_routes_per_mask" in values:
        masks = values["num_routes_per_mask"]
        _require(
            masks and sum(masks.values()) == values["total_routes"],
            "summary_count_mismatch",
        )
    _require(
        values["total_routes"] <= count == values["total_paths"],
        "summary_count_mismatch",
    )
    return count, bgp


def native(platform, key, text):
    """The literal commands and exact field schema are checked by tests.verify_limit_sources."""
    _require(len(text) <= 1 << 20, "summary_too_large")
    command(platform, key)
    if platform == XR:
        return _xr(text)
    if platform == NX:
        return _nx(text)
    raise ValueError("unsupported route summary selection")


def columns(platform, key):
    command(platform, key)
    if platform == XR:
        return ("route_source", "total_route_source")
    if platform == NX:
        return ("vrf",)
    from .checks import columns as selected

    return selected(IOS, SUMMARY)


UNITS = {
    IOS: "networks_and_subnets",
    NX: "best_and_backup_paths",
    XR: "routes_and_backups",
}


def assess(platform, rule, summary):
    """Report an evidence-based reason. A missing BGP line never becomes zero."""
    info = {
        "target": rule.target,
        "summary": rule.summary,
        "limits": rule.settings(),
        "scope": name_of(rule.target),
        "unit": UNITS[platform],
        "total": None,
        "bgp": None,
        "summary_sha256": summary.get("sha256") if summary else None,
        "reason": None,
    }
    if (
        not summary
        or summary.get("status") != "ok"
        or summary.get("dataset") != rule.summary
    ):
        error = summary.get("error") if summary else None
        info["reason"] = error if error in UNRELIABLE else "summary_unavailable"
        return info
    try:
        entries = summary["rows"]
        _require(entries)
        if platform == IOS:
            total, bgp = _ios(entries, info["scope"])
        elif platform == XR:
            _require(not info["scope"], "summary_scope_unconfirmed")
            total, bgp = _xr_counts(entries)
        elif platform == NX:
            total, bgp = _nx_counts(entries, info["scope"])
        else:
            raise ValueError("invalid_route_summary")
    except (AttributeError, IndexError, KeyError, TypeError, ValueError) as exc:
        info["reason"] = (
            str(exc)
            if str(exc)
            in {
                "summary_scope_unconfirmed",
                "summary_count_mismatch",
                "summary_transient_routes",
            }
            else "invalid_route_summary"
        )
        return info
    info.update(total=total, bgp=bgp)
    if rule.total is not None and total > rule.total:
        info["reason"] = "total_route_limit"
    elif rule.bgp is not None:
        if bgp is None:
            info["reason"] = "bgp_count_unknown"
        elif bgp > rule.bgp:
            info["reason"] = "bgp_route_limit"
    return info


def decision(platform, key, prior, limits):
    rule = next((i for i in limits if i.target == key), None)
    if rule is None:
        return None
    matches = [r for r in prior if r["dataset"] == rule.summary]
    return assess(platform, rule, matches[0] if len(matches) == 1 else None)


def after_read(platform, key, rows, limits):
    """Retain invalid bytes without assigning their rows to another scope."""
    for rule in limits:
        if rule.summary == key:
            checked = assess(
                platform, rule, {"status": "ok", "dataset": key, "rows": rows}
            )
            if checked["reason"] in UNRELIABLE:
                raise ValueError(checked["reason"])
            return
    if key != "routes" or not any(i.target == key for i in limits):
        return
    if platform == NX:
        _require(
            rows and all(r.get("vrf") == "default" for r in rows),
            "routing_scope_mismatch",
        )
    if platform == IOS:
        _require(
            rows and all(r.get("vrf") in ("", None, "default") for r in rows),
            "routing_scope_mismatch",
        )
