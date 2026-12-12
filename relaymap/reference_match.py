"""Offline comparison of bounded projections. No inventory conversion or discovery."""

from collections import Counter, defaultdict

from . import collection_scope
from .facts import _serials, identity
from .refresh import freshness

# Context only, from matrix page titles. This table cannot select a command,
# transport, credential, address or parser. See docs/reference.md for links.
PROFILE_LABELS = {
    "cisco_ios": (
        "cisco@ios",
        "cisco@ios-xe",
    ),
    "cisco_nxos": ("cisco@nx-os",),
    "arista_eos": ("arista@eos",),
    "juniper_junos": ("juniper@junos",),
    "cisco_xr": ("cisco@ios-xr",),
    "cisco_asa": ("cisco@asa",),
    "huawei_vrp": ("huawei@vrp",),
    "fortinet": ("fortinet@fortigate",),
    "paloalto_panos": ("paloalto@pan-os",),
    "aruba_aoscx": ("hpe@arubacx",),
    "cisco_wlc_ssh": ("cisco@wlc-air",),
    "hp_comware": ("hpe@comware",),
    "hp_procurve": ("hpe@arubasw",),
    "aruba_os": ("hpe@aruba",),
    "checkpoint_gaia": ("checkpoint@gaia",),
    "extreme_exos": ("extreme@exos",),
    "cisco_s300": ("cisco@sg",),
    "alcatel_sros": ("nokia@timos",),
    "alcatel_aos": ("alcatel@aos",),
    "brocade_fastiron": ("brocade@fastiron",),
    "cisco_viptela": ("cisco@viptela",),
    "mikrotik_routeros": ("mikrotik@routeros",),
}
VALUE_KEYS = {"hostname": "reported_names", "model": "models", "version": "software"}
UNAVAILABLE = {
    "-",
    "--",
    "unknown",
    "none",
    "n/a",
    "na",
    "not available",
    "not specified",
    "not set",
    "null",
    "undefined",
    "not applicable",
    "unavailable",
    "missing",
    "unspecified",
}


def available(value):
    return (
        isinstance(value, str)
        and bool(value.strip())
        and value.strip().casefold() not in UNAVAILABLE
    )


def serial_key(value):
    values = _serials(value)
    if len(values) != 1:
        return None
    token = values[0]
    if token.casefold() in {
        "not available",
        "not specified",
        "not set",
        "undefined",
        "not applicable",
        "default",
        "unavailable",
        "missing",
        "unknown serial number",
    }:
        return None
    return token if any(c.isalnum() for c in token) else None


def _local(snapshot):
    devices = {}
    for d, age in zip(snapshot["devices"], freshness(snapshot), strict=True):
        ident = identity(d)
        if snapshot.get("provider"):
            condition = "controller"
        elif age["basis"] != "selected":
            condition = age["basis"]
        elif snapshot["source"] == "recovery":
            condition = "recovered"
        elif not any(r["status"] == "ok" and r["rows"] for r in d["results"]):
            condition = "unobserved"
        else:
            condition = "observed"
        devices[d["name"]] = {
            **ident,
            "condition": condition,
            "outcome": d["status"],
            "source_snapshot": age["snapshot"],
            "source_finished": age["finished"],
        }
    if "collection_scope" in snapshot:
        for row in collection_scope.decisions(snapshot)["entries"]:
            if row["state"] == "excluded":
                devices[row["device"]] = {
                    "device": row["device"],
                    "login_ip": row["host"],
                    "condition": "excluded",
                    "outcome": "excluded",
                    "serials": [],
                    "models": [],
                    "software": [],
                    "reported_names": [],
                    "platform": row["platform"],
                    "evidence": [],
                    "source_snapshot": None,
                    "source_finished": None,
                    "reasons": row["reasons"],
                }
    return devices


def ips(row):
    return [x for x in (row["loginIpv4"], row["loginIpv6"]) if x]


def compare_value(key, value, seen):
    if not available(value) or not seen or not all(map(available, seen)):
        return "unknown"
    fold = str.casefold if key == "hostname" else str
    # A full and short hostname may both be explicitly reported. Never
    # synthesize a short name from an FQDN to force an agreement.
    observed = {fold(s) for s in seen}
    if len(observed) > 1:
        if (
            key == "hostname"
            and fold(value) in observed
            and all(
                s == fold(value) or s.startswith(fold(value) + ".") for s in observed
            )
        ):
            return "agree"
        return "ambiguous"
    return "agree" if fold(value) in observed else "different"


def _fields(record, local):
    labels = PROFILE_LABELS.get(local["platform"], ())
    vendor, family = record["vendor"], record["family"]
    profile = "unknown"
    if labels and vendor and family:
        profile = (
            "compatible"
            if any((vendor, family) == tuple(label.split("@", 1)) for label in labels)
            else "different"
        )
    comparisons = {
        key: compare_value(key, record[key], local[attribute])
        for key, attribute in VALUE_KEYS.items()
    }
    return comparisons, profile


def _keys(local):
    addresses, serials = defaultdict(list), defaultdict(list)
    for name, item in local.items():
        if item["condition"] == "controller":
            continue
        if item["login_ip"]:
            addresses[item["login_ip"]].append(name)
        for s in item["serials"]:
            if key := serial_key(s):
                serials[key].append(name)
    return addresses, serials


def _decision(entry, local, repeated):
    by_ip, by_serial = entry["by_address"], entry["by_serial"]
    if repeated:
        return "ambiguous", "duplicate_reference_key"
    if len(by_ip) > 1 or len(by_serial) > 1:
        return "ambiguous", "multiple_local_candidates"
    if by_ip and by_serial and by_ip != by_serial:
        return "conflict", "keys_point_to_different_devices"
    match = by_ip or by_serial
    if not match:
        if not entry["addresses"] and not entry["serial"]:
            return "unresolved", "missing_identity_keys"
        return "reference_only", "no_candidate"
    candidate = local[match[0]]
    condition = candidate["condition"]
    if condition != "observed":
        return condition, "outside_current_observations"
    if len(candidate["serials"]) > 1:
        return "ambiguous", "multiple_local_serials"
    if by_ip and by_serial:
        return "paired", "unique_address_and_serial"
    if by_ip:
        if entry["serial"] and any(map(serial_key, candidate["serials"])):
            return "conflict", "hardware_serial_differs"
        return "tentative", "only_address"
    if entry["addresses"] and candidate["login_ip"]:
        return "conflict", "login_address_differs"
    return "tentative", "only_serial"


def match_devices(snapshot, rows):
    local = _local(snapshot)
    local_ips, local_serials = _keys(local)
    ref_ips = Counter(ip for r in rows for ip in ips(r))
    ref_serials = Counter(serial_key(r["snHw"]) for r in rows)
    paired = set()
    mentioned = {
        name
        for key, names in local_serials.items()
        if key in ref_serials
        for name in names
    }
    devices = []
    for row in rows:
        addresses, serial = ips(row), serial_key(row["snHw"])
        by_ip = sorted({n for addr in addresses for n in local_ips.get(addr, ())})
        by_serial = local_serials.get(serial, [])
        # Prevent quadratic output when many systems report a common placeholder.
        entry = {
            "reference": row,
            "addresses": addresses,
            "serial": serial,
            "by_address": by_ip[:16],
            "by_serial": by_serial[:16],
            "address_candidates": len(by_ip),
            "serial_candidates": len(by_serial),
            "device": None,
            "fields": {},
            "profile_review": "withheld",
        }
        repeated = (
            any(ref_ips[ip] > 1 for ip in addresses)
            or serial is not None
            and ref_serials[serial] > 1
        )
        status, reason = _decision(entry, local, repeated)
        entry.update(status=status, reason=reason)
        mentioned.update(by_ip)
        if status == "paired":
            name = by_ip[0]
            entry["device"] = name
            entry["fields"], entry["profile_review"] = _fields(row, local[name])
            paired.add(name)
        devices.append(entry)
    for name, item in local.items():
        item["relation"] = (
            "paired"
            if name in paired
            else "candidate"
            if name in mentioned
            else "controller"
            if item["condition"] == "controller"
            else "local_only"
        )
    return devices, list(local.values())
