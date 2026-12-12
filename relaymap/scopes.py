"""Operator-selected IPv4 routing scopes. The names never come from CLI output.

The literal grammar and family-specific NTC fields are cited in docs/routing-scopes.md.
All keys with a period below are RelayMap-local selectors.
"""

import re

from . import tree_scopes

ROUTE_PREFIX = "routes."
VIA_PREFIX = "route_next_hop."
PROFILES = {"cisco_ios": "vrf", "cisco_nxos": "name", "arista_eos": "vrf"}
MAX_SCOPES = 32
# Conservative subset of names. Exclude wildcards, arguments, abbreviations
# of "all", control characters, ambiguous file paths and the default table.
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
_EXCLUDED = {"a", "al", "all", "default", "global", "null", "undefined"}
_HEADING = {
    "cisco_ios": re.compile(r"^Routing[ \t]+Table:[ \t]+(\S+)[ \t]*$", re.MULTILINE),
    "cisco_nxos": re.compile(
        r'^IP[ \t]+Route[ \t]+Table[ \t]+for[ \t]+VRF[ \t]+"([^"\s]+)"[ \t]*$',
        re.MULTILINE,
    ),
    "arista_eos": re.compile(r"^VRF(?:[ \t]+name)?:[ \t]+(\S+)[ \t]*$", re.MULTILINE),
}
_ANY_HEADING = re.compile(
    r"^[ \t]*(?:Routing[ \t]+Table[ \t]*:|IP[ \t]+Route[ \t]+Table[ \t]+for[ \t]+VRF\b|VRF(?:[ \t]+name)?[ \t]*:)",
    re.MULTILINE | re.IGNORECASE,
)


def name_of(key, prefix=ROUTE_PREFIX):
    if not isinstance(key, str) or not key.startswith(prefix):
        return None
    name = key[len(prefix) :]
    if not _NAME.fullmatch(name) or name.casefold() in _EXCLUDED:
        raise ValueError("invalid_routing_scope")
    return name


def validate_scopes(keys, platform=None, prefix=ROUTE_PREFIX):
    seen = set()
    for pos, key in enumerate(keys):
        name = name_of(key, prefix)
        if name is None:
            continue
        if prefix == ROUTE_PREFIX and (
            platform not in PROFILES or "vrfs" not in keys[:pos]
        ):
            raise ValueError(
                "named routing tables require an explicit supported platform and vrfs first"
            )
        if name.casefold() in seen or len(seen) >= MAX_SCOPES:
            raise ValueError("select at most 32 distinct routing scopes")
        seen.add(name.casefold())


def route_command(platform, key):
    name = name_of(key)
    if not name or platform not in PROFILES:
        raise ValueError("unsupported_routing_scope")
    # Build from the reviewed selection only. Never interpolate observed data.
    return "show ip route vrf " + name


def validate_table(platform, key, body, rows):
    """A valid named reply needs a single exact native heading and matching parsed VRFs."""
    name = name_of(key)
    text = body.decode("utf-8").replace("\r\r\n", "\n").replace("\r\n", "\n")
    if (
        not name
        or platform not in _HEADING
        or _HEADING[platform].findall(text) != [name]
        or len(_ANY_HEADING.findall(text)) != 1
        or not rows
        or any(row.get("vrf") != name for row in rows)
    ):
        raise ValueError("routing_scope_mismatch")
    return rows


def decision(platform, key, previous):
    """Return the reviewed name, the prerequisite receipt, and any reason to withhold collection."""
    name = name_of(key)
    if not name:
        return None
    if platform not in PROFILES:
        raise ValueError("unsupported_routing_scope")
    selection = next((t for t in previous if t["dataset"] == "vrfs"), None)
    result = {
        "name": name,
        "dataset": "vrfs",
        "field": PROFILES[platform],
        "row": None,
        "sha256": selection["sha256"] if selection else None,
        "reason": None,
    }
    if not selection or selection["status"] != "ok":
        result["reason"] = "vrf_inventory_unavailable"
        return result
    matches = [
        (i, row)
        for i, row in enumerate(selection["rows"], 1)
        if row[result["field"]].casefold() == name.casefold()
    ]
    if not matches:
        result["reason"] = "vrf_not_observed"
    elif len(matches) != 1:
        result["reason"] = "vrf_ambiguous"
    else:
        i, row = matches[0]
        result["row"] = i
        if row[result["field"]] != name:
            result["reason"] = "vrf_spelling_mismatch"
        elif platform == "cisco_nxos" and row["state"] != "Up":
            result["reason"] = "vrf_state_unconfirmed"
    return result


def withheld(platform, key, previous):
    reason = tree_scopes.decision(platform,key,previous) or decision(platform, key, previous)
    return reason["reason"] if reason else None
