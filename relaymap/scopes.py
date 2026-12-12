"""Operator-selected IPv4 routing scopes. The names never come from CLI output.

The literal grammar and family-specific NTC fields are cited in docs/routing-scopes.md.
All keys with a period below are RelayMap-local selectors.
"""

import re

from . import tree_scopes

ROUTE_PREFIX = "routes."
VIA_PREFIX = "route_next_hop."
PEER_PREFIXES = ("bgp.", "ospf.")
PROFILES = {
    "cisco_ios": "vrf",
    "cisco_nxos": "name",
    "arista_eos": "vrf",
    "cisco_xr": "vrf",
}
MAX_SCOPES = 32
# Conservative subset of names. Exclude wildcards, arguments, abbreviations
# of "all", control characters, ambiguous file paths and the default table.
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
_EXCLUDED = {"a", "al", "all", "default", "global", "null", "undefined"}
_HEADING = {
    "cisco_xr": re.compile(r"^VRF:[ \t]+(\S+)[ \t]*$", re.MULTILINE),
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


def peer_scope(key):
    """Only explicit RelayMap selectors. Names never enter a peer command."""
    for prefix in PEER_PREFIXES:
        name = name_of(key, prefix)
        if name:
            return name
    return None


def route_command(platform, key):
    name = name_of(key)
    if not name or platform not in PROFILES:
        raise ValueError("unsupported_routing_scope")
    # Build from the reviewed selection only. Never interpolate observed data.
    if platform == "cisco_xr":
        return "show route vrf " + name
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
    result["row"], result["reason"] = match_vrf(platform, name, selection["rows"])
    return result


def match_vrf(platform, name, rows):
    field = PROFILES[platform]
    matches = [
        (i, row)
        for i, row in enumerate(rows, 1)
        if row[field].casefold() == name.casefold()
    ]
    if not matches:
        return None, "vrf_not_observed"
    if len(matches) != 1:
        return None, "vrf_ambiguous"
    i, row = matches[0]
    if row[field] != name:
        return i, "vrf_spelling_mismatch"
    if platform == "cisco_nxos" and row["state"] != "Up":
        return i, "vrf_state_unconfirmed"
    return i, None


class RouteGate:
    """Only admit selected routes after this session returns its own VRF list."""

    def __init__(self, platform, keys, limits=()):
        from . import route_limits
        from .catalog import COMMANDS, command_for

        self.platform = platform
        keys = tuple(keys)
        validate_scopes(("vrfs", *keys), platform)
        self.requests = {route_command(platform, key): name_of(key) for key in keys}
        self.summaries = {}
        self._dependent = set()
        self._permitted = set()
        self._asked = set()
        self._received = set()
        for rule in limits:
            summary = route_limits.command(platform, rule.summary)
            target = command_for(platform, rule.target)
            if summary in self.summaries or target in self._dependent:
                raise ValueError("duplicate route limits")
            if name_of(rule.target):
                if target not in self.requests:
                    raise ValueError("unreviewed route selection")
                self.requests[summary] = name_of(rule.target)
            self.summaries[summary] = (target, rule)
            self._dependent.add(target)
        self._probe = COMMANDS[platform]["vrfs"] if keys else None
        self._started = False
        self._observed = False
        self._body = None
        self._pending = set()
        self._closed = False

    def observe(self, literal, body):
        if (
            literal in self.summaries
            and literal in self._asked
            and literal not in self._received
            and not self._closed
        ):
            from . import route_limits
            from .catalog import parse

            self._received.add(literal)
            target, rule = self.summaries[literal]
            try:
                rows = parse(self.platform, rule.summary, body)
                status = route_limits.assess(
                    self.platform,
                    rule,
                    {"dataset": rule.summary, "rows": rows, "status": "ok"},
                )
            except (ValueError, TypeError, KeyError, AttributeError):
                return
            if not status["reason"]:
                self._permitted.add(target)
            return
        if (
            self._probe
            and literal == self._probe
            and self._started
            and not self._observed
            and not self._closed
        ):
            self._observed = True
            self._body = body

    def admit(self, literal):
        if self._closed:
            return False
        if self._probe and literal == self._probe:
            if self._started:
                return False
            self._started = True
            return True
        if (
            literal in self._asked
            or literal in self._dependent
            and literal not in self._permitted
        ):
            return False
        if literal not in self.requests:
            return self._consume(literal)
        if self._body is not None:
            from .catalog import parse

            body, self._body = self._body, None
            try:
                rows = parse(self.platform, "vrfs", body)
                allowed = {
                    command
                    for command, name in self.requests.items()
                    if match_vrf(self.platform, name, rows)[1] is None
                }
            except (ValueError, KeyError, TypeError, AttributeError):
                return False
            self._pending = allowed
        if literal not in self._pending:
            return False
        self._pending.remove(literal)
        return self._consume(literal)

    def _consume(self, literal):
        if literal in self.summaries:
            self._asked.add(literal)
        if literal in self._dependent:
            self._permitted.remove(literal)
        return True

    def close(self):
        self._closed = True
        self._body = None
        self._pending.clear()
        self._permitted.clear()
        self._asked.clear()
        self._received.clear()


def withheld(platform, key, previous, limits=()):
    from . import route_limits

    rule = route_limits.relevant(limits, key)
    prerequisite = rule.target if rule else key
    reason = tree_scopes.decision(platform, key, previous) or decision(
        platform, prerequisite, previous
    )
    if reason and reason["reason"]:
        return reason["reason"]
    if rule and key == rule.target:
        return route_limits.decision(platform, key, previous, limits)["reason"]
    return None
