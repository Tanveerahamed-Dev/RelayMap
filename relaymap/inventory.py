"""Strict RelayMap-local input contracts. Never load commands from an inventory."""

import ipaddress
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from . import junos_tables, route_limits, routeros_tables, tree_scopes, vedge_tables
from .accounts import DEFAULT, PASSWORD, groups
from .catalog import COMMANDS, DEFAULT_DATASETS, command_for, profile_commands
from .identification import VERSION_PROFILES, boundaries
from .route_limits import Limit
from .scopes import PEER_PREFIXES, VIA_PREFIX, name_of, peer_scope, validate_scopes
from .storage import local_folder, local_read

# The auto profile is an explicit request for a common, sourced version probe.
# Adding a profile to the CLI catalog never silently adds it to that decision.
DETECTABLE = ("cisco_ios", "cisco_nxos", "arista_eos", "juniper_junos")
SHARED = ("version", "inventory", "interfaces", "lldp", "vlans", "arp", "mac")
API_PROFILES = {"nxapi": "cisco_nxos", "eapi": "arista_eos"}
DEFAULT_VIA = ("lldp", "cdp")
VIA = (*DEFAULT_VIA, "bgp", "ospf", "eigrp", "route_next_hop", "arp", "ipv6_neighbors",routeros_tables.VIA)
# Session-only commands require specific operator selection. See docs/sessions.md.
PAGING = {
    "cisco_ios": "terminal length 0",
    "cisco_nxos": "terminal length 0",
    "arista_eos": "terminal length 0",
    "juniper_junos": "set cli screen-length 0",
}


def _unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate JSON key")
    return obj


def read_file(path: Path, limit: int) -> bytes:
    data = local_read(path, limit)
    if data is None:
        raise FileNotFoundError
    if data == "output_limit":
        raise ValueError("file size limit")
    if not isinstance(data, bytes):
        raise TypeError("local reader did not return bytes")
    return data


def read_json(path: Path, limit=1 << 20):
    return decode_json(read_file(path,limit))


def decode_json(data):
    try:
        return json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique,
                          parse_constant=lambda _: None)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("invalid JSON") from None


def validate_host(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("host must be a literal unicast IP")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("host must be a literal unicast IP") from None
    if (address.is_unspecified or address.is_multicast or str(address) == "255.255.255.255"
            or isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped):
        raise ValueError("host must be a literal unicast IP")
    return str(address)


@dataclass(frozen=True)
class Device:
    name: str
    host: str
    platform: str
    datasets: tuple[str, ...]
    port: int = 22
    seed: bool = True
    transport: str = "ssh"
    disable_paging: bool = False
    confirm_platform: bool = False
    via: tuple[str, ...] = ()
    account: str = DEFAULT
    auth_method: str = PASSWORD
    branches: tuple[tuple[str,tuple[str,...]],...] = ()
    route_limits: tuple[Limit, ...] = ()
    require_vlan_layout: bool = False

    @property
    def candidates(self):
        if self.branches:
            return tuple(profile for profile,_ in self.branches)
        if self.confirm_platform and self.platform not in DETECTABLE:
            return VERSION_PROFILES
        return DETECTABLE

    def active_datasets(self,platform):
        """Only a version attempt is active until one reviewed branch matches."""
        if not self.branches or platform=="auto":
            return self.datasets
        for candidate,followups in self.branches:
            if platform==candidate:
                return ("version",*followups)
        raise ValueError("profile outside reviewed branches")

    @property
    def commands(self):
        if self.platform == "auto":
            return {"version": version_command(self.candidates)}
        junos_tables.validate(self.platform, self.datasets)
        return {key: command_for(self.platform,key) for key in self.datasets}

    def record(self):
        record = {**asdict(self), "datasets": list(self.datasets)}
        if not self.require_vlan_layout:
            del record["require_vlan_layout"]
        if self.route_limits:
            record["route_limits"] = route_limits.record(self.route_limits)
        else:
            del record["route_limits"]
        if self.branches:
            record["branches"]={p:list(values) for p,values in self.branches}
        else:
            del record["branches"]
        if self.account==DEFAULT and self.auth_method==PASSWORD:
            del record["account"], record["auth_method"]
        if self.via:
            record["via"] = list(self.via)
        else:
            del record["via"]
        return record

    def preview(self):
        result = {**self.record(), "commands": self.commands}
        if self.route_limits:
            result["requires_route_summary"] = {rule.target:rule.summary for rule in self.route_limits}
        named = {key: name_of(key) for key in self.datasets if name_of(key)}
        for rule in self.route_limits:
            if name_of(rule.target):
                named[rule.summary] = name_of(rule.target)
        if named:
            result["requires_observed_vrf"] = named
        selected = {key: tree_scopes.tag(key) for key in tree_scopes.selections(self.datasets)}
        if selected:
            result["requires_active_vlan"] = selected
        if not self.seed:
            result["via"] = list(self.via or DEFAULT_VIA)
        if self.disable_paging:
            result["session_setup"] = PAGING[self.platform]
        if self.platform == "auto":
            result["after_identification"] = {
                p: {key: COMMANDS[p][key] for key in self.active_datasets(p)[1:]} for p in self.candidates
            }
        if self.transport in API_PROFILES:
            from .vendor_api import ENDPOINTS
            result["https_post"] = ENDPOINTS[self.transport][0]
        return result


def version_command(candidates=DETECTABLE):
    if (not isinstance(candidates,(tuple,list)) or not candidates
            or any(p not in VERSION_PROFILES for p in candidates)
            or len(candidates)!=len(set(candidates))):
        raise ValueError("choose distinct supported version profiles")
    choices = {COMMANDS[p]["version"] for p in candidates}
    if len(choices) != 1:
        raise ValueError("version command differs between candidates")
    return next(iter(choices))


def version_branches(choices):
    """Return the canonical operator-selected matrix of fixed follow-up keys."""
    if not isinstance(choices,dict) or not choices:
        raise ValueError("choose at least one approved profile")
    if version_command(tuple(choices))!=version_command():
        raise ValueError("version command differs between candidates")
    result=[]
    for profile in VERSION_PROFILES:
        if profile not in choices:
            continue
        values=choices[profile]
        if (not isinstance(values,list) or any(not isinstance(k,str) or k=="version"
                or k not in COMMANDS[profile] for k in values) or len(set(values))!=len(values)):
            raise ValueError("each branch needs distinct catalog datasets after version")
        result.append((profile,tuple(values)))
    return tuple(result)


def classify(body,candidates=DETECTABLE):
    """Return only fixed parser outcomes and a single permitted decision."""
    from .catalog import parse
    version_command(candidates)
    matches = []
    errors = set()
    outcomes={}
    for candidate in candidates:
        try:
            parse(candidate, "version", body)
        except ValueError as exc:
            errors.add(str(exc))
            outcomes[candidate]=str(exc)
        else:
            matches.append(candidate)
            outcomes[candidate]="parsed"
    section=boundaries(matches[0],body) if len(matches)==1 else None
    result={"outcomes":outcomes,"matched_profile":None,"error":None,"sections":section}
    if not matches:
        if len(errors) == 1 and errors <= {"empty_output", "invalid_encoding", "pager",
                                           "command_rejected", "unsupported_control", "line_too_long"}:
            result["error"]=next(iter(errors))
        else:
            result["error"]="unknown_platform"
    elif len(matches) != 1 or section["state"]!="consistent":
        result["error"]="ambiguous_platform"
    else:
        result["matched_profile"]=matches[0]
    return result


def identify(body,candidates=DETECTABLE):
    """Classify a single approved version response. Never guess between matches."""
    decision=classify(body,candidates)
    if decision["error"]:
        raise ValueError(decision["error"])
    return decision["matched_profile"]


def _rows(data) -> list[Device]:
    if not isinstance(data, dict) or set(data) != {"devices"}:
        raise ValueError("inventory needs only a devices array")
    items = data["devices"]
    if not isinstance(items, list) or not 1 <= len(items) <= 4096:
        raise ValueError("inventory needs 1 to 4096 devices")
    devices = []
    names, hosts = set(), set()
    for row in items:
        required = {"name", "host", "platform"}
        if (not isinstance(row, dict) or not required <= row.keys()
                or row.keys() - required - {"port", "datasets", "seed", "transport",
                                             "disable_paging", "confirm_platform", "via", "account", "auth_method",
                                             "branches", "route_limits", "require_vlan_layout"}):
            raise ValueError("invalid device fields")
        name, platform = row["name"], row["platform"]
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", name)
                or name.endswith(".") or re.fullmatch(r"(?i:con|prn|aux|nul|com\d|lpt\d)(?:\..*)?", name)):
            raise ValueError("invalid device name")
        host = validate_host(row["host"])
        if name.casefold() in names or host in hosts:
            raise ValueError("duplicate device name or IP address")
        names.add(name.casefold())
        hosts.add(host)
        if not isinstance(platform, str) or platform not in (*COMMANDS, "auto"):
            raise ValueError("unsupported platform")
        transport = row.get("transport", "ssh")
        if (not isinstance(transport, str) or transport not in (*API_PROFILES, "ssh")
                or transport in API_PROFILES and platform != API_PROFILES[transport]):
            raise ValueError("unsupported transport for platform")
        paging = row.get("disable_paging", False)
        confirm = row.get("confirm_platform", False)
        if type(paging) is not bool or (paging and (transport != "ssh" or platform not in PAGING)):
            raise ValueError("paging control requires an explicit supported SSH platform")
        if type(confirm) is not bool or (confirm and platform not in VERSION_PROFILES):
            raise ValueError("confirmation requires a known platform")
        branches=()
        if "branches" in row:
            if platform!="auto" or row.get("datasets",["version"])!=["version"]:
                raise ValueError("use auto and only the initial version dataset with branches")
            branches=version_branches(row["branches"])
        options = SHARED if platform == "auto" else profile_commands(platform)
        defaults=("version",) if branches else SHARED if platform=="auto" else DEFAULT_DATASETS[platform]
        datasets = row.get("datasets", list(defaults))
        if not isinstance(datasets, list) or ("route_limits" in row and not row["route_limits"]):
            raise ValueError("invalid dataset selection or empty route limit policy")
        prepared, bounds = route_limits.prepare(platform, datasets, row.get("route_limits",{}))
        datasets = list(prepared)
        if (not isinstance(datasets, list) or not datasets
                or any(not isinstance(k, str) or k not in options and not name_of(k)
                       and not tree_scopes.tag(k) and not route_limits.special(platform,k) for k in datasets)
                or len(set(datasets)) != len(datasets)):
            raise ValueError("invalid dataset selection")
        junos_tables.validate(platform,datasets)
        validate_scopes(datasets,platform)
        tree_scopes.validate(datasets,platform)
        strict=row.get("require_vlan_layout", False)
        if type(strict) is not bool or strict and not tree_scopes.layout_applies(platform,datasets):
            raise ValueError("strict VLAN layout checks need a supported VLAN or Nexus switchport selection")
        if (platform == "auto" or confirm) and datasets[0] != "version":
            raise ValueError("platform identification requires version first")
        port, seed = row.get("port", 22 if transport == "ssh" else 443), row.get("seed", True)
        if type(port) is not int or not 1 <= port <= 65535 or type(seed) is not bool:
            raise ValueError("invalid port or seed")
        via = row.get("via", [])
        if "via" in row and (seed or not isinstance(via, list) or not via or
                             any(not isinstance(v, str) or v not in VIA and not name_of(v,VIA_PREFIX)
                                 and not vedge_tables.via(v) and not peer_scope(v) for v in via)
                             or len(set(via)) != len(via)):
            raise ValueError("choose distinct evidence sources only for a non-seed")
        validate_scopes(via,prefix=VIA_PREFIX)
        for prefix in PEER_PREFIXES:
            validate_scopes(via, prefix=prefix)
        if sum(vedge_tables.via(k) is not None for k in via)>32:
            raise ValueError("choose at most 32 vEdge VPN selectors")
        devices.append(Device(name,host,platform,tuple(datasets),port,seed,transport,paging,confirm,tuple(via),
                              row.get("account",DEFAULT),row.get("auth_method",PASSWORD),branches,bounds,strict))
    groups(devices)
    return devices


def draft_device(record) -> Device:
    """Validate one draft. Enforce the inventory-level seed rule before save and execution."""
    return _rows({"devices": [record]})[0]


def inventory(data) -> list[Device]:
    devices = _rows(data)
    if not any(device.seed for device in devices):
        raise ValueError("at least one seed is required")
    return devices


def checked_subdir(root: Path, name: str):
    return local_folder(root / name)
