"""Strict RelayMap-local input contracts. Never load commands from an inventory."""

import ipaddress
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from .accounts import DEFAULT, PASSWORD, groups
from .catalog import COMMANDS, DEFAULT_DATASETS, command_for
from .scopes import VIA_PREFIX, name_of, validate_scopes
from .storage import local_folder, local_read

# The auto profile is an explicit request for a common, sourced version probe.
# Adding a profile to the CLI catalog never silently adds it to that decision.
DETECTABLE = ("cisco_ios", "cisco_nxos", "arista_eos", "juniper_junos")
SHARED = ("version", "inventory", "interfaces", "lldp", "vlans", "arp", "mac")
API_PROFILES = {"nxapi": "cisco_nxos", "eapi": "arista_eos"}
DEFAULT_VIA = ("lldp", "cdp")
VIA = (*DEFAULT_VIA, "bgp", "ospf", "eigrp", "route_next_hop", "arp", "ipv6_neighbors")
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
    try:
        return json.loads(read_file(path, limit).decode("utf-8-sig"), object_pairs_hook=_unique,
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

    @property
    def commands(self):
        if self.platform == "auto":
            return {"version": version_command()}
        return {key: command_for(self.platform,key) for key in self.datasets}

    def record(self):
        record = {**asdict(self), "datasets": list(self.datasets)}
        if self.account==DEFAULT and self.auth_method==PASSWORD:
            del record["account"], record["auth_method"]
        if self.via:
            record["via"] = list(self.via)
        else:
            del record["via"]
        return record

    def preview(self):
        result = {**self.record(), "commands": self.commands}
        named = {key: name_of(key) for key in self.datasets if name_of(key)}
        if named:
            result["requires_observed_vrf"] = named
        if not self.seed:
            result["via"] = list(self.via or DEFAULT_VIA)
        if self.disable_paging:
            result["session_setup"] = PAGING[self.platform]
        if self.platform == "auto":
            result["after_identification"] = {
                p: {key: COMMANDS[p][key] for key in self.datasets[1:]} for p in DETECTABLE
            }
        if self.transport in API_PROFILES:
            from .vendor_api import ENDPOINTS
            result["https_post"] = ENDPOINTS[self.transport][0]
        return result


def version_command():
    choices = {COMMANDS[p]["version"] for p in DETECTABLE}
    if len(choices) != 1:
        raise ValueError("version command differs between candidates")
    return next(iter(choices))


def identify(body):
    """Classify a single approved version response. Never guess between matches."""
    from .catalog import parse
    from .identification import supports_version
    matches = []
    errors = set()
    for candidate in DETECTABLE:
        try:
            parse(candidate, "version", body)
        except ValueError as exc:
            errors.add(str(exc))
        else:
            matches.append(candidate)
    if not matches:
        if len(errors) == 1 and errors <= {"empty_output", "invalid_encoding", "pager",
                                           "command_rejected", "unsupported_control", "line_too_long"}:
            raise ValueError(next(iter(errors)))
        raise ValueError("unknown_platform")
    if len(matches) != 1 or not supports_version(matches[0], body):
        raise ValueError("ambiguous_platform")
    return matches[0]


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
                                             "disable_paging", "confirm_platform", "via", "account", "auth_method"}):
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
        if type(confirm) is not bool or (confirm and platform not in DETECTABLE):
            raise ValueError("confirmation requires a known platform")
        options = SHARED if platform == "auto" else COMMANDS[platform]
        datasets = row.get("datasets", list(SHARED if platform == "auto" else DEFAULT_DATASETS[platform]))
        if (not isinstance(datasets, list) or not datasets
                or any(not isinstance(k, str) or k not in options and not name_of(k) for k in datasets)
                or len(set(datasets)) != len(datasets)):
            raise ValueError("invalid dataset selection")
        validate_scopes(datasets,platform)
        if (platform == "auto" or confirm) and datasets[0] != "version":
            raise ValueError("platform identification requires version first")
        port, seed = row.get("port", 22 if transport == "ssh" else 443), row.get("seed", True)
        if type(port) is not int or not 1 <= port <= 65535 or type(seed) is not bool:
            raise ValueError("invalid port or seed")
        via = row.get("via", [])
        if "via" in row and (seed or not isinstance(via, list) or not via or
                             any(not isinstance(v, str) or v not in VIA and not name_of(v,VIA_PREFIX) for v in via)
                             or len(set(via)) != len(via)):
            raise ValueError("choose distinct evidence sources only for a non-seed")
        validate_scopes(via,prefix=VIA_PREFIX)
        devices.append(Device(name,host,platform,tuple(datasets),port,seed,transport,paging,confirm,tuple(via),
                              row.get("account",DEFAULT),row.get("auth_method",PASSWORD)))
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
