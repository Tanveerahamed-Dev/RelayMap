"""Fixed CLI profiles. See docs/catalog.md for command and parser sources."""

import io
import ipaddress
import re
from collections import Counter
from functools import lru_cache
from importlib.resources import files

import textfsm

from . import eos_inventory, ios_health, junos_tables, route_limits, tree_scopes
from .profiles import DEFAULTS, EXTENDED, parse_table, resources
from .scopes import name_of, route_command, validate_table

# Only literal operational commands. Never interpolate device or inventory data.
_CISCO = {
    "version": "show version",
    "inventory": "show inventory",
    "interfaces": "show ip interface brief",
    "lldp": "show lldp neighbors detail",
    "cdp": "show cdp neighbors detail",
    "vlans": "show vlan brief",
    "arp": "show ip arp",
    "mac": "show mac address-table",
    "routes": "show ip route",
}
CATALOG: dict[str, dict[str, str]] = {
    "cisco_ios": {**_CISCO, "ports": "show interfaces status"},
    "cisco_nxos": {**_CISCO, "ports": "show interface status"},
    "arista_eos": {
        "version": "show version",
        "hostname": "show hostname",
        "inventory": "show inventory",
        "interfaces": "show ip interface brief",
        "lldp": "show lldp neighbors detail",
        "vlans": "show vlan",
        "arp": "show ip arp",
        "mac": "show mac address-table",
        "routes": "show ip route",
        "ports": "show interfaces status",
    },
    "juniper_junos": {
        "version": "show version",
        "inventory": "show chassis hardware",
        "interfaces": "show interfaces",
        "lldp": "show lldp neighbors",
        "vlans": "show vlans",
        "arp": "show arp no-resolve",
        "mac": "show ethernet-switching table",
        "route_summary": "show route summary",
    },
}

# CATALOG is the original four-profile default selection. Extra tables never
# silently expand the plan for an existing inventory.
COMMANDS = {name: {**CATALOG.get(name, {}), **extra} for name, extra in EXTENDED.items()}
DEFAULT_DATASETS = {**{name: tuple(commands) for name, commands in CATALOG.items()}, **DEFAULTS}


NATIVE = {
    junos_tables.PROFILE: junos_tables.COMMANDS,
    ios_health.PROFILE: ios_health.COMMANDS,
}


def profile_commands(platform):
    """Fixed choices for an explicitly selected device, including local readers."""
    return {**COMMANDS[platform], **NATIVE.get(platform, {})}


def command_for(platform, key):
    """Fixed catalog or a reviewed routing, count or spanning-tree selection."""
    if route_limits.special(platform,key):
        return route_limits.command(platform,key)
    if tree_scopes.tag(key):
        return tree_scopes.command(platform,key)
    if name_of(key):
        return route_command(platform, key)
    if key in NATIVE.get(platform, {}):
        return NATIVE[platform][key]
    return COMMANDS[platform][key]

# NTC filenames do not always match the CLI spelling. Bind directly to packaged
# resources, bypassing prefix matching, cwd searches and environment overrides.
_TEMPLATE = {
    ("cisco_ios", "mac"): "show_mac-address-table",
    ("cisco_ios", "vlans"): "show_vlan",
    ("cisco_nxos", "vlans"): "show_vlan",
}


def template_files(platform, dataset):
    if platform == ios_health.PROFILE and dataset in ios_health.COMMANDS:
        return ()
    if platform==junos_tables.PROFILE and dataset in junos_tables.COMMANDS:
        return template_files(platform,"version") if dataset==junos_tables.VERSIONS else ()
    if route_limits.special(platform,dataset):
        route_limits.command(platform,dataset)
        return template_files(platform,route_limits.SUMMARY) if platform==route_limits.IOS else ()
    if tree_scopes.tag(dataset):
        tree_scopes.command(platform,dataset)
        return template_files("cisco_ios", "stp")
    if name_of(dataset):
        route_command(platform, dataset)
        dataset = "routes"
    if dataset in EXTENDED[platform]:
        return resources(platform, dataset)
    stem = _TEMPLATE.get((platform, dataset), CATALOG[platform][dataset].replace(" ", "_"))
    return (f"{platform}_{stem}.textfsm",)


def all_templates():
    return sorted({name for platform, entries in COMMANDS.items()
                   for key in entries for name in template_files(platform, key)})


_REQUIRED = {
    "version": ("hostname", "version"),
    "hostname": ("hostname", "fqdn"),
    "inventory": ("name", "descr"),
    "interfaces": ("interface", "ip_address", "status", "proto"),
    "ports": ("port", "status"),
    "cdp": ("local_interface", "neighbor_interface"),
    "lldp": ("chassis_id",),
    "vlans": ("vlan_id", "vlan_name", "status"),
    "arp": ("ip_address", "mac_address"),
    "mac": ("vlan_id", "type"),
    "routes": ("network", "prefix_length", "protocol"),
    "route_summary": ("table_name", "route_src", "routes", "active_routes"),
}
_PLATFORM_REQUIRED = {
    ("cisco_nxos", "version"): ("hostname", "os"),
    ("arista_eos", "version"): ("model", "image"),
    ("arista_eos", "interfaces"): ("interface", "ip_address", "status", "protocol"),
    ("arista_eos", "inventory"): (),
    ("arista_eos", "lldp"): ("local_interface", "neighbor_interface", "neighbor_name", "chassis_id"),
    ("juniper_junos", "version"): ("hostname", "model", "junos_version"),
    ("juniper_junos", "inventory"): (),
    ("juniper_junos", "interfaces"): ("interface", "link_status"),
    ("juniper_junos", "vlans"): ("routing_instance", "vlan_name", "tag"),
    ("juniper_junos", "mac"): ("mac_address", "logical_interface"),
}
_REJECTION = re.compile(
    r"^[ \t]*(?:%|(?:error|invalid (?:command|input)|incomplete command|ambiguous command|"
    r"authorization failed|command authorization failed|permission denied|access denied|"
    r"unknown command|syntax error|"
    r"(?:cdp|lldp) is not enabled)\b)", re.IGNORECASE | re.MULTILINE
)
_MAC = re.compile(r"[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}")
_COLON_MAC = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")


@lru_cache(maxsize=64)
def _template(platform: str, dataset: str) -> str:
    resource = files("ntc_templates").joinpath("templates", template_files(platform, dataset)[0])
    return resource.read_text(encoding="utf-8")


def _verify_shape(platform, dataset, text, rows):
    """Catch permissive template matches and some silently dropped records."""
    ios, eos, junos = platform == "cisco_ios", platform == "arista_eos", platform == "juniper_junos"
    if not rows:
        raise ValueError("unrecognized_output")
    required = _PLATFORM_REQUIRED.get((platform, dataset), _REQUIRED[dataset])
    if any(not row.get(key) for row in rows for key in required):
        raise ValueError("incomplete_output")

    def check_count(pattern, expected=None):
        if expected is None:
            expected = len(rows)
        if sum(1 for _ in re.finditer(pattern, text, re.MULTILINE | re.IGNORECASE)) != expected:
            raise ValueError("ambiguous_output")

    def check_total(pattern):
        totals = re.findall(pattern, text, re.MULTILINE | re.IGNORECASE)
        if totals and totals != [str(len(rows))]:
            raise ValueError("incomplete_output")

    if dataset in ("version", "hostname"):
        if len(rows) != 1:
            raise ValueError("ambiguous_output")
        if dataset == "hostname" or junos:
            check_count(r"^Hostname:", 1)
            check_count(r"^Model:" if junos else r"^FQDN:", 1)
            return
        if eos:
            check_count(r"^Arista\s+", 1)
            check_count(r"^Software image version:", 1)
            return
        if ios:
            check_count(r"^Cisco IOS Software\b", 1)
            check_count(r"^[ \t]*\S+ uptime is ", 1)
            check_count(r"^[ \t]*(?:NXOS|system):\s+version\b", 0)
        else:
            check_count(r"^[ \t]*Device name:", 1)
            check_count(r"^[ \t]*(?:NXOS|system):\s+version\b", 1)
            check_count(r"^Cisco IOS (?:XE )?Software\b", 0)
        check_count(r"^(?:Device ID|Chassis id):", 0)
    elif dataset == "inventory":
        if junos:
            check_count(r"^Hardware inventory:", 1)
            if not rows[0]["chassis_description"]:
                raise ValueError("incomplete_output")
            return
        if eos:
            check_count(r"^System information", 1)
            if not rows[0]["pid"] or not rows[0]["sn"]:
                raise ValueError("incomplete_output")
            return
        check_count(r"^NAME:")
        check_count(r"^PID:")
        check_count(r"\bSN:")
    elif dataset == "interfaces":
        if junos:
            check_count(r"^[ \t]*(?:Physical interface:|Logical interface )")
        elif eos:
            check_count(r"^Interface\s+IP Address\s+Status\s+Protocol\s+MTU", 1)
        elif ios:
            check_count(r"^Interface\s+IP-Address\s+OK\?\s+Method\s+Status\s+Protocol", 1)
            check_count(r"^(?!Interface\s|Load\s+for\s|Time\s+source\s+is\s)\S")
        else:
            if not re.search(r"^Interface\s+IP Address\s+Interface Status", text, re.MULTILINE):
                raise ValueError("unrecognized_output")
            if re.search(r"^\S+\s+unnumbered\s", text, re.MULTILINE):
                raise ValueError("incomplete_output")
    elif dataset == "ports":
        if not re.search(r"^Port\s+Name\s+Status\s+Vlan\s+Duplex\s+Speed\s+Type", text, re.MULTILINE | re.IGNORECASE):
            raise ValueError("unrecognized_output")
    elif dataset in ("cdp", "lldp"):
        if junos:
            check_count(r"^Local\s+Interface\s+Parent\s+Interface\s+Chassis\s+Id\s+Port\s+info\s+System\s+Name", 1)
            if any(len(line.split()) != 5 for line in text.splitlines()
                   if line.strip() and not line.startswith("Local ")):
                raise ValueError("ambiguous_output")
            return
        if eos:
            check_count(r"^[ \t]+Chassis ID\s+:")
            observed = Counter(row["local_interface"] for row in rows)
            declared = Counter()
            for port, n in re.findall(r"^Interface (\S+) detected (\d+) LLDP neighbors:", text, re.MULTILINE):
                declared[port] += int(n)
            if declared != observed:
                raise ValueError("incomplete_output")
            return
        check_count(r"^Device ID:" if dataset == "cdp" else r"^Chassis id:")
        check_total(r"^Total entries displayed:\s*(\d+)")
    elif dataset == "vlans":
        if junos:
            check_count(r"^Routing instance\s+VLAN name\s+Tag\s+Interfaces", 1)
            return
        check_count(r"^VLAN\s+Name\s+Status\s+Ports", 1)
        # The full-form upstream examples continue with a separate VLAN type table.
        summary = re.split(r"^VLAN\s+Type\b", text, maxsplit=1, flags=re.MULTILINE)[0]
        if len(re.findall(r"^\d+\s", summary, re.MULTILINE)) != len(rows):
            raise ValueError("incomplete_output")
    elif dataset == "arp":
        if junos:
            check_count(r"^MAC Address\s+Address\s+Interface\s+Flags", 1)
            check_total(r"^Total entries:\s*(\d+)")
        elif eos:
            if not re.search(r"^Address\s+Age\s+\(.*?\)\s+Hardware Addr\s+Interface", text, re.MULTILINE):
                raise ValueError("unrecognized_output")
        else:
            check_count(r"^Protocol\s+Address\s+Age" if ios else r"^Address\s+Age\s+MAC Address", 1)
            if not ios:
                check_total(r"^Total number of entries:\s*(\d+)")
    elif dataset == "mac" and ios:
        check_total(r"^Total Mac Addresses for this criterion:\s*(\d+)")
    elif dataset == "mac" and platform == "cisco_nxos":
        check_count(r"^[ \t]*VLAN\s+MAC Address\s+Type\s+age\s+Secure\s+NTFY\s+Ports", 1)
        check_count(r"\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b")
    elif dataset == "mac" and junos:
        check_count(r"^Ethernet switching table\s*:", 1)
        check_count(_COLON_MAC.pattern)
        check_total(r"^Ethernet switching table\s*:\s*(\d+)\s+entries")
    elif dataset == "route_summary":
        check_count(r"^Router ID:", 1)
    elif dataset == "routes":
        if eos:
            check_count(r" via | is directly connected", sum(len(r["next_hop"]) for r in rows))
        elif ios:
            check_count(r" via | is directly connected| is a summary|\[\d+/\d+\],")
        else:
            check_count(r"^[ \t]*\**via ")


def _verify_values(platform, dataset, rows):
    ios, eos, junos = platform == "cisco_ios", platform == "arista_eos", platform == "juniper_junos"
    for row in rows:
        if dataset == "mac":
            mac = row["destination_address" if ios else "mac_address"]
            if not (_COLON_MAC if junos else _MAC).fullmatch(mac):
                raise ValueError
        elif dataset == "interfaces" and junos:
            if row["local"]:
                ipaddress.ip_address(row["local"])
        elif dataset in ("interfaces", "arp"):
            if dataset == "arp":
                mac = row["mac_address"]
                if not (_COLON_MAC if junos else _MAC).fullmatch(mac) and mac.lower() != "incomplete":
                    raise ValueError
            if dataset == "arp" or row["ip_address"] not in {"unassigned", "forward-enabled"}:
                if eos and dataset == "interfaces":
                    ipaddress.IPv4Interface(row["ip_address"])
                else:
                    ipaddress.IPv4Address(row["ip_address"])
        elif dataset == "routes":
            ipaddress.IPv4Network((row["network"], int(row["prefix_length"])))
            if eos:
                for hop in row["next_hop"]:
                    if hop != "connected":
                        ipaddress.IPv4Address(hop)
            elif row["nexthop_ip"]:
                ipaddress.IPv4Address(row["nexthop_ip"])
        elif dataset in ("cdp", "lldp"):
            address = row.get("mgmt_address")
            if address and not (eos and _MAC.fullmatch(address)):
                ipaddress.ip_address(address)
            if dataset == "cdp" and not row["neighbor_name" if ios else "chassis_id"]:
                raise ValueError
            if dataset == "lldp" and not row["neighbor_port_id" if ios else "neighbor_interface"]:
                raise ValueError


PAGER = re.compile(rb"(?:--[ \t]{0,8}more[ \t]{0,8}--|---\(more\)---)", re.IGNORECASE)


def parse(platform: str, dataset: str, body: bytes) -> list[dict[str, object]]:
    """Return reviewed parser columns. Errors are log-safe fixed codes."""
    if not isinstance(platform, str) or platform not in COMMANDS:
        raise ValueError("unsupported_platform")
    if tree_scopes.tag(dataset):
        tree_scopes.command(platform, dataset)
        # A deliberately narrow common column layout. It must also pass
        # the platform-specific protocol and independent section checks.
        return tree_scopes.validate_response(platform, dataset, body, parse("cisco_ios", "stp", body))
    guarded = route_limits.special(platform,dataset)
    if guarded:
        route_limits.command(platform,dataset)
        if platform == route_limits.IOS:
            return parse(platform, route_limits.SUMMARY, body)
    xr_named = None
    if name_of(dataset):
        route_command(platform, dataset)
        if platform != "cisco_xr":
            return validate_table(platform, dataset, body, parse(platform, "routes", body))
        xr_named, dataset = dataset, "routes"
    if not isinstance(dataset, str) or (not guarded and dataset not in NATIVE.get(platform, {}) and dataset not in COMMANDS[platform]):
        raise ValueError("unsupported_dataset")
    if not isinstance(body, bytes) or not body.strip():
        raise ValueError("empty_output")
    try:
        text = body.decode("utf-8").replace("\r\r\n", "\n").replace("\r\n", "\n")
    except UnicodeError:
        raise ValueError("invalid_encoding") from None
    if PAGER.search(body):
        raise ValueError("pager")
    if ((platform, dataset) == ("cisco_ios", "poe")
            and text.strip() == "%No inline power card on switch"):
        raise ValueError("feature_unavailable")
    diagnostic = text
    # Exact counter labels in the upstream transcripts, not CLI rejection lines.
    if (platform, dataset) == ("cisco_xr", "bgp_neighbors"):
        diagnostic = re.sub(r"^ +Error Code: [^\n]+$", "", text, flags=re.MULTILINE)
    elif (platform, dataset) == ("aruba_aoscx", "interfaces"):
        diagnostic = re.sub(r"^ +Error-control: (?:on|off) *$", "", text, flags=re.MULTILINE)
    elif (platform, dataset) == ("huawei_vrp", "interfaces"):
        diagnostic = re.sub(r"^ +Error: \d+ *$", "", text, flags=re.MULTILINE)
    elif (platform,dataset)==("alcatel_aos","interfaces"):
        diagnostic = re.sub(r"^[ \t]+Error Frames[ \t]*:[ \t]*\d+(?:,[ \t]+Collisions[ \t]*:[ \t]*\d+,)?[ \t]*$",
                            "",text,flags=re.MULTILINE)
    if _REJECTION.search(diagnostic):
        raise ValueError("command_rejected")
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", text):
        raise ValueError("unsupported_control")
    if any(len(line) > 4096 for line in text.splitlines()):
        raise ValueError("line_too_long")
    if dataset in NATIVE.get(platform, {}):
        if platform == ios_health.PROFILE:
            return ios_health.parse(dataset, text)
        return junos_tables.parse(dataset,text)
    if guarded:
        return route_limits.native(platform,dataset,text)
    if dataset in EXTENDED[platform]:
        rows = parse_table(platform, dataset, text)
        if xr_named:
            return validate_table(platform, xr_named, body, rows)
        if platform == "cisco_xr" and dataset == "routes" and any(row["vrf"] for row in rows):
            raise ValueError("routing_scope_mismatch")
        return rows

    ceos = (platform, dataset) == ("arista_eos", "inventory") and "cEOSLab" in text
    if ceos:
        # Right padding on the title can prevent the template entering Chassis.
        text = "\n".join(line.rstrip(" ") for line in text.split("\n"))
    try:
        # A TextFSM instance retains parser state. Never share one across inputs.
        parser = textfsm.TextFSM(io.StringIO(_template(platform, dataset)))
        rows = None
        if (platform, dataset) == ("juniper_junos", "inventory"):
            from .junos_inventory import virtual_srx
            rows = virtual_srx(text, parser.header)
        if rows is None:
            result = parser.ParseTextToDicts(text.strip("\n"))
            rows = [{key.lower(): value for key, value in row.items()} for row in result]
    except (OSError, ImportError, textfsm.TextFSMTemplateError):
        raise ValueError("template_unavailable") from None
    except textfsm.TextFSMError:
        raise ValueError("unrecognized_output") from None
    if (platform, dataset) == ("arista_eos", "inventory"):
        rows = eos_inventory.inventory_rows(text, rows)
    _verify_shape(platform, dataset, text, rows)
    try:
        _verify_values(platform, dataset, rows)
    except ValueError:
        raise ValueError("invalid_value") from None
    return rows
