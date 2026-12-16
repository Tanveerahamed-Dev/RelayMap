"""Check two literal LLDP *detail* port IDs in one saved Cisco reply.

This is a row binding, not device identity, physical attachment, reciprocal
reachability or a summary join. The caller supplies the verified profile,
response and native rows of one direct lldp dataset. The Name, description,
chassis and address values are checked here but never returned.

Basis: shipped demo and switching examples, NTC e60dae39 IOS/NX detail
columns in source-index, and the following Cisco field references:
* https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/lyr2-fwd/cdp-lldp-mac-udld/cdp-lldp-mac-udld-configuration-guide/c-configure-lldp.html
  Port ID and Port Description are distinct TLVs.
* https://www.cisco.com/c/en/us/support/docs/security/identity-services-engine/200292-Configure-Device-Sensor-for-ISE-Profilin.pdf#page=14
  IOS Local Intf field. The phone/service-instance extensions are not supported.
* https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/lldp-commands/
  show lldp neighbors detail. More complex advertisements and cross-chassis
  identity variants are not assumed equivalent to the fictional examples.
"""

from hashlib import sha256
from ipaddress import IPv4Address
import re

from .nxos_route_audit import _ROW_LIMIT, _Unsupported, _lines


_IOS = "cisco_ios"
_NX = "cisco_nxos"
# Exact four-line capability legend and heading in the NX detail layout,
# joined with LF after removing right padding.
_NX_HEADING = "9274ad59e81b4347cb0cf5dc201f98f867038d285ec6b758dfcb949165bce2e9"
_IOS_EMPTY = dict.fromkeys((
    "mac_address", "serial", "manufacturer", "hw_revision", "fw_revision", "sw_revision",
    "platform", "power_pair", "power_class", "power_device_type", "power_priority",
    "power_source", "power_requested",
), "")
_PART = r"(?:0|[1-9][0-9]{0,2})"
_GI = rf"Gi{_PART}(?:/{_PART}){{1,2}}"
_ETH = r"Eth[1-9][0-9]{0,2}/[1-9][0-9]{0,2}"
_LOCAL = {_IOS: re.compile(_GI), _NX: re.compile(_ETH)}
_REMOTE = re.compile(rf"{_GI}|{_ETH}|Ethernet[1-9][0-9]{{0,2}}/[1-9][0-9]{{0,2}}")
# Other observed remote tokens in the mixed lab tables. Never selected.
_CONTEXT = {
    _IOS: re.compile(r"gi[1-9][0-9]{0,2}"),
    _NX: re.compile(rf"Ethernet[1-9][0-9]{{0,2}}|ge-{_PART}/{_PART}/{_PART}"),
}
_CHASSIS = re.compile(r"(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}")
_DESCRIPTION = re.compile(r"[A-Za-z0-9_./-]{1,64}")
_DNS_PART = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_NX_VERSION = re.compile(r"Cisco Nexus Operating System \(NX-OS\) Software [0-9]\.[0-9]\([0-9]\)(?:[IU][0-9]\([0-9]\))?")
_NX_NOTICE = re.compile(r"Copyright \(c\) 2002-(?:2014|2016|2018|2021), Cisco Systems, Inc\. All rights reserved\.")
_ADDRESS = re.compile(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}")
_TIMER = re.compile(r"Time remaining: ([1-9][0-9]{0,4}) seconds")
_VLAN = re.compile(r"Vlan ID: ([1-9][0-9]{0,3})")
_TOTAL = re.compile(r"Total entries displayed: (0|[1-9][0-9]{0,4})")
_LIMIT = 16384
_MISSING = object()


class _Hold(Exception):
    def __init__(self, reason, line=None):
        self.reason, self.line = reason, line


def _field(item, prefix, reason, pattern=None):
    number, text = item
    value = text.removeprefix(prefix)
    if text == value:
        if text.lstrip().startswith(("Local Intf:", "Local Port id:")):
            raise _Hold("unexpected_local_port", number)
        if text.lstrip().startswith("Port id:"):
            raise _Hold("unexpected_remote_port", number)
    if not value or text == value or (pattern and not pattern.fullmatch(value)):
        raise _Hold(reason, number)
    return number, value


def _next(lines):
    return next(lines, (None, ""))


def _detail(profile, lines, first):
    ios = profile == _IOS
    if ios:
        if first[1] != "-" * 48:
            raise _Hold("unsupported_entry_separator", first[0])
        local_line, local = _field(_next(lines), "Local Intf: ", "unsupported_local_port", _LOCAL[profile])
        first = _next(lines)
    chassis_line, chassis = _field(first, "Chassis id: ", "unsupported_chassis", _CHASSIS)
    if int(chassis[:2], 16) & 1 or chassis == "0000.0000.0000":
        raise _Hold("unsupported_chassis", chassis_line)
    remote_line, remote = _field(_next(lines), "Port id: ", "unsupported_remote_port")
    if not _REMOTE.fullmatch(remote) and not _CONTEXT[profile].fullmatch(remote):
        raise _Hold("unsupported_remote_port", remote_line)
    if not ios:
        local_line, local = _field(_next(lines), "Local Port id: ", "unsupported_local_port", _LOCAL[profile])
    _, description = _field(_next(lines), "Port Description: ", "unsupported_port_description", _DESCRIPTION)
    name_line, name = _field(_next(lines), "System Name: ", "unsupported_system_name")
    if len(name) > 253 or not all(_DNS_PART.fullmatch(x) for x in name.split(".")):
        raise _Hold("unsupported_system_name", name_line)

    # Only the complete reviewed Nexus software banner is admitted.
    position, text = _next(lines)
    software = ""
    if not ios and text.startswith("System Description:"):
        _, software = _field((position, text), "System Description: ", "unsupported_description", _NX_VERSION)
        position, text = _next(lines)
        if text != "TAC support: http://www.cisco.com/tac":
            raise _Hold("unsupported_description", position)
        position, text = _next(lines)
        if not _NX_NOTICE.fullmatch(text):
            raise _Hold("unsupported_description", position)
        position, text = _next(lines)
    timer = _TIMER.fullmatch(text)
    if not timer or int(timer[1]) > 65535:
        raise _Hold("unsupported_timer", position)
    capabilities = "B,R" if ios else "B, R"
    for label in ("System Capabilities: ", "Enabled Capabilities: "):
        position, text = _next(lines)
        if text != label + capabilities:
            raise _Hold("unsupported_capabilities", position)
    if ios:
        position, text = _next(lines)
        if text != "Management Addresses:":
            raise _Hold("unsupported_management", position)
    prefix = "    IP: " if ios else "Management Address: "
    address_line, address = _field(_next(lines), prefix, "unsupported_management", _ADDRESS)
    try:
        ip = IPv4Address(address)
    except ValueError:
        raise _Hold("unsupported_management", address_line) from None
    if ip.packed[0] == 0 or ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        raise _Hold("unsupported_management", address_line)
    position, text = _next(lines)
    if software and text == "Management Address IPV6: not advertised":
        position, text = _next(lines)
    vlan = _VLAN.fullmatch(text)
    if vlan and int(vlan[1]) <= 4094:
        vlan_id = vlan[1]
    elif software and text == "Vlan ID: not advertised":
        vlan_id = ""
    else:
        raise _Hold("unsupported_vlan", position)

    native = {
        "local_interface": local, "chassis_id": chassis, "neighbor_name": name, "neighbor_description": software,
        "mgmt_address": address, "vlan_id": vlan_id, "capabilities": capabilities,
        # The IOS reader uses neighbor_interface for Port Description.
        # The Nexus reader uses it for Port id. Never use a description
        # to fill, correct or canonicalize the remote port ID.
        "neighbor_interface": description if ios else remote,
    }
    if ios:
        native.update(_IOS_EMPTY, neighbor_port_id=remote)
    witness = {
        "local_line": local_line, "remote_line": remote_line, "chassis_line": chassis_line,
        "name_line": name_line, "address_line": address_line, "local_port": local, "remote_port": remote,
    }
    return native, witness


def _records(profile, body, result):
    lines = _lines(body)
    if profile == _NX:
        header = [_next(lines) for _ in range(4)]
        if sha256("\n".join(line for _, line in header).encode("ascii")).hexdigest() != _NX_HEADING:
            raise _Hold("unsupported_header", header[0][0])
    for item in lines:
        footer = _TOTAL.fullmatch(item[1])
        if footer:
            result.update(declared_entries=int(footer[1]), total_line=item[0])
            extra, _ = _next(lines)
            if extra:
                raise _Hold("unexpected_trailer", extra)
            return
        yield _detail(profile, lines, item)
    raise _Hold("missing_total")


def _selection(profile, row_number, local_port, remote_port):
    if type(profile) is not str or profile not in _LOCAL:
        return "unsupported_profile"
    if (type(row_number) is not int or not 1 <= row_number <= _LIMIT
            or type(local_port) is not str or not _LOCAL[profile].fullmatch(local_port)
            or type(remote_port) is not str or not _REMOTE.fullmatch(remote_port)):
        return "unsupported_selection"
    return None


def audit_lldp_ports(profile, body, rows, *, row_number, local_port, remote_port) -> dict:
    """Reconcile the complete detail display. Publish only a selected pair.

    Multiple observations for one local port, the same remote endpoint on
    more than one local, or inconsistent name/address/chassis associations
    are outside this receipt. Parallel links may share one complete identity
    and distinct remote IDs. No network-wide uniqueness claim is made.
    """
    result = {
        "status": "unqualified", "reason": None, "reason_line": None, "raw_count": None,
        "parsed_count": None, "declared_entries": None, "total_line": None, "witness": None,
    }
    if isinstance(rows, (str, bytes, dict)):
        return {**result, "reason": "invalid_rows"}
    try:
        native = iter(rows)
    except TypeError:
        return {**result, "reason": "invalid_rows"}

    raw = parsed = 0
    issue = selected = changed = duplicate = None
    locals_seen, remotes_seen = set(), set()
    identities = ({}, {}, {})
    try:
        reason = _selection(profile, row_number, local_port, remote_port)
        if reason:
            raise _Hold(reason)
        for projection, record in _records(profile, body, result):
            raw += 1
            if raw > _LIMIT:
                raise _Hold("entry_limit", record["chassis_line"])
            row = next(native, _MISSING)
            if row is not _MISSING:
                parsed += 1
                if changed is None and (type(row) is not dict or row != projection):
                    changed = record["chassis_line"]
            identity = (projection["chassis_id"].lower(), projection["neighbor_name"], projection["mgmt_address"])
            endpoint = (identity[0], record["remote_port"])
            if not duplicate:
                if record["local_port"] in locals_seen:
                    duplicate = _Hold("duplicate_local_port", record["local_line"])
                elif endpoint in remotes_seen:
                    duplicate = _Hold("duplicate_remote_port", record["remote_line"])
                else:
                    for seen, token in zip(identities, identity):
                        if seen.setdefault(token.lower(), identity) != identity:
                            duplicate = _Hold("ambiguous_identity", record["chassis_line"])
                            break
            locals_seen.add(record["local_port"])
            remotes_seen.add(endpoint)
            if raw == row_number:
                selected = {"row_number": raw, **record}
    except _Unsupported as error:
        issue = _Hold(str(error))
    except _Hold as error:
        issue = error
    # Preserve an unreadable later native page even on an early hold.
    for _ in native:
        parsed += 1
        if parsed > _ROW_LIMIT:
            return {**result, "reason": "row_limit"}
    result["parsed_count"] = parsed
    if issue:
        return {**result, "reason": issue.reason, "reason_line": issue.line}
    result["raw_count"] = raw
    if parsed != raw:
        return {**result, "status": "mismatch", "reason": "row_count_mismatch"}
    if changed:
        return {**result, "status": "mismatch", "reason": "row_mismatch", "reason_line": changed}
    if result["declared_entries"] != raw:
        return {**result, "reason": "entry_count_mismatch", "reason_line": result["total_line"]}
    if duplicate:
        return {**result, "reason": duplicate.reason, "reason_line": duplicate.line}
    if not selected:
        return {**result, "reason": "no_captured_match" if raw else "no_data_rows"}
    if (selected["local_port"], selected["remote_port"]) != (local_port, remote_port):
        return {**result, "reason": "port_pair_mismatch", "reason_line": selected["local_line"]}
    return {**result, "status": "qualified", "witness": selected}
