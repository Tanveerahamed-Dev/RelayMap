"""Operator-selected STP VLANs. See docs/vlan-queries.md for source and limits.

stp.N is a RelayMap selection. Only canonical operator IDs reach a device
command. Received text can veto a request, never add or change its argument.
"""

import re

from .switch_tables import tree_headers, vlan_number

PREFIX = "stp."
PROFILES = {"cisco_ios": 4094, "cisco_nxos": 3967}
MAX_SELECTIONS = 32


def tag(key):
    if not isinstance(key, str) or not key.startswith(PREFIX):
        return None
    value = key[len(PREFIX) :]
    if not vlan_number(value) or value.startswith("0"):
        raise ValueError("invalid_vlan_selection")
    return value


def command(platform, key):
    number = tag(key)
    if not number or platform not in PROFILES or int(number) > PROFILES[platform]:
        raise ValueError("unsupported_vlan_selection")
    # Cisco IOS XE 17.9 and Nexus 9000 Rapid PVST+ configuration guides.
    return "show spanning-tree vlan " + number


def selections(keys):
    return tuple(key for key in keys if tag(key))


def layout_applies(platform, keys):
    """Native tables that get additional checks in a per-VLAN collection."""
    return platform in PROFILES and (
        "vlans" in keys or platform == "cisco_nxos" and "switchports" in keys
    )


def validate(keys, platform):
    chosen = selections(keys)
    if not chosen:
        return
    if len(chosen) > MAX_SELECTIONS or len(set(chosen)) != len(chosen):
        raise ValueError("select up to 32 distinct STP VLAN IDs")
    if "stp" in keys:
        raise ValueError("choose either the whole STP table or individual VLANs")
    if "vlans" not in keys[: keys.index(chosen[0])]:
        raise ValueError("per-VLAN spanning tree requires vlans first")
    for key in chosen:
        command(platform, key)


def _matches(rows, number):
    return [
        (i, row)
        for i, row in enumerate(rows, 1)
        if vlan_number(row["vlan_id"]) and int(row["vlan_id"]) == int(number)
    ]


def validate_list(body, rows):
    """Verify the observed VLAN name/status boundaries before using the list."""
    text = body.decode("utf-8").replace("\r\r\n", "\n").replace("\r\n", "\n")
    summary = re.split(r"^VLAN\s+Type\b", text, maxsplit=1, flags=re.MULTILINE)[0]
    titles = re.findall(r"^VLAN[ ]+Name[ ]+Status[ ]+Ports[ ]*$", summary, re.MULTILINE)
    primary = re.findall(r"^[ \t]*[0-9][^\n]*", summary, re.MULTILINE)
    if len(titles) != 1 or not rows or len(primary) != len(rows):
        raise ValueError("unconfirmed_vlan_layout")
    heading = titles[0]
    start = heading.index("Name")
    state = heading.index("Status")
    ports = heading.index("Ports")
    for line, row in zip(primary, rows, strict=True):
        if (
            "\t" in line[:ports]
            or not line.startswith(row["vlan_id"] + " ")
            or not vlan_number(row["vlan_id"])
            or line[:start].strip() != row["vlan_id"]
            or line[start:state].strip() != row["vlan_name"]
            or line[state:ports].strip() != row["status"]
            or not line[state:].startswith(row["status"])
        ):
            raise ValueError("unconfirmed_vlan_layout")


def decision(platform, key, previous):
    number = tag(key)
    if not number:
        return None
    command(platform, key)
    selection = next((r for r in previous if r["dataset"] == "vlans"), None)
    result = {
        "vlan": number,
        "dataset": "vlans",
        "row": None,
        "state": None,
        "sha256": selection["sha256"] if selection else None,
        "reason": None,
    }
    if not selection or selection["status"] != "ok":
        result["reason"] = "vlan_inventory_unavailable"
        return result
    matches = _matches(selection["rows"], number)
    if not matches:
        result["reason"] = "vlan_not_observed"
    elif len(matches) != 1:
        result["reason"] = "vlan_ambiguous"
    else:
        result["row"], item = matches[0]
        result["state"] = item["status"]
        if item["status"].casefold() != "active":
            result["reason"] = "vlan_state_unconfirmed"
    return result


def validate_response(platform, key, body, rows):
    """Only accept the exact single-VLAN table layout checked against published examples."""
    command(platform, key)
    number = tag(key)
    text = body.decode("utf-8").replace("\r\r\n", "\n").replace("\r\n", "\n")
    if (
        len(re.findall(r"^[ \t]*VLAN", text, re.IGNORECASE | re.MULTILINE)) != 1
        or not rows
        or any(r["vlan_id"] != number for r in rows)
    ):
        raise ValueError("vlan_scope_mismatch")
    headings = re.findall(
        r"^[ \t]*Spanning tree enabled protocol[ \t]+(\S+)[ \t]*$", text, re.MULTILINE
    )
    if headings not in (
        [["rstp"], ["ieee"]] if platform == "cisco_ios" else [["rstp"]]
    ):
        raise ValueError("unknown_tree_protocol")
    evidence = tree_headers(body, rows)
    if (
        evidence["state"] != "matched"
        or len(evidence["observed"]) != 1
        or evidence["observed"][0]["vlan"] != number
    ):
        raise ValueError("unconfirmed_tree_layout")
    root_details(body)
    return rows


def root_details(body):
    """Retain optional cost and port coordinates from the selected root section."""
    text = body.decode("utf-8").replace("\r\r\n", "\n").replace("\r\n", "\n")
    lines = text.splitlines()
    cost = port = None
    for number, line in enumerate(lines, 1):
        if line.split()[:2] in (["Bridge", "ID"], ["Interface", "Role"]):
            break
        if line.split()[:1] == ["Cost"]:
            item = re.fullmatch(r"\s*Cost\s+([0-9]{1,12})\s*", line)
            if not item or cost:
                raise ValueError("unconfirmed_tree_layout")
            cost = (item[1], number)
        if line.split()[:1] == ["Port"]:
            item = re.fullmatch(r"\s*Port\s+([0-9]{1,12})\s+\(([^()\s]+)\)\s*", line)
            if not item or port:
                raise ValueError("unconfirmed_tree_layout")
            port = (item[1], item[2], number)
    if not cost and not port:
        return {}
    if not cost or not port:
        raise ValueError("unconfirmed_tree_layout")
    return {
        "root_cost": cost[0],
        "cost_line": cost[1],
        "port_id": port[0],
        "root_port": port[1],
        "port_line": port[2],
    }


def validate_nexus_ports(body, rows):
    """Before a port can support a scoped Nexus path, check underlying display cells.

    The pinned NX-OS switchport template can ignore lines and keep the last
    value of a repeated field. A second mode or an incomplete list must
    not create a positive path. These checks only apply to the new plan.
    """
    text = body.decode("utf-8").replace("\r\r\n", "\n").replace("\r\n", "\n")
    parts = re.split(r"(?m)(?=^[ \t]*Name:)", text)
    if parts[0].strip() or len(parts) != len(rows) + 1:
        raise ValueError("unconfirmed_switchport_layout")
    for block, row in zip(parts[1:], rows, strict=True):
        for heading, field in (
            ("Name", "interface"),
            ("Switchport", "switchport"),
            ("Switchport Monitor", "switchport_monitor"),
            ("Operational Mode", "mode"),
            ("Access Mode VLAN", "access_vlan"),
            ("Trunking Native Mode VLAN", "native_vlan"),
            ("Trunking VLANs Allowed", "trunking_vlans"),
            ("Voice VLAN", "voice_vlan"),
        ):
            found = re.findall(
                r"^[ \t]*" + heading + r"[ \t]*:[ \t]*([^\n]*)", block, re.MULTILINE
            )
            if len(found) > 1:
                raise ValueError("ambiguous_switchport_value")
            raw = found[0].strip() if found else ""
            if raw and field in ("access_vlan", "native_vlan"):
                cell = re.fullmatch(r"([0-9]{1,4})(?:[ \t]+\([^\n]*\))?", raw)
                if not cell:
                    raise ValueError("unconfirmed_switchport_layout")
                raw = cell[1]
            if raw != row[field]:
                raise ValueError("unconfirmed_switchport_layout")
        if re.search(r"(?m)^[ \t]+[0-9,-]", block):
            raise ValueError("unconfirmed_switchport_layout")
        for heading in ("Switchport Isolated", "Switchport Block Unicast"):
            found = re.findall(
                r"^[ \t]*" + heading + r"[ \t]*:[ \t]*([^\n]*)", block, re.MULTILINE
            )
            if any(value.strip() != "Not enabled" for value in found):
                raise ValueError("unsupported_port_restriction")


class QueryGate:
    """Transport-level one-shot admission from a response seen in this session.

    The collector checks the parsed rows before attempting any scoped query.
    This second check protects both wire transports when used independently.
    """

    def __init__(self, platform, keys):
        from .catalog import COMMANDS

        self.platform = platform
        self.requests = {command(platform, key): tag(key) for key in keys}
        if len(self.requests) != len(keys) or len(keys) > MAX_SELECTIONS:
            raise ValueError("invalid_vlan_selection")
        self.probe = COMMANDS[platform]["vlans"] if keys else None
        self._seen = False
        self._body = None
        self._pending = set()

    def observe(self, literal, body):
        if self.probe and literal == self.probe and not self._seen:
            self._body = body
            self._seen = True

    def admit(self, literal):
        if literal not in self.requests:
            return not (self._seen and literal == self.probe)
        if self._body is not None:
            from .catalog import parse

            body, self._body = self._body, None
            try:
                rows = parse(self.platform, "vlans", body)
                validate_list(body, rows)
            except ValueError:
                return False
            for requested, number in self.requests.items():
                found = _matches(rows, number)
                if len(found) == 1 and found[0][1]["status"].casefold() == "active":
                    self._pending.add(requested)
        if literal not in self._pending:
            return False
        self._pending.remove(literal)
        return True

    def close(self):
        self._seen = True
        self._body = None
        self._pending.clear()
