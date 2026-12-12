"""Verified switching command selections and response layout checks."""

import re

COMMANDS = {
    "cisco_ios": {
        "switchports": "show interfaces switchport",
        "stp_roots": "show spanning-tree root",
    },
    "cisco_nxos": {"stp_roots": "show spanning-tree root"},
    "cisco_s300": {"switchports": "show interfaces switchport"},
}
_ROOT_LABELS = r"^Vlan\s+Root\s+ID\s+Cost\s+Time\s+Age\s+Dly\s+Root\s+Port[ \t]*$"
_ROOT_FIELDS = "vlan_id priority root_id root_cost hello_time max_age fwd_dly"
SHAPES = {
    "cisco_ios": {
        "switchports": (
            r"^Name:[ \t]+\S+\s+Switchport:[ \t]+\S+",
            "interface switchport",
        ),
        "stp_roots": (_ROOT_LABELS, _ROOT_FIELDS),
    },
    "cisco_nxos": {"stp_roots": (_ROOT_LABELS, _ROOT_FIELDS + " root_port")},
    "cisco_s300": {
        "switchports": (
            r"^Port[ \t]*:[ \t]*\S+\s+Port Mode:",
            "interface interface_mode native_vlan",
        )
    },
}


def new_selection(device):
    if any(k in COMMANDS.get(device.platform, {}) for k in device.datasets):
        return True
    return any(k in COMMANDS.get(p, {}) for p, keys in device.branches for k in keys)


def _require(test):
    if not test:
        raise ValueError("incomplete_output")


def vlan_number(text):
    return (
        isinstance(text, str)
        and bool(re.fullmatch(r"[0-9]{1,4}", text))
        and 1 <= int(text) <= 4094
    )


def blocks(platform, key, text):
    if (platform, key) != ("cisco_s300", "switchports"):
        return [text]
    # The upstream S300 rule has a single Port state and no return from
    # classification rules. Never combine two port blocks into a single row.
    lines = text.splitlines()
    groups = []
    for line in lines:
        if re.match(r"^[ \t]*Port[ \t]*:[ \t]*\S+[ \t]*$", line):
            groups.append([])
        if not groups:
            _require(not line.strip())
            continue
        clean = line.lstrip(" \t")
        if clean.startswith("-"):
            _require(re.fullmatch(r"[- \t]+", clean))
        groups[-1].append(clean)
    _require(groups and len(groups) <= 4096)
    results = []
    for group in groups:
        value = "\n".join(group)
        _require(
            value.count("Port is member in:") == 1
            and value.count("Forbidden VLANS:") == 1
        )
        marker = re.search(r"^Mac\s+based\s+VLANs\s*:", value, re.MULTILINE)
        if marker:
            # In this state the upstream template reuses forbidden-VLAN
            # columns for unrelated MAC classification entries.
            tail = value[marker.end() :]
            if re.search(r"^[ \t]*\d", tail, re.MULTILINE):
                raise ValueError("unsupported_vlan_classification")
        results.append(value)
    return results


def _root_rows(text, rows):
    # Only the evidenced per-VLAN display, never MST instances or an
    # unlabeled numeric table. Check data lines that a template could skip.
    headers = list(re.finditer(_ROOT_LABELS, text, re.MULTILINE))
    _require(len(headers) == 1)
    _require(
        re.fullmatch(r"Root\s+Hello\s+Max\s+Fwd", text[: headers[0].start()].strip())
    )
    raw = [s.strip() for s in text[headers[0].end() :].splitlines() if s.strip()]
    _require(len(raw) == len(rows) + 1 and re.fullmatch(r"[- \t]+", raw[0]))
    for literal, row in zip(raw[1:], rows, strict=True):
        columns = literal.split(None, 7)
        _require(len(columns) in (7, 8))
        native = [row[key] for key in _ROOT_FIELDS.split()]
        _require(
            native == columns[:7]
            and row["root_port"] == (columns[7] if len(columns) == 8 else "")
        )
        _require(
            re.fullmatch("VLAN[0-9]{1,4}", row["vlan_id"])
            and vlan_number(row["vlan_id"][4:])
        )
        _require(re.fullmatch(r"(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}", row["root_id"]))
        _require(
            all(
                re.fullmatch("[0-9]{1,12}", row[k])
                for k in ("priority", "root_cost", "hello_time", "max_age", "fwd_dly")
            )
        )


def _ios_ports(text, rows):
    sections = re.split(r"(?m)(?=^Name:)", text)
    _require(not sections[0].strip() and len(sections) == len(rows) + 1)
    for section, row in zip(sections[1:], rows, strict=True):
        _require(
            section.splitlines()[0].split(maxsplit=1)[-1].strip() == row["interface"]
        )
        for label, key in (
            ("Switchport", "switchport"),
            ("Administrative Mode", "admin_mode"),
            ("Operational Mode", "mode"),
        ):
            matches = re.findall(
                r"^" + label + r":[ \t]*([^\n]*)", section, re.MULTILINE
            )
            _require(
                len(matches) <= 1
                and row[key] == (matches[0].strip() if matches else "")
            )
        for label, key in (
            ("Access Mode VLAN", "access_vlan"),
            ("Trunking Native Mode VLAN", "native_vlan"),
            ("Voice VLAN", "voice_vlan"),
        ):
            values = re.findall(
                r"^[ \t]*" + label + r":[ \t]*([^\n]*)", section, re.MULTILINE
            )
            _require(len(values) <= 1)
            if values:
                cell = re.fullmatch(r"([^ \t]+)(?:[ \t]+\([^\n]*\))?[ \t]*", values[0])
                _require(cell and cell[1] == row[key])
            else:
                _require(not row[key])
        found = re.findall(
            r"^Trunking VLANs Enabled:[ \t]*([^\n]*(?:\n[ \t]+[0-9,-]+)*)",
            section,
            re.MULTILINE,
        )
        _require(len(found) <= 1)
        if found:
            listed = re.sub(r"\s+", "", found[0])
            _require(listed and listed == ",".join(row["trunking_vlans"]))
        else:
            _require(not row["trunking_vlans"])


def tree_headers(body, rows):
    """Check IOS VLAN boundaries and Root ID lines omitted by the table template.

    Return local evidence coordinates only. A native spelling outside the
    reviewed layout leaves the original parsed table available for inspection.
    """
    text = body.decode("utf-8").replace("\r\r\n", "\n").replace("\r\n", "\n")
    try:
        observations = _tree_sections(text.splitlines(), rows)
    except ValueError:
        return {"state": "unconfirmed_layout", "observed": []}
    return {"state": "matched", "observed": observations}


def _tree_sections(lines, rows):
    groups = {}
    for line_number, line in enumerate(lines, 1):
        if line.startswith("VLAN"):
            label = re.fullmatch(r"VLAN([0-9]{1,4})[ \t]*", line)
            _require(label and vlan_number(label[1]))
            vlan = str(int(label[1]))
            _require(vlan not in groups)
            groups[vlan] = []
        elif line.strip():
            _require(groups)
            groups[vlan].append((line_number, line))
    _require(groups)
    coordinates = []
    parsed = iter(rows)
    for vlan, group in groups.items():
        heading = [
            i
            for i, (_, s) in enumerate(group)
            if s.split() == ["Interface", "Role", "Sts", "Cost", "Prio.Nbr", "Type"]
        ]
        _require(len(heading) == 1)
        table = heading[0]
        _require(
            table + 2 < len(group) and re.fullmatch(r"[- \t]+", group[table + 1][1])
        )
        roots = [i for i, (_, s) in enumerate(group) if s.split()[:2] == ["Root", "ID"]]
        _require(len(roots) == 1 and roots[0] + 1 < table)
        number, priority = group[roots[0]]
        address_number, address = group[roots[0] + 1]
        value = re.fullmatch(
            r"[ \t]*Root\s+ID\s+Priority\s+([0-9]{1,12})[ \t]*", priority
        )
        bridge = re.fullmatch(
            r"[ \t]*Address\s+((?:[a-fA-F0-9]{4}\.){2}[a-fA-F0-9]{4})[ \t]*", address
        )
        _require(value and bridge)
        coordinates.append(
            {
                "vlan": vlan,
                "address": bridge[1],
                "priority": value[1],
                "line": number,
                "address_line": address_number,
            }
        )
        for _, line in group[table + 2 :]:
            item = next(parsed, None)
            _require(item and item["vlan_id"] == vlan)
            expected = [item[k] for k in ("interface", "role", "status", "cost")]
            expected.extend(
                [item["port_priority"] + "." + item["port_id"], item["type"].strip()]
            )
            _require(line.strip().split(None, 5) == expected)
    _require(next(parsed, None) is None)
    return coordinates


def validate(platform, key, text, rows):
    if key == "stp_roots":
        _root_rows(text, rows)
    elif (platform, key) == ("cisco_ios", "switchports"):
        _ios_ports(text, rows)
    elif (platform, key) == ("cisco_s300", "switchports"):
        _require(len(rows) == len(blocks(platform, key, text)))
        for row in rows:
            members = len(row["vlan_id"])
            _require(
                all(
                    len(row[k]) == members
                    for k in ("vlan_name", "egress_rule", "interface_membership_type")
                )
            )
            _require(len(row["forbidden_vlan"]) == len(row["forbidden_vlan_name"]))
            _require(
                all(vlan_number(n) for n in row["vlan_id"] + row["forbidden_vlan"])
            )
