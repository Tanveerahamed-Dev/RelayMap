"""Independent cell checks for the two documented IOS IPv4 selections.

The NTC columns remain unchanged. Context labels in the companion evidence
are RelayMap interpretations of complete source lines, never requests.
"""

import hashlib
import ipaddress
import re

PROFILE = "cisco_ios"
IP = "ip_interfaces"
VRF = "vrf_interfaces"
GENERAL = "interface_detail"
COMMANDS = {IP: "show ip interface", VRF: "show ip vrf interfaces"}
GATES = {
    IP: (
        r"^\S+[ \t]+is .+,[ \t]+line protocol is ",
        "interface link_status protocol_status",
    ),
    VRF: (
        r"^Interface[ \t]+IP-Address[ \t]+VRF[ \t]+Protocol[ \t]*$",
        "interface ip_address vrf proto_state",
    ),
}
TITLE = re.compile(
    r"^(\S+)[ \t]+is[ \t]+(.+?),[ \t]+line[ \t]+protocol[ \t]+is[ \t]+(.+?)[ \t]*$",
    re.MULTILINE,
)
VRF_LABEL = re.compile(r'^(Tunnel )?VPN Routing/Forwarding "([^" \t]+)"$')
MTU = re.compile(r"MTU is (\d+) bytes")
ADDRESS = re.compile(r"(Internet address is|Secondary address) (\S+)/([0-9]{1,2})")
HELPER = re.compile(r"Helper address(?:es)? (?:is|are) (\d+\.\d+\.\d+\.\d+)")
ACL = re.compile(r"(Inbound|Outgoing)\s+(Common\s+)?access list is (.+)")
_ETHERNET_PORT = re.compile(r"(?:TenGigabit|Gigabit)?Ethernet[0-9]+/[0-9]+(?:/[0-9]+)?")
_ACL_VALUE = re.compile(r"not set|[A-Za-z0-9][A-Za-z0-9_.-]*")
_EMPTY_DOWNSTREAM = {
    " " * width + 'Downstream VPN Routing/Forwarding ""' for width in (2, 10)
}


def requested(row):
    return (
        row.get("platform") == PROFILE
        and bool(COMMANDS.keys() & set(row.get("datasets", ())))
    ) or (
        row.get("platform") == "auto"
        and bool(COMMANDS.keys() & set(row.get("branches", {}).get(PROFILE, ())))
    )


def _need(ok, reason="incomplete_output"):
    if not ok:
        raise ValueError(reason)


def _layout(text):
    titles = list(TITLE.finditer(text))
    _need(titles, "unrecognized_output")
    for idx, header in enumerate(titles):
        end = titles[idx + 1].start() if idx + 1 < len(titles) else len(text)
        yield header.groups(), text[header.end() : end]


def _address(value):
    try:
        parsed = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError("invalid_value") from None
    _need(str(parsed) == value, "invalid_value")


# Cisco IOS IP Addressing Services reference, worked displays in "show
# ip interface". These four complete spans carry no selected NTC column.
# The first hash identifies a candidate first line, the second verifies the
# entire consecutive span. Both parts of either format must be present.
_EXTRA = {
    "6d181fa76eff67717c3a00d0ba093c84a0c3ca5f4834487190bcf969d43a28aa": (
        "forwarding_features",
        2,
        "569e5733cabb15549b29754e4d501ed2c8e4858a1af30e99dfabc33ef8fd660f",
    ),
    "3b27d9443da55a191593f94d7e0e8c4b7c901438028998e2c04892ae25da3311": (
        "processor_note",
        5,
        "e279ad3853de59e238b77851bfc1cfac11d36397479683eb26f9a2e7d5844223",
    ),
    "b0426e0d7c8b3f4b67f03f0fbbc21e9e01ec74dcd96b4f61ffa9b6b090b2f574": (
        "address_origin",
        1,
        "b0426e0d7c8b3f4b67f03f0fbbc21e9e01ec74dcd96b4f61ffa9b6b090b2f574",
    ),
    "867786c5c674fa754df48011ae0f8e86111c4c24c709aef0b63ebce2eec14dcb": (
        "export_note",
        1,
        "867786c5c674fa754df48011ae0f8e86111c4c24c709aef0b63ebce2eec14dcb",
    ),
}


def _supplement(lines):
    def digest(plain):
        return hashlib.sha256(plain.encode("utf8")).hexdigest()

    evidence = []
    skip = 0
    for start, line in enumerate(lines):
        if start < skip:
            continue
        match = _EXTRA.get(digest(line))
        if not match:
            continue
        name, size, expected = match
        skip = start + size
        _need(
            start > 0 and digest("\n".join(lines[start:skip])) == expected,
            "unconfirmed_display_note",
        )
        evidence.append(
            {"first": start + 1, "last": skip, "kind": name, "sha256": expected}
        )
    _need(
        [r["kind"] for r in evidence]
        in (
            [],
            ["address_origin", "export_note"],
            ["forwarding_features", "processor_note"],
        ),
        "unconfirmed_display_note",
    )
    return evidence


def template_input(text):
    """Give NTC a copy of the column-bearing text. Keep all raw source bytes."""
    heads = list(TITLE.finditer(text))
    if not heads:
        return text
    pieces = [text[: heads[0].start()]]
    for i, title in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        lines = text[title.start() : end].split("\n")
        for span in reversed(_supplement(lines)):
            del lines[span["first"] - 1 : span["last"]]
        pieces.append("\n".join(lines))
    return "".join(pieces)


def _general(body):
    # The header of the general interface display also occurs in the
    # IP-only display. Independently require the hardware and link layout.
    for field in ("Hardware is", "MTU", "Encapsulation"):
        _need(
            len(re.findall(r"(?m)^[ \t]+" + field + r"[ \t]+\S", body)) == 1,
            "interface_layout_unconfirmed",
        )
    _need(
        not re.search(
            r"(?m)^[ \t]+(?:Helper address(?:es)? |Inbound +(?:Common +)?access list is |Internet protocol processing disabled)",
            body,
        ),
        "interface_layout_unconfirmed",
    )


def _port_acl(head, body):
    """Identify the short port display without inferring its address mode."""
    name, link, protocol = head
    if (link, protocol) not in {
        ("up", "up"),
        ("down", "down"),
        ("administratively down", "down"),
    }:
        return False
    physical = _ETHERNET_PORT.fullmatch(name)
    if not physical and not re.fullmatch(r"Port-channel[0-9]+", name):
        return False
    lines = body.removeprefix("\n").removesuffix("\n").split("\n")
    if len(lines) == 1:
        # NTC's single inbound marker does not establish an outbound state.
        return bool(physical and lines[0] == "  Inbound  access list is not set")
    if len(lines) != 2:
        return False
    # The paired port ACL display lists inbound first. An arbitrary surviving
    # ACL line from a clipped IP display is not a complete port section.
    for line, prefix in zip(
        lines, ("  Inbound  access list is ", "  Outgoing access list is "), strict=True
    ):
        value = line.removeprefix(prefix)
        if value == line or value in ("not", "set") or not _ACL_VALUE.fullmatch(value):
            return False
    return True


def _downstream_note(lines, index, scope):
    """Check the three-line group and record where the empty label appeared."""
    raw = lines[index]
    _need(
        raw in _EMPTY_DOWNSTREAM
        and len(scope) == 1
        and scope[0][0] is None
        and 0 < index < len(lines) - 1
        and lines[index - 1] == f'  VPN Routing/Forwarding "{scope[0][1]}"'
        and lines[index + 1]
        in (
            "  IP multicast fast switching is enabled",
            "  IP multicast fast switching is disabled",
        ),
        "unconfirmed_interface_vrf",
    )
    # The leading newline in body occupies the title's position.
    return {
        "kind": "empty_downstream_vrf",
        "first": index + 1,
        "last": index + 1,
        "sha256": hashlib.sha256(raw.encode("utf8")).hexdigest(),
    }


def _native(head, body):
    addresses = []
    seen_addresses = set()
    scope = []
    sizes = []
    helpers = []
    helper_kind = None
    mode = None
    downstream = None
    switching_seen = False
    in_helpers = False
    access = {"Inbound": {}, "Outgoing": {}}
    lines = body.splitlines()
    for index, raw in enumerate(lines):
        line = raw.strip()
        if not line:
            continue
        if in_helpers and re.fullmatch(r"[0-9.]+", line):
            _address(line)
            helpers.append(line)
            continue
        in_helpers = False
        if line.startswith(("Hardware is ", "Encapsulation ")):
            raise ValueError("interface_layout_unconfirmed")
        if line.startswith(("Internet address is", "Secondary address")):
            found = ADDRESS.fullmatch(line)
            _need(found, "invalid_value")
            title, addr, length = found.groups()
            _address(addr)
            _need(int(length) <= 32 and str(int(length)) == length, "invalid_value")
            if title == "Internet address is":
                _need(mode is None, "ambiguous_output")
                mode = "numbered"
            else:
                _need(mode == "numbered", "ambiguous_output")
            _need(addr not in seen_addresses, "ambiguous_output")
            seen_addresses.add(addr)
            addresses.append((addr, length))
        elif line.startswith("Internet address will be negotiated"):
            _need(mode is None, "ambiguous_output")
            mode = "negotiated"
        elif line == "Internet protocol processing disabled":
            _need(mode is None, "ambiguous_output")
            mode = "disabled"
        elif line.startswith("Interface is unnumbered"):
            _need(mode is None, "ambiguous_output")
            mode = "unnumbered"
        elif line.startswith("Downstream"):
            # The template has only one VRF column. The separate, explicitly
            # empty downstream label carries no value for that column.
            _need(
                downstream is None
                and mode in ("numbered", "negotiated")
                and len(sizes) == 1,
                "unconfirmed_interface_vrf",
            )
            downstream = _downstream_note(lines, index, scope)
        elif "VPN Routing/Forwarding" in line:
            match = VRF_LABEL.fullmatch(line)
            _need(match, "unconfirmed_interface_vrf")
            scope.append(match.groups())
        elif line.startswith("Helper address"):
            _need(helper_kind is None, "ambiguous_output")
            if line == "Helper address is not set":
                helper_kind = "not_set"
            else:
                match = HELPER.fullmatch(line)
                _need(match)
                _address(match[1])
                helpers.append(match[1])
                helper_kind = "listed"
                in_helpers = True
        elif line.startswith("IP fast switching is "):
            # One status per interface in the source examples. A repeated
            # status could be a duplicate or a second unlabelled fragment.
            _need(not switching_seen, "ambiguous_output")
            switching_seen = True
        elif line.startswith("MTU "):
            match = MTU.fullmatch(line)
            _need(match)
            sizes.append(match[1])
        elif line.startswith(("Inbound ", "Outgoing ")) and "access list" in line:
            match = ACL.fullmatch(line)
            _need(match)
            key = "common" if match[2] else "interface"
            _need(key not in access[match[1]], "ambiguous_output")
            access[match[1]][key] = match[3]
    if mode is None:
        _need(_port_acl(head, body), "interface_layout_unconfirmed")
        mode = "unreported"
    _need(len(sizes) == int(mode not in ("disabled", "unreported")))
    _need(len(scope) <= 1, "ambiguous_interface_vrf")
    acl_fields = {}
    roles = {}
    for caption, key in (("Inbound", "inbound_acl"), ("Outgoing", "outgoing_acl")):
        values = access[caption]
        configured = [(k, v) for k, v in values.items() if v != "not set"]
        _need(len(configured) <= 1, "ambiguous_access_list")
        acl_fields[key] = configured[0][1] if configured else ""
        roles[key] = (
            configured[0][0]
            if configured
            else "not_set"
            if "interface" in values
            else "unreported"
        )
    return (
        {
            "ip_address": [pair[0] for pair in addresses],
            "prefix_length": [pair[1] for pair in addresses],
            "mtu": sizes[0] if sizes else "",
            "vrf": scope[0][1] if scope else "",
            "ip_helper": helpers,
            **acl_fields,
        },
        {
            "address_mode": mode,
            "scope_label": ("tunnel" if scope[0][0] else "interface")
            if scope
            else "unreported",
            "helper_label": helper_kind or "unreported",
            **({"display_notes": [downstream]} if downstream else {}),
            **roles,
        },
    )


def _vrfs(text, rows):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    _need(lines and re.fullmatch(GATES[VRF][0], lines[0]), "unrecognized_output")
    _need(len(lines) == len(rows) + 1)
    seen = set()
    for line, row in zip(lines[1:], rows, strict=True):
        _need(
            line.split()
            == [row[k] for k in ("interface", "ip_address", "vrf", "proto_state")]
        )
        _need(
            row["interface"] not in seen and row["interface"] != "Interface",
            "ambiguous_output",
        )
        seen.add(row["interface"])
        if row["ip_address"] != "unassigned":
            _address(row["ip_address"])


def _check_modes(modes):
    # An ACL-only row cannot establish the layout of the whole reply.
    _need(
        "unreported" not in modes or "numbered" in modes, "interface_layout_unconfirmed"
    )


def validate(key, text, rows):
    if key == VRF:
        _vrfs(text, rows)
        return
    names = set()
    found = 0
    modes = set()
    for head, body in _layout(text):
        _need(found < len(rows))
        row = rows[found]
        found += 1
        _need(head == (row["interface"], row["link_status"], row["protocol_status"]))
        if key == GENERAL:
            # Legitimate captures can repeat a label. Check each physical
            # section independently and preserve every native row in order.
            _general(body)
        else:
            _need(head[0] not in names, "ambiguous_output")
            names.add(head[0])
            expected, labels = _native(head, body)
            modes.add(labels["address_mode"])
            _need(
                all(row[k] == v for k, v in expected.items()),
                "unconfirmed_interface_cells",
            )
    _need(found == len(rows))
    _check_modes(modes)


def context(body):
    """Regenerate positional, local annotations without changing parser fields."""
    text = (
        body.decode("utf-8").replace("\r\r\n", "\n").replace("\r\n", "\n").strip("\n")
    )
    records = []
    for head, chunk in _layout(text):
        details = _native(head, chunk)[1]
        extra = _supplement(chunk.split("\n"))
        if extra:
            extra.extend(details.get("display_notes", ()))
            details["display_notes"] = sorted(extra, key=lambda item: item["first"])
        records.append(details)
    _check_modes({record["address_mode"] for record in records})
    return records


def annotated(table):
    return zip(table["ipv4_context"], table["rows"], strict=True)


def role_change(left, right):
    if "ipv4_context" not in left or "ipv4_context" not in right:
        return {}

    def groups(table):
        return {r["interface"]: c for c, r in annotated(table)}

    x, y = groups(left), groups(right)
    changed = sorted(k for k in x.keys() & y.keys() if x[k] != y[k])
    return (
        {"address_context_changes": len(changed), "context_examples": changed[:8]}
        if changed
        else {}
    )
