"""Read one selected VLAN across a plain saved Catalyst IOS/XE trunk display.

The operator supplies bytes and a literal port label. The caller establishes
which saved file was selected and its digest. This is not source acquisition,
a switchport-configuration parser, a physical attachment claim, or a model of
forwarding. Matching fields never establish a common VLAN domain or delivery.

Reviewed public display bases (paper examples only):
* Catalyst 9300 diagnostic example, four sections and distinct VLAN lists:
  https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-switch/221717-troubleshoot-dhcp-on-catalyst-9000-switc.html
* Cisco Campus VSS design guide, literal Po labels in the same four sections:
  https://www.cisco.com/c/en/us/td/docs/solutions/Enterprise/Campus/VSS30dg/campusVSS_DG/VSS-dg_ch3.html
* Catalyst 3650 IOS XE 16.1 command reference, three explicit empty lists
  and a summary with status "other":
  https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst3650/software/release/16-1/command_reference/b_161_consolidated_3650_cr.pdf#page=175
* Catalyst 9300 IOS XE 17.14, VLAN IDs and range spelling:
  https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-14/configuration_guide/vlan/b_1714_vlan_9300_cg/configuring_vlan_trunks.html
* Cisco Catalyst AVB example, literal Te label and the third list differing:
  https://www.cisco.com/c/en/us/support/docs/ip/multicast/216531-overview-of-avb-in-cat3k-and-cat9k-switc.html
* Cisco VTP migration guide, negotiated n-802.1q as a distinct printed token:
  https://www.cisco.com/c/en/us/support/docs/lan-switching/vtp/81682-vtp-migration.pdf#page=5

No prompt, wrapped cell, alternate table, continuation or silent repair is
supported. Valid negative membership means only not listed in those bytes.
"""

from io import BytesIO
import re


_MAX_BODY = 16 << 20
_MAX_LINE = 4096
_MAX_PORTS = 8192
_MAX_LINES = 4 * _MAX_PORTS + 4100
_MAX_INTERVALS = 1024
_PRINTABLE = re.compile(rb"[\t -~]*")
_NUM = r"(?:0|[1-9][0-9]{0,4})"
_PORT = re.compile(rf"(?:Gi|Fa|Te){_NUM}(?:/{_NUM}){{1,2}}|Po[1-9][0-9]{{0,4}}")
_VID = r"[1-9][0-9]{0,3}"
_NATIVE = re.compile(_VID)
_INTERVAL = re.compile(rf"({_VID})(?:-({_VID}))?")
_SECTIONS = ("summary", "allowed", "allowed_active", "stp_forwarding_not_pruned")
_HEADERS = (
    "Port Mode Encapsulation Status Native vlan",
    "Port Vlans allowed on trunk",
    "Port Vlans allowed and active in management domain",
    "Port Vlans in spanning tree forwarding state and not pruned",
)
_MODES = {"on", "auto", "desirable"}
_ENCAPSULATION = {"802.1q", "n-802.1q"}
_STATES = {"trunking", "other"}


class _Hold(Exception):
    def __init__(self, reason, line=None):
        self.reason, self.line = reason, line


def ios_trunk_selector(port, vlan):
    """Validate one exact local display label, without alias or type coercion."""
    if type(port) is not str or not _PORT.fullmatch(port):
        raise ValueError("choose one literal supported IOS trunk port label")
    if type(vlan) is not int or not 1 <= vlan <= 4094:
        raise ValueError("choose one explicit VLAN from 1 to 4094")
    return port, vlan


def _lines(body):
    if type(body) is not bytes or not body:
        raise _Hold("missing_response")
    if len(body) > _MAX_BODY:
        raise _Hold("response_limit")
    if not body.endswith(b"\n"):
        raise _Hold("unterminated_line", body.count(b"\n") + 1)
    stream = BytesIO(body)
    number = 0
    while line := stream.readline(_MAX_LINE + 4):
        number += 1
        if number > _MAX_LINES:
            raise _Hold("line_count_limit", number)
        # Match RelayMap's saved ASCII framing while retaining physical lines.
        line = line.removesuffix(b"\n").removesuffix(b"\r").removesuffix(b"\r")
        if len(line) > _MAX_LINE:
            raise _Hold("line_limit", number)
        if not _PRINTABLE.fullmatch(line):
            raise _Hold("unsupported_bytes", number)
        if text := line.rstrip(b" \t"):
            yield number, text.decode("ascii")


def _summary(fields, number):
    if len(fields) != 5 or not _PORT.fullmatch(fields[0]):
        raise _Hold("unsupported_summary_row", number)
    label, mode, encapsulation, printed_status, native = fields
    if (mode not in _MODES or encapsulation not in _ENCAPSULATION or printed_status not in _STATES
            or not _NATIVE.fullmatch(native) or int(native) > 4094):
        raise _Hold("unsupported_summary_fields", number)
    return label, {
        "port_kind": "bundle_label" if label.startswith("Po") else "physical_port_label",
        "mode": mode, "encapsulation": encapsulation, "printed_status": printed_status,
        "native_vlan": int(native), "summary_line": number,
    }


def _membership(fields, number):
    if len(fields) != 2 or not _PORT.fullmatch(fields[0]):
        raise _Hold("unsupported_membership_row", number)
    label, field = fields
    if field == "none":
        return label, 0
    entries = field.split(",")
    if len(entries) > _MAX_INTERVALS:
        raise _Hold("vlan_interval_limit", number)
    mask = previous = 0
    for entry in entries:
        match = _INTERVAL.fullmatch(entry)
        if not match:
            raise _Hold("unsupported_vlan_set", number)
        start = int(match[1])
        end = int(match[2]) if match[2] else start
        if start <= previous or end > 4094 or end < start or (match[2] and start == end):
            raise _Hold("unsupported_vlan_set", number)
        mask |= ((1 << (end - start + 1)) - 1) << start
        previous = end
    return label, mask


def _read(body, port, vlan):
    lines = _lines(body)
    header, text = next(lines, (None, ""))
    if not text.startswith("Port") or " ".join(text.split()) != _HEADERS[0]:
        raise _Hold("unsupported_summary_header", header)
    sections, summaries, selected = {}, {}, {}
    previous, members = None, {}
    section = 0

    def finish(next_header):
        kind = _SECTIONS[section]
        if not section:
            count = len(summaries)
        else:
            count = len(members)
            if members.keys() != summaries.keys():
                raise _Hold("section_port_set_mismatch", next_header if next_header else header)
        sections[kind] = {"header_line": header, "row_count": count}

    for number, text in lines:
        # Supported display labels start in the first column. No wrapping or
        # continuation is equivalent to a declared row.
        if text[0] in " \t":
            raise _Hold("unsupported_indented_line", number)
        fields = text.split()
        if fields[0] == "Port":
            title = " ".join(fields)
            if title not in _HEADERS:
                raise _Hold("unsupported_section_header", number)
            if section == len(_SECTIONS) - 1 or title != _HEADERS[section + 1]:
                raise _Hold("section_order_mismatch", number)
            finish(number)
            previous, members = members, {}
            section += 1
            header = number
            continue
        if not section:
            label, info = _summary(fields, number)
            if label in summaries:
                raise _Hold("duplicate_summary_port", number)
            if len(summaries) >= _MAX_PORTS:
                raise _Hold("port_limit", number)
            summaries[label] = info
        else:
            label, mask = _membership(fields, number)
            if label not in summaries:
                raise _Hold("unexpected_section_port", number)
            if label in members:
                raise _Hold("duplicate_section_port", number)
            if section > 1 and mask & ~previous[label]:
                raise _Hold("inconsistent_vlan_sets", number)
            if mask and summaries[label]["printed_status"] == "other":
                raise _Hold("unsupported_other_status_lists", number)
            members[label] = mask
            if label == port:
                selected[_SECTIONS[section]] = {
                    "membership": "listed" if mask & (1 << vlan) else "unlisted",
                    "line_number": number, "explicit_empty": not bool(mask),
                }

    if section != len(_SECTIONS) - 1:
        raise _Hold("missing_section", header)
    finish(None)
    if not summaries:
        return "no_printed_port_rows", sections, None
    if port not in summaries:
        return "port_not_printed", sections, None
    return None, sections, {"port": port, "vlan": vlan, **summaries[port], **selected}


def read_ios_trunk_display(body, *, port, vlan) -> dict:
    """Check the complete supported capture before exposing its selected rows.

    The third membership concerns a printed conjunction (STP forwarding and
    not pruned). Its absence must not be read as a particular reason, state,
    path or packet outcome.
    """
    result = {"status": "unqualified", "reason": None, "reason_line": None, "sections": None, "witness": None}
    try:
        ios_trunk_selector(port, vlan)
    except ValueError:
        return {**result, "reason": "unsupported_selection"}
    try:
        reason, sections, witness = _read(body, port, vlan)
    except _Hold as problem:
        return {**result, "reason": problem.reason, "reason_line": problem.line}
    return {**result, "status": "unqualified" if reason is not None else "qualified",
            "reason": reason, "sections": sections, "witness": witness}
