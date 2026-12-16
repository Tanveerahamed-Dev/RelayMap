"""Audit one exact printed IOS IPv4 interface ACL reference, not its use.

The caller verifies the saved run and the original raw response digest. The
native parser and companion contexts must both reproduce; an independent
physical-line scan also rejects ACL-like syntax those readers may not retain.
"""

import hashlib
from io import BytesIO
import re

from . import ios_ip
from .catalog import parse

MAX_REFERENCE_BYTES = 16 << 20
_MAX_LINE = 4096
_MAX_LINES = 1 << 20
_MAX_SECTIONS = 12000
_PRINTABLE = re.compile(rb"[\t -~]*")
_INTERFACE = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,79}[0-9](?:[./:][0-9]{1,6}){0,3}")
_NAMED = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
_OTHER_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_LINE = re.compile(r"[ \t]+(Inbound|Outgoing)[ \t]+(?:(Common)[ \t]+)?access list is ([^ \t].*?)[ \t]*")
_DIRECTIONAL = re.compile(r"^[ \t]*(?:inbound|outgoing|outbound|incoming|ingress|egress)", re.I | re.ASCII)
_ACL_CUE = re.compile(
    r"(?<![A-Za-z0-9])(?:access[ \t_-]*(?:lists?|groups?)|acls?|packet[ \t_-]*filters?)(?![A-Za-z0-9])",
    re.I | re.ASCII,
)
_FIELDS = {"inbound": "inbound_acl", "outgoing": "outgoing_acl"}
_NOT_ESTABLISHED = (
    "device_or_capture_attestation", "interface_attachment", "configured_or_deployed_state",
    "acl_contents", "acl_order_or_combination", "flow_path", "permit_deny", "enforcement",
    "forwarding", "packet_treatment", "reachability",
)


class _Held(Exception):
    def __init__(self, reason, line=None):
        self.reason = reason
        self.line = line


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _scan(body):
    stream = BytesIO(body)
    sections = []
    current = None
    names = set()
    line_number = 0
    while line := stream.readline(_MAX_LINE + 4):
        line_number += 1
        if not line.endswith(b"\n"):
            raise _Held("line_limit_exceeded", line_number)
        exact = line.removesuffix(b"\n").removesuffix(b"\r").removesuffix(b"\r")
        if len(exact) > _MAX_LINE:
            raise _Held("line_limit_exceeded", line_number)
        if not _PRINTABLE.fullmatch(exact):
            raise _Held("unsupported_body_bytes", line_number)
        text = exact.decode("ascii")
        title = ios_ip.TITLE.fullmatch(text)
        if title is not None:
            name = title[1]
            if not _INTERFACE.fullmatch(name) or _DIRECTIONAL.search(name):
                raise _Held("unsupported_interface_heading", line_number)
            if name.casefold() in names:
                raise _Held("duplicate_or_case_alias_interface_heading", line_number)
            if len(sections) >= _MAX_SECTIONS:
                raise _Held("section_limit_exceeded", line_number)
            names.add(name.casefold())
            current = {"name": name, "line_number": line_number, "line_sha256": _sha(exact),
                       "access": {"inbound": {}, "outgoing": {}}}
            sections.append(current)
            continue
        candidate = _LINE.fullmatch(text)
        if not candidate:
            # NTC has permissive Inbound/Outgoing ignorable lines. Other
            # headings or notes can contain unsupported ACL/group syntax too.
            # No such line may disappear from an otherwise matching capture.
            if _DIRECTIONAL.search(text) or _ACL_CUE.search(text):
                raise _Held("unrecognized_access_list_line", line_number)
            continue
        if current is None:
            raise _Held("access_list_line_outside_interface", line_number)
        direction = candidate[1].lower()
        role = "common" if candidate[2] else "interface"
        values = current["access"][direction]
        if role in values:
            raise _Held("duplicate_directional_role", line_number)
        value = candidate[3]
        if value == "not set":
            state = "not_set"
        elif value.casefold() in {"not", "set"}:
            raise _Held("unsupported_access_list_value", line_number)
        elif _NAMED.fullmatch(value):
            state = "named"
        elif _OTHER_TOKEN.fullmatch(value) or value == "permit Any":
            state = "unsupported_reference"
        else:
            raise _Held("unsupported_access_list_value", line_number)
        other = values.get("interface" if role == "common" else "common")
        if state != "not_set" and other is not None and other["state"] != "not_set":
            raise _Held("competing_interface_and_common_references", line_number)
        values[role] = {"value": value, "state": state, "line_number": line_number, "line_sha256": _sha(exact)}
    if not sections:
        raise _Held("missing_interface_headings")
    return sections


def _iterator(value):
    if isinstance(value, (str, bytes, dict)):
        return None
    try:
        return iter(value)
    except TypeError:
        return None


def _compare(supplied, expected):
    count = 0
    different = False
    for value in supplied:
        count += 1
        if count > _MAX_SECTIONS:
            return count, "limit"
        if expected is not None and (count > len(expected) or type(value) is not dict or value != expected[count - 1]):
            different = True
    if expected is not None and (different or count != len(expected)):
        return count, "mismatch"
    return count, None


def _projection_matches(sections, rows, contexts):
    if len(sections) != len(rows) or len(sections) != len(contexts):
        return False
    for section, native, context in zip(sections, rows, contexts, strict=True):
        if native["interface"] != section["name"]:
            return False
        for direction, field in _FIELDS.items():
            slots = section["access"][direction]
            selected = next((role for role, row in slots.items() if row["state"] != "not_set"), None)
            if selected is None:
                state, value = ("not_set" if "interface" in slots else "unreported"), ""
            else:
                state, value = selected, slots[selected]["value"]
            if native[field] != value or context[field] != state:
                return False
    return True


def _observation(section, row, direction, acl):
    slots = section["access"][direction]
    interface, common = slots.get("interface"), slots.get("common")
    line = None
    name_matches = None
    if common and common["state"] != "not_set":
        state, line = "common", common
        reason = "common_reference_not_supported"
    elif interface is None:
        state, reason = "unreported", "direction_not_reported"
    else:
        line = interface
        if interface["state"] == "not_set":
            state, reason = "not_set", "direction_explicitly_not_set"
        elif interface["state"] != "named":
            state, reason = "unsupported_reference", "unsupported_reference_value"
        else:
            state = "interface"
            name_matches = interface["value"] == acl
            reason = None if name_matches else "acl_name_does_not_match"

    return {
        "state": state, "common_state": common["state"] if common else "unreported",
        "native_row": row, "heading_line": section["line_number"], "heading_sha256": section["line_sha256"],
        "line_number": line["line_number"] if line else None, "line_sha256": line["line_sha256"] if line else None,
        "common_line": common["line_number"] if common else None,
        "common_line_sha256": common["line_sha256"] if common else None,
        "matches_requested_name": name_matches,
    }, reason


def audit_ios_acl_reference(body: bytes, rows, contexts, *, interface, direction, acl_name) -> dict:
    """Compare an entire original saved native display and one literal reference.

    The rows and contexts are the verified saved result sequences; keep their
    exact order. Body and line hashes are over original bytes, with only the
    line terminator omitted for individual line hashes. A successful audit
    supports a printed name reference only, never ACL attachment or treatment.
    """
    if (not isinstance(interface, str) or not _INTERFACE.fullmatch(interface)
            or _DIRECTIONAL.search(interface)):
        raise ValueError("choose one exact IOS interface label")
    if not isinstance(direction, str) or direction not in _FIELDS:
        raise ValueError("choose inbound or outgoing exactly")
    if (not isinstance(acl_name, str) or not _NAMED.fullmatch(acl_name)
            or acl_name.casefold() in {"not", "set"}):
        raise ValueError("choose one exact named IPv4 ACL label")

    source = {"sha256": None, "byte_count": None, "line_count": None,
              "line_hash_basis": "exact_physical_line_without_terminator"}
    reconciliation = {"raw_sections": None, "native_rows": None, "contexts": None, "matched": False}
    result = {
        "schema_version": 1, "kind": "ios_acl_reference", "status": "inconclusive",
        "reason": None, "reason_line": None, "interface": interface, "direction": direction, "acl_name": acl_name,
        "source": source, "reconciliation": reconciliation, "observation": None,
        "unestablished": list(_NOT_ESTABLISHED),
        "statement_scope": (
            "One literal ACL name printed for one interface and direction in a saved IOS IPv4 interface display. "
            "A fully parsed saved response is not proof of a complete device session, operational attachment, "
            "filter ordering, actual traffic policy, or a packet decision."
        ),
    }

    def hold(reason, number=None):
        result.update(reason=reason, reason_line=number)
        return result

    original_rows, original_contexts = _iterator(rows), _iterator(contexts)
    if original_rows is None:
        return hold("invalid_native_rows")
    if original_contexts is None:
        return hold("invalid_saved_contexts")

    raw = decoded_rows = decoded_contexts = None
    problem = None
    try:
        if type(body) is not bytes or not body:
            raise _Held("missing_saved_response")
        source["byte_count"] = len(body)
        if len(body) > MAX_REFERENCE_BYTES:
            raise _Held("response_limit_exceeded")
        source["sha256"] = _sha(body)
        source["line_count"] = body.count(b"\n")
        if not body.endswith(b"\n"):
            raise _Held("unterminated_saved_response")
        if source["line_count"] > _MAX_LINES:
            raise _Held("physical_line_limit_exceeded")
        raw = _scan(body)
        reconciliation["raw_sections"] = len(raw)
        try:
            decoded_rows = parse(ios_ip.PROFILE, ios_ip.IP, body)
            decoded_contexts = ios_ip.context(body)
        except ValueError:
            raise _Held("native_display_not_qualified") from None
    except _Held as issue:
        problem = issue

    # Trust neither an early match nor an early parse failure to hide an
    # integrity error from later saved pages. Let their storage errors escape.
    row_count, row_check = _compare(original_rows, decoded_rows)
    context_count, context_check = _compare(original_contexts, decoded_contexts)
    reconciliation.update(native_rows=row_count, contexts=context_count)
    if row_check == "limit" or context_check == "limit":
        return hold("native_projection_limit_exceeded")
    if problem is not None:
        return hold(problem.reason, problem.line)
    if row_check:
        return hold("native_rows_mismatch")
    if context_check:
        return hold("saved_contexts_mismatch")
    if not _projection_matches(raw, decoded_rows, decoded_contexts):
        return hold("access_list_projection_mismatch")
    reconciliation["matched"] = True
    for row, section in enumerate(raw, 1):
        if section["name"] != interface:
            continue
        observation, reason = _observation(section, row, direction, acl_name)
        result["observation"] = observation
        if reason is not None:
            return hold(reason, observation["line_number"])
        result.update(status="recorded_reference", reason="exact_printed_interface_reference")
        return result
    return hold("literal_interface_not_in_display")
