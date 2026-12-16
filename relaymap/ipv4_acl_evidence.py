"""Replay one reviewed saved IOS XE extended IPv4 ACL without device I/O.

This intentionally small model evaluates one unfragmented, explicitly supplied
tuple, not a device policy chain. The reviewed manifest closes only the scope of
this saved ACL; it cannot establish device identity, application or freshness.
"""

import hashlib
import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass

MAX_ACL_BYTES = 256 * 1024
MAX_ACL_ROWS = 512
_MAX_LINE_BYTES = 512
_MAX_GAP_DETAILS = 16
_MAX_SEQUENCE = 2147483647
_IP_BITS = (1 << 32) - 1
_HEADER = "Extended IP access list "
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_SEQUENCE = re.compile(r"[1-9][0-9]{0,9}\Z")
_PORT = re.compile(r"(?:0|[1-9][0-9]{0,4})\Z")
_PRINTABLE = re.compile(r"[ -~]*\Z")
_COUNTER = re.compile(r" \((?:1 match|(?:0|[2-9]|[1-9][0-9]{1,19}) matches)\)\Z")
_FLOW_KEYS = frozenset(("source", "destination", "protocol", "source_port", "destination_port"))
_PROTOCOLS = ("tcp", "udp", "icmp")
_PORT_PROTOCOLS = ("tcp", "udp")


@dataclass(frozen=True)
class _Address:
    address: int
    care_mask: int

    def matches(self, value: int) -> bool:
        return value & self.care_mask == self.address


@dataclass(frozen=True)
class _Flow:
    source: int
    destination: int
    protocol: str
    source_port: int | None
    destination_port: int | None


@dataclass(frozen=True)
class _Ace:
    action: str
    protocol: str
    source: _Address
    destination: _Address
    source_port: int | None
    destination_port: int | None

    def matches(self, flow: _Flow) -> bool:
        return (
            self.protocol in ("ip", flow.protocol)
            and self.source.matches(flow.source)
            and self.destination.matches(flow.destination)
            and (self.source_port is None or self.source_port == flow.source_port)
            and (self.destination_port is None or self.destination_port == flow.destination_port)
        )


def _ipv4(value: object) -> int:
    if not isinstance(value, str) or len(value) > 15:
        raise ValueError("expected canonical dotted IPv4")
    return int(ipaddress.IPv4Address(value))


def _unicast_literal(value: object) -> int:
    address = _ipv4(value)
    # This cannot infer directed broadcasts without an interface/prefix. The
    # caller's reviewed tuple is explicitly assumed unicast, not discovered.
    if address >> 24 in (0, 127) or address >= (224 << 24):
        raise ValueError("expected an explicit unicast IPv4 literal")
    return address


def _reviewed_flow(flow: Mapping) -> _Flow:
    if not isinstance(flow, Mapping) or set(flow) != _FLOW_KEYS:
        raise ValueError("flow requires source, destination, protocol, source_port and destination_port")
    protocol = flow["protocol"]
    source_port, destination_port = flow["source_port"], flow["destination_port"]
    if protocol not in _PROTOCOLS:
        raise ValueError("flow protocol must be tcp, udp or icmp")
    if protocol in _PORT_PROTOCOLS:
        if any(type(port) is not int or not 0 <= port <= 65535 for port in (source_port, destination_port)):
            raise ValueError("tcp and udp require explicit numeric source and destination ports")
    elif source_port is not None or destination_port is not None:
        raise ValueError("icmp source_port and destination_port must be null")
    return _Flow(_unicast_literal(flow["source"]), _unicast_literal(flow["destination"]),
                 protocol, source_port, destination_port)


def _reviewed_sequences(sequences: object) -> list[int] | None:
    if sequences is None:
        return None
    if type(sequences) not in (list, tuple) or len(sequences) > MAX_ACL_ROWS:
        raise ValueError("expected_sequences must be an ordered list of at most 512 sequence numbers")
    last = 0
    for seq in sequences:
        if type(seq) is not int or not last < seq <= _MAX_SEQUENCE:
            raise ValueError("expected_sequences must be strictly increasing positive IOS sequence numbers")
        last = seq
    return list(sequences)


def _address(tokens: list[str], offset: int) -> tuple[_Address, int]:
    if tokens[offset] == "any":
        return _Address(0, 0), offset + 1
    if tokens[offset] == "host":
        return _Address(_ipv4(tokens[offset + 1]), _IP_BITS), offset + 2
    address, wildcard = _ipv4(tokens[offset]), _ipv4(tokens[offset + 1])
    if wildcard & (wildcard + 1) or address & wildcard:
        raise ValueError("unsupported wildcard")
    return _Address(address, _IP_BITS ^ wildcard), offset + 2


def _optional_eq(tokens: list[str], offset: int) -> tuple[int | None, int]:
    if offset == len(tokens) or tokens[offset] != "eq":
        return None, offset
    port = tokens[offset + 1]
    if not _PORT.fullmatch(port) or int(port) > 65535:
        raise ValueError("unsupported port")
    return int(port), offset + 2


def _ace(tokens: list[str]) -> _Ace:
    action, protocol = tokens[0], tokens[1]
    if action not in ("permit", "deny") or protocol not in ("ip", *_PROTOCOLS):
        raise ValueError("unsupported action or protocol")
    source, offset = _address(tokens, 2)
    src_port = dst_port = None
    if protocol in _PORT_PROTOCOLS:
        src_port, offset = _optional_eq(tokens, offset)
    destination, offset = _address(tokens, offset)
    if protocol in _PORT_PROTOCOLS:
        dst_port, offset = _optional_eq(tokens, offset)
    if offset != len(tokens) or (src_port is not None and dst_port is not None):
        raise ValueError("unsupported extra predicate")
    return _Ace(action, protocol, source, destination, src_port, dst_port)


def _row_witness(ace: _Ace, sequence: int, line_number: int, exact_line: bytes) -> dict:
    return {
        "action": ace.action,
        "kind": "first_recorded_match",
        "sequence": sequence,
        "line": line_number,
        "line_sha256": hashlib.sha256(exact_line).hexdigest(),
    }


def explain_ipv4_acl(
    body: bytes, flow: Mapping, *, acl: str, expected_sha256: str | None = None,
    expected_sequences: list[int] | tuple[int, ...] | None = None,
) -> dict:
    """Explain an exact saved-body ACL subset, with both reviewed pins for a modeled decision.

    Supported ACEs have strictly ascending sequences, permit/deny of ip/tcp/udp/
    icmp, and any, host or canonical IPv4 with contiguous inverse wildcard.
    TCP/UDP allow at most one numeric eq predicate per ACE. An exact printed
    match-counter suffix is not a predicate. Remarks, flags, fragments, objects,
    named ports and all other grammar fail closed, regardless of row position.
    """
    if not isinstance(body, bytes):
        raise ValueError("body must contain exact saved bytes")
    if not isinstance(acl, str) or not _NAME.fullmatch(acl):
        raise ValueError("acl must be an exact nonnumeric named IPv4 ACL label")
    if expected_sha256 is not None and (not isinstance(expected_sha256, str) or not _SHA256.fullmatch(expected_sha256)):
        raise ValueError("expected_sha256 must be a lowercase SHA-256 digest")
    query = _reviewed_flow(flow)
    expected_sequences = _reviewed_sequences(expected_sequences)
    source = {"sha256": None, "expected_sha256": expected_sha256, "sha256_matches": None,
              "line_ending": None, "header_line": None, "row_count": None}
    closure = {"expected_sequences": expected_sequences, "observed_sequences": None,
               "sequences_match": None, "supported_ace_count": 0, "qualified": False}
    result = {
        "schema_version": 1,
        "kind": "ipv4_acl_evidence",
        "acl": acl,
        "flow": {
            "source": str(ipaddress.IPv4Address(query.source)),
            "destination": str(ipaddress.IPv4Address(query.destination)),
            "protocol": query.protocol,
            "source_port": query.source_port,
            "destination_port": query.destination_port,
        },
        "status": "inconclusive",
        "reason": None,
        "source": source,
        "closure": closure,
        "decision": None,
        "advisory_match": None,
        "gap_count": 0,
        "gaps": [],
        "outcome_scope": {
            "format": "cisco_ios_xe_named_extended_ipv4_acl_subset",
            "packet_assumption": "one_unfragmented_unicast_ipv4_packet",
            "device_identity": "unverified", "capture_freshness": "unverified",
            "attachment": "unverified", "enforcement": "unverified",
            "policy_path": "unverified", "state": "unverified", "nat": "unverified",
            "fib": "unverified", "return_path": "unverified", "reachability": "unverified",
        },
    }

    def add_gap(reason: str, line: int | None = None) -> None:
        result["gap_count"] += 1
        if len(result["gaps"]) < _MAX_GAP_DETAILS:
            result["gaps"].append({"reason": reason, "line": line})

    def hold(reason: str, line: int | None = None) -> dict:
        result["reason"] = reason
        add_gap(reason, line)
        return result

    if len(body) > MAX_ACL_BYTES:
        return hold("body_limit_exceeded")
    source["sha256"] = hashlib.sha256(body).hexdigest()
    if expected_sha256 is not None:
        source["sha256_matches"] = source["sha256"] == expected_sha256
        if not source["sha256_matches"]:
            return hold("body_digest_mismatch")
    if not body:
        return hold("empty_body")
    if not body.endswith(b"\n"):
        return hold("unterminated_body")
    normalized = body.replace(b"\r\n", b"\n")
    crlf_count = body.count(b"\r\n")
    if b"\r" in normalized or (crlf_count and crlf_count != normalized.count(b"\n")):
        return hold("invalid_line_endings")
    source["line_ending"] = "crlf" if crlf_count else "lf"
    source["row_count"] = normalized.count(b"\n") - 1
    if source["row_count"] > MAX_ACL_ROWS:
        return hold("row_limit_exceeded")
    lines = normalized[:-1].split(b"\n")
    exact_header = (_HEADER + acl).encode("ascii")
    if lines[0] != exact_header:
        reason = "acl_name_mismatch" if lines[0].startswith(_HEADER.encode("ascii")) else "unexpected_acl_header"
        return hold(reason, 1)
    source["header_line"] = 1
    if not source["row_count"]:
        return hold("no_recorded_entries", 1)

    sequences = []
    first = None
    last = 0
    sequence_complete = True
    for line_number, exact_line in enumerate(lines[1:], 2):
        if len(exact_line) > _MAX_LINE_BYTES:
            add_gap("line_limit_exceeded", line_number)
            sequence_complete = False
            continue
        try:
            line = exact_line.decode("ascii")
        except UnicodeDecodeError:
            add_gap("non_ascii_or_control_line", line_number)
            sequence_complete = False
            continue
        if not _PRINTABLE.fullmatch(line):
            add_gap("non_ascii_or_control_line", line_number)
            sequence_complete = False
            continue
        line = line.strip(" ")
        if line.startswith(("Extended IP access list", "Standard IP access list", "IPv6 access list", "FQDN IP access list")):
            add_gap("multiple_or_conflicting_acl_headers", line_number)
            sequence_complete = False
            continue
        body_line = _COUNTER.sub("", line)
        tokens = body_line.split()
        if not tokens or not _SEQUENCE.fullmatch(tokens[0]) or int(tokens[0]) > _MAX_SEQUENCE:
            add_gap("missing_or_invalid_sequence", line_number)
            sequence_complete = False
            continue
        sequence = int(tokens[0])
        sequences.append(sequence)
        if sequence <= last:
            add_gap("duplicate_or_out_of_order_sequence", line_number)
        last = max(last, sequence)
        try:
            ace = _ace(tokens[1:])
        except (IndexError, ValueError):
            add_gap("unsupported_ace", line_number)
            continue
        closure["supported_ace_count"] += 1
        if first is None and ace.matches(query):
            first = _row_witness(ace, sequence, line_number, exact_line)

    closure["observed_sequences"] = sequences
    if sequence_complete and expected_sequences is not None:
        closure["sequences_match"] = sequences == expected_sequences
        if not closure["sequences_match"]:
            add_gap("reviewed_sequences_mismatch")
    if result["gap_count"]:
        result["reason"] = result["gaps"][0]["reason"]
        return result
    if expected_sha256 is None:
        add_gap("body_digest_not_reviewed")
    if expected_sequences is None:
        add_gap("sequences_not_reviewed")
    if result["gap_count"]:
        result["reason"] = result["gaps"][0]["reason"]
        result["advisory_match"] = first
        return result

    closure["qualified"] = True
    result["decision"] = first or {"action": "deny", "kind": "implicit_deny",
                                   "sequence": None, "line": None, "line_sha256": None}
    result["status"] = "modeled_" + result["decision"]["action"]
    result["reason"] = result["decision"]["kind"]
    return result
