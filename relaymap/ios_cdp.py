"""Interpret CDP entry address roles without changing the native NTC rows.

The pinned template reads MGMT_ADDRESS from Entry address(es). RelayMap needs
the separate Management address(es) section for management-based discovery.
The context names below are local evidence fields. See docs/discovery.md.
"""

import re
from collections import Counter, defaultdict
from ipaddress import IPv4Address

PROFILE = "cisco_ios"
XR = "cisco_xr"
WLC = "cisco_wlc_ssh"
ENTRY_ONLY = frozenset((XR, WLC))
PROFILES = ENTRY_ONLY | {PROFILE}
DATASET = "cdp"
FIELD = "cdp_context.management_ipv4"
DEVICE = re.compile(r"[ \t]*Device\s+ID\b", re.IGNORECASE)
TOTAL = re.compile(r"Total (?:cdp )?entries displayed *: *([0-9]+) *", re.IGNORECASE)
IP = re.compile(r"[ \t]+IP address: +([0-9.]+)[ \t]*")
XR_IP = re.compile(r"[ \t]+IPv4 address: +([0-9.]+)[ \t]*")


def covered(platform, dataset):
    return dataset == DATASET and platform in PROFILES


def _proof(state, entry=None, management=None, address=None):
    return {
        "state": state,
        "entry_line": entry,
        "management_line": management,
        "management_ipv4": address,
    }


def _one(lines, label):
    hits = [
        i for i, line in enumerate(lines) if line.lstrip().lower().startswith(label)
    ]
    return hits[0] if len(hits) == 1 else None


def _record(lines, first, row, platform):
    # Match both the identity and the port pair before attaching any address.
    # A raw response is not a trustworthy claim about the remote device.
    unknown = _proof("layout_unconfirmed")
    port = _one(lines, "interface:")
    entry = _one(lines, "entry address")
    local = "Interface: " + row["local_interface"]
    remote = "Port ID (outgoing port): " + row["neighbor_interface"]
    identity = row["neighbor_name" if platform == PROFILE else "chassis_id"]
    if (
        lines[0].rstrip() != "Device ID: " + identity
        or port is None
        or entry is None
        or not 0 < entry < port
        or lines[entry].rstrip() != "Entry address(es):"
    ):
        return unknown
    if platform == XR:
        if lines[port : port + 2] != [local, remote]:
            return unknown
    elif lines[port] != local + ",  " + remote:
        return unknown
    native = row["mgmt_address"]
    entry_line = None
    if native:
        pattern = XR_IP if platform == XR else IP
        found = pattern.fullmatch(lines[entry + 1])
        if not found or found[1] != native:
            return unknown
        try:
            IPv4Address(native)
        except ValueError:
            return unknown
        entry_line = first + entry + 1
    missing = _proof("entry_only" if native else "unreported", entry_line)
    headers = [
        i
        for i, line in enumerate(lines)
        if re.match(r"\s*management\s+address", line, re.IGNORECASE)
    ]
    # The checked XR and AireOS captures establish entry lines only. Do not
    # borrow a management layout or semantics from IOS for either platform.
    if platform in ENTRY_ONLY:
        return unknown if headers else missing
    if not headers:
        return missing
    if len(headers) != 1:
        return _proof("ambiguous", entry_line)
    header = headers[0]
    advert = _one(lines, "advertisement version")
    if (
        advert is None
        or not port < advert < header
        or not re.fullmatch(r"advertisement version: [12] *", lines[advert])
        or lines[header].rstrip() != "Management address(es):"
        or any(re.fullmatch(r"-{3,} *", line) for line in lines[:header])
    ):
        return unknown
    # Strictly one direct IPv4 observation. Additional lines, mixed address
    # families or other unsupported layouts cannot select a target.
    tail = lines[header + 1 :]
    address_lines = [
        i
        for i, line in enumerate(tail)
        if line.strip()
        and not re.fullmatch(r"-{3,} *", line)
        and not TOTAL.fullmatch(line)
    ]
    if not address_lines:
        return missing
    if len(address_lines) != 1:
        return _proof("ambiguous", entry_line)
    if address_lines[0] != 0 or not (found := IP.fullmatch(tail[0])):
        return unknown
    try:
        address = str(IPv4Address(found[1]))
    except ValueError:
        return unknown
    state = "entry_differs" if native and address != native else "explicit"
    return _proof(state, entry_line, first + header + 1, address)


def context(body, rows, *, platform=PROFILE):
    """One address decision per parsed neighbor, with 1-based capture lines."""
    if platform not in PROFILES:
        raise ValueError("unsupported CDP evidence profile")
    lines = (
        body.decode("utf-8").replace("\r\r\n", "\n").replace("\r\n", "\n").split("\n")
    )
    starts = [i for i, line in enumerate(lines) if DEVICE.match(line)]
    totals = [
        (i, TOTAL.fullmatch(line))
        for i, line in enumerate(lines)
        if re.match(r"\s*total\s+(?:cdp\s+)?entries\s+displayed", line, re.IGNORECASE)
    ]
    if (
        len(starts) != len(rows)
        or not starts
        or (
            totals
            and (
                len(totals) != 1
                or totals[0][0] < starts[-1]
                or not totals[0][1]
                or totals[0][1][1] != str(len(rows))
                or any(line.strip() for line in lines[totals[0][0] + 1 :])
            )
        )
    ):
        return [_proof("layout_unconfirmed") for _ in rows]
    ends = starts[1:] + [len(lines)]
    return [
        _record(lines[start:end], start + 1, row, platform)
        for start, end, row in zip(starts, ends, rows, strict=True)
    ]


class _ConfirmedLegacyRows(list):
    """In-memory marker after independently verifying a pre-context journal.

    Keep the list representation and all earlier report and journal hashes.
    An arbitrary plain list of NTC rows has no such provenance.
    """


class _HistoricalEntries(list):
    """Verified entry values for old report text. Never eligible addresses."""


def legacy(body, rows, *, platform=PROFILE):
    evidence = context(body, rows, platform=platform)
    if platform in ENTRY_ONLY:
        if any(
            row["mgmt_address"] and item["state"] != "entry_only"
            for row, item in zip(rows, evidence, strict=True)
        ):
            raise ValueError("legacy CDP entry cannot be reconstructed")
        return _HistoricalEntries(rows)
    for row, item in zip(rows, evidence, strict=True):
        if (row["mgmt_address"] or None) != item["management_ipv4"]:
            raise ValueError(
                "legacy IOS CDP address lacks matching management evidence"
            )
    return _ConfirmedLegacyRows(rows)


def historical_labels(records, links, reserved):
    """Restore only passive, unresolved display text for pre-context replay.

    Qualification and topology matching have already excluded entry addresses.
    If an older report relied on one for a decision, exact replay must fail.
    """
    inventory = {record["host"] for record in records} | set(reserved.values())
    historical = {
        record["name"]: result["rows"]
        for record in records
        for result in record["results"]
        if isinstance(result["rows"], _HistoricalEntries)
    }
    for link in links:
        if (
            link["source"] not in historical
            or link["protocol"] != "CDP"
            or link["match"] != "unresolved"
            or not link.get("row")
        ):
            continue
        entry = historical[link["source"]][link["row"] - 1]["mgmt_address"]
        if entry and entry not in inventory:
            link["address"] = entry


def management(table, number, *, platform=PROFILE):
    """Return only proven addresses. The native MGMT_ADDRESS label is insufficient."""
    if platform != PROFILE:
        return None, FIELD
    rows = table["rows"]
    if isinstance(rows, _ConfirmedLegacyRows):
        return rows[number - 1]["mgmt_address"] or None, "mgmt_address"
    items = table.get("cdp_context")
    if not items or len(items) != len(rows):
        return None, FIELD
    proof = items[number - 1]
    if proof["state"] not in ("explicit", "entry_differs"):
        return None, FIELD
    return proof["management_ipv4"], FIELD


def annotated(table):
    """Ignore cosmetic source line moves when comparing accepted addresses."""
    if isinstance(table["rows"], _ConfirmedLegacyRows):
        for row in table["rows"]:
            address = row["mgmt_address"] or None
            yield row, ("explicit" if address else "unreported"), address
        return
    for row, item in zip(table["rows"], table["cdp_context"], strict=True):
        yield row, item["state"], item["management_ipv4"]


def history_rows(table):
    """Keep the historical digest for confirmed, semantically identical roles."""
    for row, state, address in annotated(table):
        if state in ("unreported", "explicit") and address == (
            row["mgmt_address"] or None
        ):
            yield row
        else:
            yield row, state, address


def role_change(left, right):
    if "cdp_context" not in left and "cdp_context" not in right:
        return {}
    if any(
        "cdp_context" not in t and not isinstance(t["rows"], _ConfirmedLegacyRows)
        for t in (left, right)
    ):
        return {}

    def groups(table):
        result = defaultdict(Counter)
        for row, state, address in annotated(table):
            key = (
                row["local_interface"],
                row["neighbor_name"],
                row["neighbor_interface"],
            )
            result[key][state, address] += 1
        return result

    a, b = groups(left), groups(right)
    changed = sum(a[key] != b[key] for key in a.keys() & b.keys())
    return {"cdp_address_changes": changed} if changed else {}
