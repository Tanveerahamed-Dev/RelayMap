"""Read local IP Fabric reference exports. No commands, URLs, credentials or targets."""

import csv
import io
import json
import math
import os
from pathlib import Path

from .endpoint import _mac
from .engine import digest
from .inventory import _unique, read_file, validate_host
from .storage import local_folder, local_output

# Device Inventory Search. The SDK default includes loginIpv6. The published
# human-readable CSV example only includes Login IP. See docs/reference.md.
COLUMNS = (
    "hostname",
    "siteName",
    "vendor",
    "family",
    "platform",
    "model",
    "version",
    "loginIpv4",
    "loginIpv6",
    "snHw",
    "devType",
)
HEADINGS = (
    "Hostname",
    "Site",
    "Vendor",
    "Family",
    "Platform",
    "Model",
    "Version",
    "Login IP",
    "Serial Number",
    "Type",
)
CSV_KEYS = dict(zip(HEADINGS, (c for c in COLUMNS if c != "loginIpv6"), strict=True))
# These are the separate column labels from the inventory guide. The single
# Login IP column above is bound only to the documented IPv4 example.
CSV_KEYS.update({"Login IPv4": "loginIpv4", "Login IPv6": "loginIpv6"})
VERSION = ("vendor", "family", "platform", "model", "version")
ARP = ("ip", "mac", "intL3Name")
MAX_BYTES = 16 << 20
TOTAL_BYTES = 64 << 20
MAX_INVENTORY = 8192
MAX_DETAILS = 128
MAX_ARP = 100_000


def _invalid(_):
    raise ValueError("invalid number in reference JSON")


def _number(value):
    number = float(value)
    if not math.isfinite(number):
        _invalid(value)
    return number


def _json(text):
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique,
            parse_constant=_invalid,
            parse_float=_number,
        )
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("invalid or duplicate reference JSON") from None


def _decode(raw):
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("empty or oversized reference file")
    try:
        value = raw.decode("utf-8-sig")
    except UnicodeError:
        raise ValueError("reference file must be UTF-8") from None
    if "\0" in value:
        raise ValueError("invalid reference file")
    return value


def _text(value):
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 512 or not value.isprintable():
        raise ValueError("expected short printable text in reference column")
    return value.strip() or None


def _address(value, family=None):
    if not value:
        return None
    try:
        ip = validate_host(value)
        if family is None or (6 if ":" in ip else 4) == family:
            return ip
    except ValueError:
        pass
    raise ValueError("invalid address or wrong IP family in reference")


def _csv(text):
    try:
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        header = next(reader, [])
        if (
            not 1 <= len(header) <= 128
            or len(set(header)) != len(header)
            or not all(_text(x) == x for x in header)
        ):
            raise ValueError("missing or duplicate inventory heading")
        titled = bool(set(header) & CSV_KEYS.keys())
        if titled and set(header) & set(COLUMNS):
            raise ValueError("mixed inventory heading styles")
        keys = [CSV_KEYS.get(c, c) for c in header]
        if len(keys) != len(set(keys)):
            raise ValueError("multiple headings for one inventory field")
        for record in reader:
            if not record:
                continue
            if len(record) != len(keys):
                raise ValueError("inventory CSV row length differs from heading")
            yield dict(zip(keys, record, strict=True))
    except csv.Error:
        raise ValueError("invalid inventory CSV") from None


def inventory_bytes(raw):
    text = _decode(raw)
    if text.lstrip().startswith(("[", "{")):
        source = _json(text)
        if not isinstance(source, list):
            raise ValueError("inventory JSON must be a device search array")
        kind = "json"
    else:
        source = _csv(text)
        kind = "csv"
    rows = []
    ignored = 0
    for i, record in enumerate(source, 1):
        if i > MAX_INVENTORY:
            raise ValueError("too many inventory rows")
        if (
            not isinstance(record, dict)
            or not set(record).intersection(("snHw", "loginIpv4", "loginIpv6"))
            or not set(record).intersection(("hostname", "vendor", "model", "family"))
        ):
            raise ValueError("expected Device Inventory Search columns")
        row = {key: _text(record.get(key)) for key in COLUMNS}
        for family in (4, 6):
            key = f"loginIpv{family}"
            row[key] = _address(row[key], family)
        ignored += len(record.keys() - set(COLUMNS))
        rows.append({"row": i, **row})
    if not rows:
        raise ValueError("no inventory rows in reference")
    return {
        "format": kind,
        "sha256": digest(raw),
        "bytes": len(raw),
        "unprojected": ignored,
        "rows": rows,
    }


def device_bytes(raw, remaining=MAX_ARP):
    data = _json(_decode(raw))
    if not isinstance(data, dict) or type(data.get("isLoggedIn")) is not bool:
        raise ValueError("expected a device JSON object with a login outcome")
    login = _address(_text(data.get("ip")))
    serial = data.get("sn", {})
    version = data.get("versionDetail", {})
    stamp = data.get("timestamp")
    if not login or not isinstance(serial, dict) or not isinstance(version, dict):
        raise ValueError("invalid device JSON identity")
    if stamp is not None and (type(stamp) is not int or not 0 <= stamp < (1 << 53)):
        raise ValueError("invalid device JSON timestamp")
    source = data.get("arp", [])
    if not isinstance(source, list) or len(source) > remaining:
        raise ValueError("invalid or oversized reference ARP table")
    entries = []
    for i, item in enumerate(source, 1):
        if not isinstance(item, dict) or not set(ARP).intersection(item):
            raise ValueError("invalid reference ARP record")
        values = {key: _text(item.get(key)) for key in ARP}
        values["ip"] = _address(values["ip"], 4)
        values["mac"] = _mac(values["mac"])
        entries.append({"row": i, **values})
    return {
        "sha256": digest(raw),
        "bytes": len(raw),
        "ip": login,
        "snHw": _text(serial.get("snHw")),
        "isLoggedIn": data["isLoggedIn"],
        "timestamp": stamp,
        "versionDetail": {key: _text(version.get(key)) for key in VERSION},
        "arp_present": "arp" in data,
        "arp": entries,
    }


def read_sources(inventory, details=(), *, expected=None):
    """Return bounded projections and digests. Paths are never included."""
    if len(details) > MAX_DETAILS:
        raise ValueError("too many device JSON files")

    def load(path, remaining):
        # Inspect every directory, including those before a parent component,
        # before normalizing a relative path. Never resolve through a link.
        path = Path(path)
        parent = local_folder(path.parent)
        target = local_output(Path(os.path.normpath(parent)) / path.name)
        return read_file(target, min(remaining, MAX_BYTES))

    raw = load(inventory, TOTAL_BYTES)
    if expected is not None and digest(raw) != expected:
        raise ValueError("reference inventory digest mismatch")
    table = inventory_bytes(raw)
    total = table["bytes"]
    remaining = MAX_ARP
    devices = []
    seen = {table["sha256"]}
    for path in details:
        record = device_bytes(load(path, TOTAL_BYTES - total), remaining)
        if record["sha256"] in seen:
            raise ValueError("duplicate device JSON file")
        seen.add(record["sha256"])
        total += record["bytes"]
        remaining -= len(record["arp"])
        devices.append(record)
    return table, devices
