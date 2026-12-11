"""Strict RelayMap-local input contracts. Never load commands from an inventory."""

import ipaddress
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from .catalog import CATALOG
from .storage import local_folder, local_read


def _unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate JSON key")
    return obj


def read_file(path: Path, limit: int) -> bytes:
    data = local_read(path, limit)
    if data is None:
        raise FileNotFoundError
    if data == "output_limit":
        raise ValueError("file size limit")
    if not isinstance(data, bytes):
        raise TypeError("local reader did not return bytes")
    return data


def read_json(path: Path, limit=1 << 20):
    try:
        return json.loads(read_file(path, limit).decode("utf-8-sig"), object_pairs_hook=_unique,
                          parse_constant=lambda _: None)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("invalid JSON") from None


def validate_host(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("host must be a literal unicast IP")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("host must be a literal unicast IP") from None
    if (address.is_unspecified or address.is_multicast or str(address) == "255.255.255.255"
            or isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped):
        raise ValueError("host must be a literal unicast IP")
    return str(address)


@dataclass(frozen=True)
class Device:
    name: str
    host: str
    platform: str
    datasets: tuple[str, ...]
    port: int = 22
    seed: bool = True

    @property
    def commands(self):
        return {key: CATALOG[self.platform][key] for key in self.datasets}

    def record(self):
        return {**asdict(self), "datasets": list(self.datasets)}


def inventory(data) -> list[Device]:
    if not isinstance(data, dict) or set(data) != {"devices"}:
        raise ValueError("inventory needs only a devices array")
    items = data["devices"]
    if not isinstance(items, list) or not 1 <= len(items) <= 4096:
        raise ValueError("inventory needs 1 to 4096 devices")
    devices = []
    names, hosts = set(), set()
    for row in items:
        required = {"name", "host", "platform"}
        if (not isinstance(row, dict) or not required <= row.keys()
                or row.keys() - required - {"port", "datasets", "seed"}):
            raise ValueError("invalid device fields")
        name, platform = row["name"], row["platform"]
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", name)
                or name.endswith(".") or re.fullmatch(r"(?i:con|prn|aux|nul|com\d|lpt\d)(?:\..*)?", name)):
            raise ValueError("invalid device name")
        host = validate_host(row["host"])
        if name.casefold() in names or host in hosts:
            raise ValueError("duplicate device name or IP address")
        names.add(name.casefold())
        hosts.add(host)
        if not isinstance(platform, str) or platform not in CATALOG:
            raise ValueError("unsupported platform")
        datasets = row.get("datasets", list(CATALOG[platform]))
        if (not isinstance(datasets, list) or not datasets
                or any(not isinstance(k, str) or k not in CATALOG[platform] for k in datasets)
                or len(set(datasets)) != len(datasets)):
            raise ValueError("invalid dataset selection")
        port, seed = row.get("port", 22), row.get("seed", True)
        if type(port) is not int or not 1 <= port <= 65535 or type(seed) is not bool:
            raise ValueError("invalid port or seed")
        devices.append(Device(name, host, platform, tuple(datasets), port, seed))
    if not any(device.seed for device in devices):
        raise ValueError("at least one seed is required")
    return devices


def checked_subdir(root: Path, name: str):
    return local_folder(root / name)
