"""Read one indexed Cisco migration toolkit device archive. See docs/toolkit.md."""

import hashlib
import json
import re
from pathlib import Path

from .catalog import COMMANDS
from .storage import local_folder, local_read

_METADATA_LIMIT = 1024 * 1024
_PLATFORMS = {"cisco_ios": "ios", "cisco_nxos": "nxos"}
_TERMINAL = {"terminal length 0", "terminal width 511"}
_DEVICE_FIELDS = {"hostname", "platform", "output_dir", "collection_started",
                  "collection_finished", "command_count"}
_RECORD_FIELDS = {"command", "file", "path", "bytes", "sha256", "collected_at", "has_output"}


def _require(condition, reason="invalid_toolkit_archive"):
    if not condition:
        raise ValueError(reason)


def _unique(pairs):
    obj = dict(pairs)
    _require(len(obj) == len(pairs), "duplicate_toolkit_key")
    return obj


def _read(path, limit, expected=None):
    try:
        return local_read(path, limit, expected)
    except ValueError as exc:
        raise ValueError(str(exc).replace("local_", "toolkit_")) from None


def _metadata(path, optional=False):
    data = _read(path, _METADATA_LIMIT)
    if data is None and optional:
        return {}
    _require(isinstance(data, bytes), "missing_or_oversize_toolkit_metadata")
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError("invalid_toolkit_json") from None
    _require(isinstance(obj, dict))
    return obj


def _filename(command):
    # Convert the indexed command to its expected filename. Absolute metadata paths
    # are never resolved. Only a filename derived from our local catalog is opened.
    _require(isinstance(command, str) and
             re.fullmatch(r"show [a-zA-Z0-9][a-zA-Z0-9 _|^/-]{0,190}", command))
    return command.translate(str.maketrans(" |/", "___", "^")) + ".txt"


def _index(folder, platform):
    info = _metadata(folder / "device_info.json")
    index = _metadata(folder / "command_index.json")
    flags = _metadata(folder / "_capture_meta.json", optional=True)
    _require(info.keys() == _DEVICE_FIELDS and index.keys() == {"commands"})
    _require(all(isinstance(info[k], str) and info[k] for k in _DEVICE_FIELDS - {"command_count"}))
    _require(info["platform"] == _PLATFORMS[platform], "platform_mismatch")
    rows = index["commands"]
    _require(isinstance(rows, list) and type(info["command_count"]) is int
             and info["command_count"] == len(rows))
    records = {}
    files = set()
    for row in rows:
        _require(isinstance(row, dict) and row.keys() == _RECORD_FIELDS)
        cmd = row["command"]
        name = _filename(cmd)
        _require(row["file"] == name and name.lower() not in files, "invalid_toolkit_filename")
        _require(type(row["bytes"]) is int and row["bytes"] >= 0
                 and type(row["has_output"]) is bool and isinstance(row["sha256"], str)
                 and all(isinstance(row[k], str) and row[k] for k in ("path", "collected_at")))
        records[cmd] = row
        files.add(name.lower())
    for cmd, reason in flags.items():
        if cmd in _TERMINAL:
            _require(reason == "terminal_setup_failed")
        else:
            _filename(cmd)
            _require(reason in ("timing_fallback", "send_failed"))
    return records, flags


def _capture(folder, cmd, row, limit):
    if row is None:
        return "missing_capture"
    if not re.fullmatch("[a-f0-9]{64}", row["sha256"]):
        return "invalid_checksum"
    data = _read(folder / _filename(cmd), limit, row["bytes"])
    if data is None:
        return "missing_capture"
    if isinstance(data, str):
        return data
    if hashlib.sha256(data).hexdigest() != row["sha256"]:
        return "checksum_mismatch"
    try:
        present = bool(data.decode("utf-8").strip())
    except UnicodeDecodeError:
        return "invalid_utf8"
    if present != row["has_output"]:
        return "output_flag_mismatch"
    return data if present else "empty_output"


def load_toolkit(folder: Path, platform: str, commands: dict[str, str],
                 max_bytes: int) -> dict[str, bytes | str]:
    """Return verified bytes or a per-dataset gap. Reject malformed archives."""
    _require(isinstance(platform, str), "unsupported_platform")
    if platform in _PLATFORMS.values():
        platform = "cisco_" + platform
    _require(platform in _PLATFORMS, "unsupported_platform")
    _require(type(max_bytes) is int and max_bytes > 0, "invalid_limit")
    _require(isinstance(commands, dict) and all(
        key in COMMANDS[platform] and cmd == COMMANDS[platform][key]
        for key, cmd in commands.items()), "unapproved_toolkit_command")
    try:
        try:
            folder = local_folder(folder, strict=True)
        except ValueError:
            raise ValueError("unsafe_toolkit_folder") from None
        records, flags = _index(folder, platform)
        terminal_failure = "terminal_setup_failed" if _TERMINAL.intersection(flags) else None
        return {
            key: flags.get(cmd) or terminal_failure or _capture(folder, cmd, records.get(cmd), max_bytes)
            for key, cmd in commands.items()
        }
    except (OSError, OverflowError):
        raise ValueError("unreadable_toolkit_archive") from None
