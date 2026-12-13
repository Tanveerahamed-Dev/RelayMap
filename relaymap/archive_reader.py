"""Read a bounded IP Fabric export in memory. Never unpack a member to disk.

The reader deliberately accepts only the container shapes in docs/archives.md.
A path carried by an external document is an archive lookup key, never a path
for the local filesystem.
"""

import gzip
import hashlib
import io
import json
import math
import re
import tarfile
import zlib
from dataclasses import dataclass
from pathlib import Path

from .storage import local_read

MAX_ARCHIVE = 128 << 20
MAX_INNER = 256 << 20
MAX_MEMBERS = 32768
MAX_RECORD = 8 << 20
MAX_DEVICES = 4096
MAX_TASKS = 65536
MAX_LOG = 32 << 20
MAX_LOGS = 512 << 20
MAX_LINE = 4 << 20
MAX_EVENTS = 250000
MAX_LOG_LINES = 1000000
BLOCK = 512


def ensure(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(obj):
    return (
        json.dumps(
            obj,
            ensure_ascii=True,
            sort_keys=True,
            allow_nan=False,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("ascii")


def read_file(path, limit=MAX_ARCHIVE):
    path = Path(path)
    ensure(
        path.name
        and ":" not in path.name
        and "\\" not in path.name
        and not path.name.endswith((".", " ")),
        "invalid archive filename",
    )
    value = local_read(path, limit)
    if value is None:
        raise FileNotFoundError
    ensure(isinstance(value, bytes), "archive file limit exceeded")
    return value


def _pairs(entries):
    out = {}
    for key, value in entries:
        ensure(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def _number(raw):
    number = float(raw)
    ensure(math.isfinite(number), "non-finite JSON number")
    return number


def decode(raw):
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_constant=_number,
            parse_float=_number,
        )
    except (ValueError, UnicodeError, RecursionError, OverflowError):
        raise ValueError("invalid or ambiguous archive JSON") from None


def inflate(payload, limit):
    ensure(limit > 0 and payload[:2] == b"\x1f\x8b", "expected bounded gzip data")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream:
            data = stream.read(limit + 1)
    except (OSError, EOFError, zlib.error, OverflowError):
        raise ValueError("invalid or incomplete gzip member") from None
    ensure(len(data) <= limit, "expanded archive data exceeds the limit")
    return data


def _safe_name(name):
    return (
        0 < len(name) <= 1024
        and not re.search(r"[\x00-\x1f\x7f\\]", name)
        and not re.match(r"^[A-Za-z]:", name)
        and all(p not in ("", ".", "..") for p in name.split("/"))
    )


@dataclass(frozen=True)
class Member:
    index: int
    offset: int
    size: int


class Contents:
    """Strict USTAR/GNU subset with validated sizes, checksums and long names."""

    def __init__(self, data, stop=None):
        self.data = data
        self.files = {}
        position = 0
        pending = None
        names = set()
        ensure(len(data) % BLOCK == 0, "misaligned TAR")
        while True:
            if stop:
                stop()
            header = data[position : position + BLOCK]
            ensure(len(header) == BLOCK, "TAR end marker missing")
            if header == bytes(BLOCK):
                ensure(
                    pending is None
                    and len(data) - position >= 2 * BLOCK
                    and not any(memoryview(data)[position:]),
                    "unexpected TAR tail",
                )
                break
            ensure(len(names) < MAX_MEMBERS, "too many archive members")
            try:
                item = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
            except (tarfile.TarError, UnicodeError, ValueError, OverflowError):
                raise ValueError("invalid TAR header") from None
            position += BLOCK
            size = item.size
            end = position + size
            padded = position + ((size + BLOCK - 1) // BLOCK) * BLOCK
            ensure(
                0 <= size and padded <= len(data) and not any(data[end:padded]),
                "bad TAR member length or padding",
            )
            if item.type == tarfile.GNUTYPE_LONGNAME:
                ensure(
                    pending is None and 1 < size <= 1025 and data[end - 1] == 0,
                    "bad long TAR name",
                )
                try:
                    pending = data[position : end - 1].decode("utf8")
                except UnicodeError:
                    raise ValueError("invalid TAR path encoding") from None
            else:
                ensure(
                    item.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)
                    and not item.linkname,
                    "unsupported TAR member type",
                )
                name = pending if pending is not None else item.name
                pending = None
                if item.isdir():
                    ensure(size == 0, "unexpected directory body")
                    name = name.removesuffix("/")
                ensure(
                    _safe_name(name) and name not in names,
                    "unsafe or duplicate TAR path",
                )
                names.add(name)
                if not item.isdir():
                    self.files[name] = Member(len(names), position, size)
            position = padded
        self.count = len(names)

    def get(self, name, limit=MAX_RECORD):
        item = self.files.get(name)
        ensure(item is not None, "required archive member missing")
        ensure(item.size <= limit, "archive member too large")
        return self.data[item.offset : item.offset + item.size]

    def record(self, name, limit=MAX_RECORD):
        return decode(self.get(name, limit))


def text(value, limit=512):
    return (
        isinstance(value, str)
        and 0 < len(value) <= limit
        and value == value.strip()
        and all(c.isprintable() for c in value)
    )


def log_key(path, collection):
    """Only the exact path inside the referenced collection is eligible."""
    if not text(path, 2048) or not path.startswith("/") or not _safe_name(path[1:]):
        return None
    if path.split("/").count("cli") != 1:
        return None
    parts = path.split("/cli/")
    if len(parts) != 2 or parts[0].rsplit("/", 1)[-1] != collection:
        return None
    key = "cli/" + parts[1]
    return key if _safe_name(key) and key.endswith(".gz") else None


def _records(items, limit):
    ensure(
        isinstance(items, list)
        and len(items) <= limit
        and all(isinstance(v, dict) for v in items),
        "invalid archive record list",
    )
    return items


class Source:
    def __init__(self, data, *, expected=None, stop=None):
        ensure(type(data) is bytes and len(data) <= MAX_ARCHIVE, "archive too large")
        self.digest = sha(data)
        if expected is not None:
            ensure(expected == self.digest, "archive digest mismatch")
        outer = Contents(data, stop)
        (collection,) = self._collection(outer)
        self.key = collection["_key"]
        self.identity = collection["_id"]
        self.version = collection.get("ipfVersion")
        if not (
            isinstance(self.version, str)
            and re.fullmatch(
                r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}(?:\+[0-9]{1,8})?", self.version
            )
        ):
            self.version = None
        self.tasks = {}
        tasks = _records(outer.record("meta/vTask.json", 32 << 20), MAX_TASKS)
        for record in tasks:
            uid = record.get("_id")
            ensure(
                text(uid)
                and uid not in self.tasks
                and record.get("_ci") == self.identity,
                "ambiguous or foreign collection task",
            )
            self.tasks[uid] = record
        compressed = outer.get("data.tgz", MAX_ARCHIVE)
        self.inner = Contents(inflate(compressed, MAX_INNER), stop)
        self.devices = sorted(
            (p for p in self.inner.files if re.fullmatch(r"devices/[^/]+\.json", p)),
            key=lambda path: self.inner.files[path].index,
        )
        ensure(0 < len(self.devices) <= MAX_DEVICES, "unsupported device record count")
        unknown = sum(k.startswith("devices/") for k in self.inner.files) - len(
            self.devices
        )
        ensure(unknown == 0, "unrecognized device record layout")
        self.logs = {
            p for p in self.inner.files if p.startswith("cli/") and p.endswith(".gz")
        }
        self.metadata = {
            "sha256": self.digest,
            "bytes": len(data),
            "members": outer.count,
            "compressed_sha256": sha(compressed),
            "payload_sha256": sha(self.inner.data),
            "payload_bytes": len(self.inner.data),
            "payload_members": self.inner.count,
            "logs": len(self.logs),
            "version": self.version,
        }
        self.remaining = MAX_LOGS
        self.lines = 0

    @staticmethod
    def _collection(outer):
        items = _records(outer.record("meta/vCollect.json"), 1)
        ensure(
            len(items) == 1
            and text(items[0].get("_id"))
            and text(items[0].get("_key"))
            and "/" not in items[0]["_key"],
            "missing collection identity",
        )
        return items

    def log(self, path):
        ensure(path in self.logs, "no matching archive log")
        source = self.inner.get(path, MAX_LOG)
        payload = inflate(source, min(MAX_LOG, self.remaining))
        self.remaining -= len(payload)
        self.lines += payload.count(b"\n") + int(
            bool(payload) and not payload.endswith(b"\n")
        )
        ensure(self.lines <= MAX_LOG_LINES, "too many archive lines")
        return sha(source), payload
