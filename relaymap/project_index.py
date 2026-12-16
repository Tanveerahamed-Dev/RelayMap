"""Strict review-transfer index and the one supported stored ZIP envelope.

These helpers perform no extraction. They do not authenticate the ZIP, verify
the declared payload SHA-256 values, or attest the underlying RelayMap run.
The caller owns an already opened local stream, its lifetime, and these checks.
"""

import re
import stat
from struct import Struct
from zipfile import BadZipFile, ZIP_STORED, ZipFile
from zlib import crc32

from .engine import encode
from .inventory import decode_json


INDEX_PATH = "project.json"
MAX_ENTRIES = 4096
MAX_FILE_BYTES = 96 << 20
MAX_TOTAL_BYTES = 256 << 20
MAX_INDEX_BYTES = 1 << 20
MAX_ARCHIVE_BYTES = 260 << 20
MAX_CENTRAL_BYTES = 2 << 20
FILE_EXTERNAL_ATTR = (stat.S_IFREG | 0o600) << 16
DIR_EXTERNAL_ATTR = ((stat.S_IFDIR | 0o700) << 16) | 0x10
ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)

_KIND = "relaymap_review_transfer"
_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
_NUMBER = r"(?:0|[1-9][0-9]{0,5})"
_DATASET = r"[A-Za-z][A-Za-z0-9_.-]*"
_DEVICES = 4096
_MAX_BASENAME = 127
_MAX_PATH = 144
_REVIEW_FILES = ("index.html", "request.json", "review.json")
_RUN_FILES = ("plan.json", "report.html", "snapshot.json", "snapshot.sha256")
_RUN_DIRS = ("journal", "raw", "tables")
_ANCHOR_FILES = {"review": "review.json", "current": "snapshot.json", "baseline": "snapshot.json"}
_RUN_MEMBERS = {
    "journal": re.compile(rf"({_NUMBER})\.json", re.ASCII),
    "raw": re.compile(rf"({_NUMBER})-({_DATASET})\.bin", re.ASCII),
    "tables": re.compile(rf"({_NUMBER})-({_DATASET})-({_NUMBER})\.json\.gz", re.ASCII),
}
# Exact writer layout: no prefixes, suffixes, comments, extras, flags,
# data descriptors, encryption, compression, Zip64, or spanning.
_EOCD = Struct("<4s4H2IH")
_CENTRAL = Struct("<4s6H3I5H2I")
_LOCAL = Struct("<4s5H3I2H")
_END_SIG = b"PK\x05\x06"
_CENTRAL_SIG = b"PK\x01\x02"
_LOCAL_SIG = b"PK\x03\x04"
_NEEDED = 20
_CREATED = (3 << 8) | 20
_DOS_DATE = 33


class ProjectIndexError(ValueError):
    """A transfer index or ZIP is outside RelayMap's admitted local format."""


def _digest(value):
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def _keys(value, keys):
    return isinstance(value, dict) and value.keys() == keys


def _directories(roles):
    return ({"review/"} | {f"{role}/" for role in roles}
            | {f"{role}/{part}/" for role in roles for part in _RUN_DIRS})


def _file_allowed(path, roles):
    items = path.split("/")
    if len(items) not in (2, 3) or ".." in path or len(items[-1]) > _MAX_BASENAME:
        return False
    if items[0] == "review":
        return len(items) == 2 and items[1] in _REVIEW_FILES
    if items[0] not in roles:
        return False
    if len(items) == 2:
        return items[1] in (*_RUN_FILES, "schedule.json")
    matcher = _RUN_MEMBERS.get(items[1])
    match = matcher.fullmatch(items[2]) if matcher is not None else None
    return match is not None and int(match.group(1)) < _DEVICES


def validate_project_index(data: bytes) -> dict:
    """Return one exact closed canonical index; payload bytes are not checked."""
    if type(data) is not bytes or not 0 < len(data) <= MAX_INDEX_BYTES or not data.isascii():
        raise ProjectIndexError("transfer index exceeds its bound or is not ASCII")
    try:
        index = decode_json(data)
    except ValueError:
        raise ProjectIndexError("invalid transfer index JSON") from None
    if (not _keys(index, {"schema", "kind", "anchors", "entries"})
            or type(index["schema"]) is not int or index["schema"] != 1 or index["kind"] != _KIND):
        raise ProjectIndexError("unrecognized transfer index schema")
    anchors = index["anchors"]
    if (not _keys(anchors, {"review", "current", "baseline"})
            or not _digest(anchors["review"]) or not _digest(anchors["current"])
            or (anchors["baseline"] is not None and not _digest(anchors["baseline"]))):
        raise ProjectIndexError("invalid transfer anchor set")
    roles = ("current", "baseline") if anchors["baseline"] is not None else ("current",)
    directories = _directories(roles)
    required = (directories | {f"review/{name}" for name in _REVIEW_FILES}
                | {f"{role}/{name}" for role in roles for name in _RUN_FILES})
    entries = index["entries"]
    if not isinstance(entries, list) or not len(required) <= len(entries) <= MAX_ENTRIES:
        raise ProjectIndexError("transfer entry count outside its bound")
    paths = {}
    folded = set()
    previous = ""
    total = 0
    for entry in entries:
        if not _keys(entry, {"path", "kind", "size", "sha256"}):
            raise ProjectIndexError("unrecognized transfer entry fields")
        name, kind, size, pin = (entry[k] for k in ("path", "kind", "size", "sha256"))
        if (not isinstance(name, str) or not 0 < len(name) <= _MAX_PATH or not name.isascii()
                or name <= previous or name.casefold() in folded or type(size) is not int):
            raise ProjectIndexError("invalid, duplicate or unordered transfer member")
        if kind == "dir":
            if name not in directories or size != 0 or pin is not None:
                raise ProjectIndexError("invalid transfer directory receipt")
        elif kind == "file":
            if not _file_allowed(name, roles) or not 0 <= size <= MAX_FILE_BYTES or not _digest(pin):
                raise ProjectIndexError("invalid transfer file receipt")
            total += size
            if total > MAX_TOTAL_BYTES:
                raise ProjectIndexError("transfer payload exceeds its total bound")
        else:
            raise ProjectIndexError("unrecognized transfer member kind")
        paths[name] = pin
        folded.add(name.casefold())
        previous = name
    if not required <= paths.keys():
        raise ProjectIndexError("transfer is missing required evidence entries")
    if any(paths[f"{role}/{_ANCHOR_FILES[role]}"] != anchors[role] for role in ("review", *roles)):
        raise ProjectIndexError("transfer entry receipt differs from its source anchor")
    if encode(index) != data:
        raise ProjectIndexError("transfer index bytes are not canonical")
    return index


def _exact(stream, length):
    value = stream.read(length)
    if type(value) is not bytes or len(value) != length:
        raise ProjectIndexError("incomplete transfer ZIP envelope")
    return value


def _at(stream, offset, length):
    stream.seek(offset)
    return _exact(stream, length)


def _end(stream, size, *, index_path=INDEX_PATH):
    if type(size) is not int or not _EOCD.size <= size <= MAX_ARCHIVE_BYTES:
        raise ProjectIndexError("transfer ZIP length outside its bound")
    if stream.seek(0, 2) != size:
        raise ProjectIndexError("transfer ZIP extent differs from declared length")
    signature, disk, other_disk, disk_count, count, length, offset, comment = _EOCD.unpack(
        _at(stream, size - _EOCD.size, _EOCD.size)
    )
    if (signature != _END_SIG or disk or other_disk or comment or disk_count != count
            or not 2 <= count <= MAX_ENTRIES + 1
            or not count * (_CENTRAL.size + 1) <= length <= MAX_CENTRAL_BYTES
            or offset < _LOCAL.size + len(index_path)
            or offset + length != size - _EOCD.size):
        raise ProjectIndexError("invalid exact transfer ZIP end record")
    return count, length, offset


def _central(data, count):
    pos = 0
    rows = []
    for n in range(count):
        if pos + _CENTRAL.size > len(data):
            raise ProjectIndexError("incomplete transfer ZIP central metadata")
        (signature, creator, version, flags, method, time, date, crc, packed, size,
         name_len, extra, comment, disk, internal, external, offset) = _CENTRAL.unpack_from(data, pos)
        pos += _CENTRAL.size
        size_limit = MAX_INDEX_BYTES if n == 0 else MAX_FILE_BYTES
        if (signature != _CENTRAL_SIG or creator != _CREATED or version != _NEEDED
                or flags or method != ZIP_STORED or time or date != _DOS_DATE
                or not 0 <= packed == size <= size_limit
                or extra or comment or disk or internal
                or not 1 <= name_len <= _MAX_PATH or pos + name_len > len(data)):
            raise ProjectIndexError("noncanonical transfer ZIP central metadata")
        name = data[pos:pos + name_len]
        pos += name_len
        if not name.isascii():
            raise ProjectIndexError("non-ASCII transfer ZIP member")
        directory = name.endswith(b"/")
        if (external != (DIR_EXTERNAL_ATTR if directory else FILE_EXTERNAL_ATTR)
                or (directory and (size != 0 or crc != 0))):
            raise ProjectIndexError("unrecognized transfer ZIP member type")
        rows.append((name, offset, size, crc))
    if pos != len(data):
        raise ProjectIndexError("unexpected data in transfer ZIP central metadata")
    return rows


def _local_header(stream, row, start, boundary):
    name, offset, size, crc = row
    data_at = offset + _LOCAL.size + len(name)
    if offset != start or data_at + size > boundary:
        raise ProjectIndexError("transfer ZIP member extents are not contiguous")
    (sig, version, flags, method, time, date, local_crc, packed, local_size,
     name_len, extra) = _LOCAL.unpack(_at(stream, offset, _LOCAL.size))
    if ((sig, version, flags, method, time, date) != (_LOCAL_SIG, _NEEDED, 0, ZIP_STORED, 0, _DOS_DATE)
            or local_crc != crc or packed != size or local_size != size
            or name_len != len(name) or extra or _exact(stream, name_len) != name):
        raise ProjectIndexError("transfer ZIP local header differs from central metadata")
    return data_at, data_at + size


def _open(stream, size, *, index_path, validate_index):
    count, central_size, central_at = _end(stream, size, index_path=index_path)
    rows = _central(_at(stream, central_at, central_size), count)
    if rows[0][0] != index_path.encode("ascii") or rows[0][2] == 0:
        raise ProjectIndexError(f"transfer ZIP must start with {index_path}")
    offset, next_at = _local_header(stream, rows[0], 0, central_at)
    raw = _at(stream, offset, rows[0][2])
    if crc32(raw) != rows[0][3]:
        raise ProjectIndexError("transfer ZIP index CRC differs")
    index = validate_index(raw)
    if len(index["entries"]) != count - 1:
        raise ProjectIndexError("transfer ZIP count differs from its index")
    for row, entry in zip(rows[1:], index["entries"]):
        if row[0] != entry["path"].encode("ascii") or row[2] != entry["size"]:
            raise ProjectIndexError("transfer ZIP member order or extent differs from its index")
        _, next_at = _local_header(stream, row, next_at, central_at)
    if next_at != central_at:
        raise ProjectIndexError("unexpected data before transfer ZIP central metadata")
    # Let stdlib provide read-only member streams, but require it to see the
    # identical exact set/offsets after the raw envelope has been bounded.
    archive = ZipFile(stream, "r", allowZip64=False)
    try:
        members = archive.infolist()
        if archive.comment or len(members) != count:
            raise ProjectIndexError("ZIP reader disagrees with verified transfer envelope")
        for item, (name, header_offset, extent, crc) in zip(members, rows):
            literal = name.decode("ascii")
            attributes = DIR_EXTERNAL_ATTR if literal.endswith("/") else FILE_EXTERNAL_ATTR
            if (item.orig_filename != literal or item.filename != literal
                    or item.header_offset != header_offset or item.file_size != extent
                    or item.compress_size != extent or item.CRC != crc
                    or item.date_time != ZIP_TIMESTAMP or item.flag_bits or item.compress_type != ZIP_STORED
                    or item.extra or item.comment or item.external_attr != attributes
                    or item.create_system != 3 or item.create_version != _NEEDED
                    or item.extract_version != _NEEDED or item.internal_attr):
                raise ProjectIndexError("ZIP reader disagrees with verified transfer envelope")
    except BaseException:
        archive.close()
        raise
    return archive, index, raw


def _check_transfer_archive(stream, size, *, index_path, validate_index):
    # Internal callers supply fixed file names and schemas, never external hooks.
    try:
        return _open(stream, size, index_path=index_path, validate_index=validate_index)
    except (BadZipFile, EOFError, OSError, UnicodeError):
        raise ProjectIndexError("invalid or unreadable transfer ZIP envelope") from None


def check_project_archive(stream, size: int) -> tuple[ZipFile, dict, bytes]:
    """Check the bounded review envelope and index; caller closes both streams."""
    return _check_transfer_archive(stream, size, index_path=INDEX_PATH, validate_index=validate_project_index)
