"""Bounded standard gzip JSON pages for high-volume tables.

A paged result remains iterable. Its compact manifest covers every page, and
replay compares canonical *decompressed* bytes with a fresh parse of the CLI.
"""

import base64
import gzip
import hashlib
import io
import json
import operator
import os
import zlib
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from itertools import islice
from pathlib import Path

from .inventory import read_file
from .routing import prefix, selectors, terminal_route
from .scopes import name_of

PAGED = frozenset({"arp", "mac", "routes", "route_detail", "ipv6_neighbors",
                   "fib", "cef_detail", "forwarding_adjacency"})
INLINE_ROWS = 512
PAGE_ROWS = 1024
MAX_PAGE = 8 << 20
MAX_PACKED = MAX_PAGE + (64 << 10)


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _serialize(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, ensure_ascii=True,
                      separators=(",", ":")).encode("ascii")


def _compress(raw):
    stream = io.BytesIO()
    with gzip.GzipFile(fileobj=stream, mode="wb", compresslevel=5, mtime=0) as out:
        out.write(raw)
    return stream.getvalue()


def _expand(data):
    try:
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        raw = decoder.decompress(data, MAX_PAGE + 1)
    except zlib.error:
        raise ValueError("invalid table page") from None
    if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail or len(raw) > MAX_PAGE:
        raise ValueError("invalid table page boundary")
    return raw


def _write(path, data):
    with path.open("xb") as target:
        target.write(data)
        target.flush()
        os.fsync(target.fileno())


def route_index(platform, row, position):
    net = prefix(platform, row)
    if net.version != 4:
        return None
    hops, ports = selectors(platform, row)
    return [position, int(net.network_address), net.prefixlen, row.get("vrf"),
            hops, ports, row.get("nexthop_vrf"), terminal_route(platform, row)]


@dataclass(frozen=True)
class Page:
    name: str
    length: int
    rows: int
    sha256: str
    uncompressed: int
    content_sha256: str


class PagedRows(Sequence):
    """Paths are derived from the validated plan and ordinal, never the manifest."""

    def __init__(self, directory, pages):
        self._directory = directory
        self._pages = tuple(pages)
        self._count = sum(page.rows for page in self._pages)

    def __len__(self):
        return self._count

    def __eq__(self, other):
        if not isinstance(other, PagedRows):
            return NotImplemented
        return self._pages == other._pages

    @property
    def byte_count(self):
        return sum(page.uncompressed for page in self._pages)

    def manifest(self):
        return {"format": "gzip-json", "length": self._count,
                "pages": [asdict(page) for page in self._pages]}

    def _bytes(self, page):
        packed = read_file(self._directory / page.name, page.length)
        if len(packed) != page.length or _digest(packed) != page.sha256:
            raise ValueError("table page digest mismatch")
        return packed

    def _load(self, page):
        raw = _expand(self._bytes(page))
        if _digest(raw) != page.content_sha256 or len(raw) != page.uncompressed:
            raise ValueError("table content differs from verified rows")
        return json.loads(raw)["rows"]

    def __iter__(self):
        for block in self._pages:
            yield from self._load(block)

    def __getitem__(self, index):
        if isinstance(index, slice):
            start, stop, step = index.indices(self._count)
            if step != 1:
                return [self[i] for i in range(start, stop, step)]
            if start >= stop:
                return []
            rows = []
            for block in range(start // PAGE_ROWS, (stop - 1) // PAGE_ROWS + 1):
                first = block * PAGE_ROWS
                rows.extend(self._load(self._pages[block])[max(0, start-first):stop-first])
            return rows
        index = operator.index(index)
        if index < 0:
            index += self._count
        if index < 0 or index >= self._count:
            raise IndexError("table row out of range")
        return self._load(self._pages[index // PAGE_ROWS])[index % PAGE_ROWS]

    def copy_to(self, directory):
        for page in self._pages:
            _write(directory / page.name, self._bytes(page))
        return PagedRows(directory, self._pages)

    def embedded(self):
        return {"length": self._count, "blocks": [
            {"gzip": base64.b64encode(self._bytes(page)).decode("ascii"),
             "size": page.uncompressed, "count": page.rows} for page in self._pages]}


def compact(directory: Path, index: int, record, *, create: bool):
    """Replace only large, approved tables after a complete, validated parse."""
    for result in record["results"]:
        rows = result["rows"]
        key = result["dataset"]
        if (key not in PAGED and not name_of(key)) or len(rows) <= INLINE_ROWS:
            continue
        if result["status"] != "ok":
            raise ValueError("cannot page a failed result")
        if isinstance(rows, PagedRows):
            if not create:
                raise ValueError("expected a fresh parse for verification")
            result["rows"] = rows.copy_to(directory)
            continue
        entries = []
        iterator = iter(rows)
        for offset in range(0, len(rows), PAGE_ROWS):
            part = list(islice(iterator, PAGE_ROWS))
            contents = {"rows": part}
            if key in {"routes", "route_detail"} or name_of(key):
                contents["route_index"] = [entry for pos, row in enumerate(part, offset + 1)
                                           if (entry := route_index(record["platform"], row, pos)) is not None]
            raw = _serialize(contents)
            if len(raw) > MAX_PAGE:
                raise ValueError("table page exceeds storage limit")
            name = f"{index}-{key}-{offset // PAGE_ROWS}.json.gz"
            if create:
                packed = _compress(raw)
                if len(packed) > MAX_PACKED:
                    raise ValueError("compressed page exceeds storage limit")
                _write(directory / name, packed)
            else:
                packed = read_file(directory / name, MAX_PACKED)
                if _expand(packed) != raw:
                    raise ValueError("table page differs from replay")
            entries.append(Page(name, len(packed), len(part), _digest(packed), len(raw), _digest(raw)))
        result["rows"] = PagedRows(directory, entries)
    return record


def manifest_value(value):
    if isinstance(value, PagedRows):
        return value.manifest()
    raise TypeError("unsupported snapshot value")
