"""Closed, offline transfer-envelope checks using only invented local bytes."""

from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
import stat
from struct import pack_into
import unittest
from unittest.mock import patch
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

from relaymap.engine import encode
from relaymap.project_index import (
    DIR_EXTERNAL_ATTR, FILE_EXTERNAL_ATTR, INDEX_PATH, MAX_ARCHIVE_BYTES, MAX_CENTRAL_BYTES,
    MAX_ENTRIES, MAX_FILE_BYTES, MAX_INDEX_BYTES, MAX_TOTAL_BYTES, ZIP_TIMESTAMP,
    ProjectIndexError, check_project_archive, validate_project_index,
)


def _digest(body):
    return sha256(body).hexdigest()


def _fixture(*, baseline=False, raw=b"recorded data\n"):
    roles = ("current", "baseline") if baseline else ("current",)
    payload = {"review/": None, "review/index.html": b"<p>Example review</p>",
               "review/request.json": b'{"example":1}\n', "review/review.json": b'{"example":2}\n'}
    for role in roles:
        for folder in ("", "journal/", "raw/", "tables/"):
            payload[f"{role}/{folder}"] = None
        for name in ("plan.json", "report.html", "snapshot.json", "snapshot.sha256"):
            payload[f"{role}/{name}"] = f"example {role} {name}\n".encode("ascii")
    payload.update({"current/raw/0-routes.BLUE.bin": raw, "current/journal/0.json": b"{}",
                    "current/tables/0-routes.BLUE-0.json.gz": b"synthetic layout only",
                    "current/tables/0-routes.BLUE-1.json.gz": b"more layout only",
                    "current/schedule.json": b'{}'})
    rows = [
        {"path": name, "kind": "dir", "size": 0, "sha256": None}
        if body is None else _entry(name, body)
        for name, body in sorted(payload.items())
    ]
    return {
        "schema": 1, "kind": "relaymap_review_transfer",
        "anchors": {"review": _digest(payload["review/review.json"]),
                    "current": _digest(payload["current/snapshot.json"]),
                    "baseline": _digest(payload["baseline/snapshot.json"]) if baseline else None},
        "entries": rows,
    }, payload


def _entry(name, body=b""):
    return {"path": name, "kind": "file", "size": len(body), "sha256": _digest(body)}


def _archive(index, payload, *, names=None, setting=None, comment=b"", index_body=None):
    stream = BytesIO()
    if names is None:
        names = tuple(item["path"] for item in index["entries"])
    bodies = {INDEX_PATH: encode(index) if index_body is None else index_body, **payload}
    with ZipFile(stream, "w", compression=ZIP_STORED, allowZip64=False) as writer:
        writer.comment = comment
        for name in (INDEX_PATH, *names):
            item = ZipInfo(name, ZIP_TIMESTAMP)
            item.create_system = 3
            item.external_attr = DIR_EXTERNAL_ATTR if name.endswith("/") else FILE_EXTERNAL_ATTR
            item.compress_type = ZIP_STORED
            if setting is not None:
                setting(item)
            writer.writestr(item, bodies.get(name) or b"")
    return stream.getvalue()


def _modified(data, offset, form, value):
    altered = bytearray(data)
    pack_into(form, altered, offset, value)
    return bytes(altered)


def _row(index, name):
    return next(item for item in index["entries"] if item["path"] == name)


class _ReadAudit(BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.reads = []

    def read(self, n=-1):
        self.reads.append((self.tell(), n))
        return super().read(n)


class TransferIndexTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("transfer tests are offline")))

    def test_deterministic_exact_zip_writer_and_caller_owned_reader(self):
        for pinned_baseline in (False, True):
            with self.subTest(baseline=pinned_baseline):
                index, payload = _fixture(baseline=pinned_baseline)
                data = _archive(index, payload)
                self.assertEqual(_archive(index, payload), data)
                with BytesIO(data) as stream:
                    archive, decoded, index_raw = check_project_archive(stream, len(data))
                    with archive:
                        self.assertEqual(decoded, index)
                        self.assertEqual(index_raw, encode(index))
                        self.assertEqual(archive.namelist(),
                                         [INDEX_PATH, *(item["path"] for item in index["entries"])])
                        for member, expected in payload.items():
                            self.assertEqual(archive.read(member), expected or b"")
                    self.assertFalse(stream.closed)

    def test_only_closed_canonical_ascii_schema_and_anchor_bindings(self):
        index, _ = _fixture(baseline=True)
        raw = encode(index)
        self.assertEqual(validate_project_index(raw), index)
        for bad in (raw[:-1], b"\xef\xbb\xbf" + raw, b" " + raw,
                    raw.replace(b'"schema":1', b'"schema":1,"schema":1'),
                    raw.replace(b'"schema":1', b'"schema":true'),
                    raw.replace(b'"schema":1', b'"schema":1.0'),
                    raw.replace(b'"schema":1', b'"schema":NaN'),
                    raw.replace(b'current/raw/', b'current/r\\u0061w/'),
                    json.dumps(index, indent=2).encode("ascii"),
                    b"[" * 20000 + b"]" * 20000,
                    b" " * (MAX_INDEX_BYTES + 1),
                    bytearray(raw), b'{"label":"\xc3\xa9"}'):
            with self.subTest(input_prefix=repr(bad[:30])):
                with self.assertRaises(ProjectIndexError):
                    validate_project_index(bad)
        for role, path in (("review", "review/review.json"), ("current", "current/snapshot.json"),
                           ("baseline", "baseline/snapshot.json")):
            with self.subTest(role=role):
                wrong = deepcopy(index)
                _row(wrong, path)["sha256"] = "1" * 64
                with self.assertRaisesRegex(ProjectIndexError, "anchor"):
                    validate_project_index(encode(wrong))
        for wrong in (None, "", "A" * 64, "a" * 63, True):
            with self.subTest(current_pin=wrong):
                bad = deepcopy(index)
                bad["anchors"]["current"] = wrong
                with self.assertRaises(ProjectIndexError):
                    validate_project_index(encode(bad))
        unexpected = deepcopy(index)
        unexpected["anchors"]["former"] = None
        with self.assertRaises(ProjectIndexError):
            validate_project_index(encode(unexpected))

    def test_required_explicit_folders_and_optional_slot_have_no_substitute(self):
        index, _ = _fixture(baseline=True)
        required = [item["path"] for item in index["entries"] if item["kind"] == "dir"]
        required.extend(("review/index.html", "review/request.json", "current/report.html",
                         "current/plan.json", "current/snapshot.sha256", "baseline/snapshot.json"))
        for removed in required:
            with self.subTest(removed=removed):
                wrong = deepcopy(index)
                wrong["entries"] = [entry for entry in wrong["entries"] if entry["path"] != removed]
                with self.assertRaises(ProjectIndexError):
                    validate_project_index(encode(wrong))
        for wrong in ({"kind": "file", "sha256": "1" * 64}, {"sha256": "1" * 64},
                      {"size": 1}, {"size": False}):
            with self.subTest(wrong=wrong):
                off = deepcopy(index)
                _row(off, "current/tables/").update(wrong)
                with self.assertRaises(ProjectIndexError):
                    validate_project_index(encode(off))
        off = deepcopy(index)
        off["anchors"]["baseline"] = None
        with self.assertRaises(ProjectIndexError):
            validate_project_index(encode(off))
        small, _ = _fixture()
        small["anchors"]["baseline"] = index["anchors"]["baseline"]
        with self.assertRaises(ProjectIndexError):
            validate_project_index(encode(small))

    def test_exact_member_grammar_not_windows_aliases_or_case_collisions(self):
        index, _ = _fixture()
        good = ("current/raw/4095-lldp.bin", "current/raw/1-routes.Corp-Blue_8.bin",
                "current/tables/4095-routes.Corp-Blue_8-999999.json.gz", "current/journal/4095.json")
        bad = ("Review/other.txt", "review/subdir/readme.txt", "current/raw\\2-version.bin",
               "current/raw/ 2-version.bin", "current/raw/2-vérsion.bin",
               "current/raw/2-version.bin ", "current/raw/0-routes.blue.bin",  # fixed BLUE alias
               "current/raw/2-routes..BLUE.bin", "current/raw/01-routes.BLUE.bin",
               "current/raw/4096-version.bin", "current/raw/9-_version.bin",
               "current/raw/9-version\x00.bin", "/current/raw/9-version.bin",
               "current/raw/9-version.bin/extra.txt", "current/raw/9-version:copy.bin",
               "current/tables/9-version-001.json.gz", "current/journal/9.txt",
               "current/tables/9-version-1000000.json.gz", "current/raw/9-" + "A" * 128 + ".bin",
               "current/journal//9.json", "current/journal/./9.json", "current/Future.json",
               "baseline/raw/9-version.bin", "current/raw/0-routes.BLUE.bin")
        for specimen in good:
            with self.subTest(specimen=specimen):
                test = deepcopy(index)
                test["entries"] = sorted([*test["entries"], _entry(specimen)], key=lambda item: item["path"])
                self.assertEqual(validate_project_index(encode(test)), test)
        for specimen in bad:
            with self.subTest(specimen=specimen):
                test = deepcopy(index)
                test["entries"] = sorted([*test["entries"], _entry(specimen)], key=lambda item: item["path"])
                with self.assertRaises(ProjectIndexError):
                    validate_project_index(encode(test))
        reversed_index = {**index, "entries": list(reversed(index["entries"]))}
        with self.assertRaises(ProjectIndexError):
            validate_project_index(encode(reversed_index))

    def test_exact_entry_file_and_combined_size_limits_without_large_files(self):
        index, _ = _fixture()
        for number in range(MAX_ENTRIES - len(index["entries"])):
            index["entries"].append(_entry(f"current/raw/{number}-interfaces.bin"))
        index["entries"].sort(key=lambda item: item["path"])
        self.assertEqual(len(validate_project_index(encode(index))["entries"]), MAX_ENTRIES)
        index["entries"].append(_entry("current/raw/4095-interfaces.bin"))
        index["entries"].sort(key=lambda item: item["path"])
        with self.assertRaisesRegex(ProjectIndexError, "count"):
            validate_project_index(encode(index))
        index, _ = _fixture()
        for size in (True, -1, MAX_FILE_BYTES + 1, "8", 8.0, None):
            with self.subTest(size=size):
                wrong = deepcopy(index)
                _row(wrong, "current/plan.json")["size"] = size
                with self.assertRaises(ProjectIndexError):
                    validate_project_index(encode(wrong))
        for i, row in enumerate(entry for entry in index["entries"] if entry["kind"] == "file"):
            row["size"] = MAX_FILE_BYTES if i in (0, 1) else MAX_TOTAL_BYTES - 2 * MAX_FILE_BYTES if i == 2 else 0
        self.assertEqual(validate_project_index(encode(index)), index)
        _row(index, "review/index.html")["size"] += 1
        with self.assertRaisesRegex(ProjectIndexError, "total"):
            validate_project_index(encode(index))

    def test_zip_directory_flags_and_archive_extent_hold_before_zip_reader(self):
        index, payload = _fixture()
        normal = _archive(index, payload)
        end = len(normal) - 22
        wrong = (
            normal[:-1], normal+b"footer", b"\x00"+normal,
            _archive(index, payload, comment=b"unsupported archival comment"),
            _modified(normal, end+4, "<H", 1),  # archive disk
            _modified(normal, end+6, "<H", 1),  # directory disk
            _modified(normal, end+8, "<H", 1),  # entries here do not equal total
            _modified(normal, end+10, "<H", MAX_ENTRIES + 2),
            _modified(normal, end+12, "<I", MAX_CENTRAL_BYTES + 1),
            _modified(normal, end+16, "<I", 123),
            _modified(normal, end+20, "<H", 1),
        )
        with patch("relaymap.project_index.ZipFile", side_effect=AssertionError("ZIP parser too early")):
            for n, data in enumerate(wrong):
                with self.subTest(control=n):
                    with self.assertRaises(ProjectIndexError):
                        check_project_archive(BytesIO(data), len(data))
            for declared in (True, -1, 21, MAX_ARCHIVE_BYTES + 1, len(normal) - 1):
                with self.subTest(declared=declared):
                    with self.assertRaises(ProjectIndexError):
                        check_project_archive(BytesIO(normal), declared)

    def test_zip_writer_metadata_and_member_order_must_match_index(self):
        index, payload = _fixture()
        intended = [entry["path"] for entry in index["entries"]]
        variants = [
            _archive(index, payload, names=intended[:-1]),
            _archive(index, payload, names=[*intended[1:], intended[0]]),
            _archive(index, payload, names=[*intended, "current/raw/7-version.bin"]),
            _archive(index, payload, names=[*intended[:-1], "review/review.JSON"]),
            _archive(index, payload, index_body=encode(index)[:-1]),
            _archive(index, {**payload, "review/index.html": b"one more byte"}),
        ]
        for field, value in (("compress_type", ZIP_DEFLATED), ("create_system", 0),
                             ("external_attr", (stat.S_IFLNK | 0o600) << 16),
                             ("external_attr", FILE_EXTERNAL_ATTR | 1),
                             ("date_time", (2025, 1, 1, 0, 0, 0)),
                             ("extra", b"\x99\x99\x00\x00"), ("comment", b"local note"),
                             ("internal_attr", 1), ("create_version", 45), ("extract_version", 45)):
            variants.append(_archive(index, payload, setting=lambda item:
                            setattr(item, field, value) if item.filename == "review/index.html" else None))
        variants.append(_archive(index, {**payload, "current/journal/": b"should be empty"}))
        with patch("relaymap.project_index.ZipFile", side_effect=AssertionError("ZIP parser too early")):
            for n, data in enumerate(variants):
                with self.subTest(control=n):
                    with self.assertRaises(ProjectIndexError):
                        check_project_archive(BytesIO(data), len(data))

    def test_local_header_equality_crc_and_extents_checked_before_reader(self):
        index, payload = _fixture()
        normal = _archive(index, payload)
        with ZipFile(BytesIO(normal)) as zf:
            header = zf.getinfo("current/raw/0-routes.BLUE.bin").header_offset
        end = len(normal) - 22
        central = int.from_bytes(normal[end+16:end+20], "little")
        with patch("relaymap.project_index.ZipFile", side_effect=AssertionError("ZIP parser too early")):
            for offset, form, value in (
                (header+4, "<H", 45),  # needed version
                (header+6, "<H", 0x800),  # UTF-8 flag not writer-produced for ASCII content
                (header+8, "<H", ZIP_DEFLATED),  # local method
                (header+10, "<H", 12),  # local timestamp
                (header+14, "<I", 1),  # local CRC
                (header+18, "<I", 1),  # local packed size
                (header+22, "<I", 1),  # local evidence extent
                (header+26, "<H", 1),  # local name length
                (header+28, "<H", 7),  # local extra byte count
                (header+30, "<B", ord("b")),  # local file label differs
                (central+42, "<I", 1),  # first central local header offset
                (30+len(INDEX_PATH), "<B", ord("X")),  # raw index CRC mismatch
            ):
                with self.subTest(offset=offset):
                    with self.assertRaises(ProjectIndexError):
                        check_project_archive(BytesIO(_modified(normal, offset, form, value)), len(normal))

    def test_no_nonindex_payload_reads_and_no_payload_sha_claim(self):
        name = "current/raw/0-routes.BLUE.bin"
        index, payload = _fixture(raw=b"R" * (300 << 10))
        data = _archive(index, payload)
        with ZipFile(BytesIO(data)) as zf:
            offset = zf.getinfo(name).header_offset + 30 + len(name)
        stream = _ReadAudit(data)
        reader, result, _ = check_project_archive(stream, len(data))
        with reader:
            self.assertEqual(result, index)
            self.assertFalse(any(start < offset + len(payload[name]) and
                                 (n < 0 or start + n > offset) for start, n in stream.reads))
            self.assertEqual(reader.read(name), payload[name])

        # A ZIP envelope check is not the caller's payload digest validation.
        # Use two independently authored equal-length bodies to control that boundary.
        shape_only = _archive(index, {**payload, name: b"Q" * len(payload[name])})
        reader, result, _ = check_project_archive(BytesIO(shape_only), len(shape_only))
        with reader:
            self.assertNotEqual(_digest(reader.read(name)), _row(result, name)["sha256"])
        self.assertEqual(index["anchors"], result["anchors"])

        # The stdlib reader still applies its own CRC when opening payload data.
        changed = _modified(data, offset, "<B", ord("X"))
        reader, _, _ = check_project_archive(BytesIO(changed), len(changed))
        with reader, self.assertRaises(BadZipFile):
            reader.read(name)


if __name__ == "__main__":
    unittest.main()
