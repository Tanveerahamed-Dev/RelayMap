"""Copy exactly one anchored local evidence review and its direct saved runs."""

from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import re
import stat
from tempfile import TemporaryDirectory
from zipfile import BadZipFile, ZIP_STORED, ZipFile, ZipInfo

from .engine import encode
from .evidence_review import verify_saved_review
from .inventory import decode_json
from .project_index import (DIR_EXTERNAL_ATTR, FILE_EXTERNAL_ATTR, INDEX_PATH,
                            MAX_ARCHIVE_BYTES, MAX_ENTRIES, MAX_FILE_BYTES,
                            MAX_INDEX_BYTES, MAX_TOTAL_BYTES, ZIP_TIMESTAMP,
                            check_project_archive, validate_project_index)
from .storage import (_plain, inside_local_folder, local_folder, local_output,
                      local_read)


_INDEX = INDEX_PATH
_INDEX_LIMIT = MAX_INDEX_BYTES
_FILE_LIMIT = MAX_FILE_BYTES
_ARCHIVE_LIMIT = MAX_ARCHIVE_BYTES
_TOTAL_LIMIT = MAX_TOTAL_BYTES
_ENTRY_LIMIT = MAX_ENTRIES
_BLOCK = 1 << 20
_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
_FIXED_RUN = ("plan.json", "report.html", "snapshot.json", "snapshot.sha256")
_RUN_DIRS = ("journal", "raw", "tables")
_REVIEW_FILES = ("index.html", "request.json", "review.json")
_SCOPE = (
    "Local transfer of explicitly pinned saved evidence only. Pins check the exact bytes, "
    "not authenticity, confidentiality, source coverage, live network state or packet delivery. "
    "The archive is not encrypted and can contain original device replies and inventory."
)


def _pin(value, label):
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise ValueError(f"{label} requires an independently retained lowercase SHA-256")
    return value


def _new(path, *, zip_suffix=False):
    out = local_output(Path(path))
    if zip_suffix and out.suffix.casefold() != ".zip":
        raise ValueError("choose a new local .zip archive")
    try:
        out.lstat()
    except FileNotFoundError:
        return out
    raise ValueError("the transfer destination already exists")


def _outside(out, sources):
    if any(inside_local_folder(out, root) for root in sources):
        raise ValueError("choose a transfer destination outside the original evidence")


def _read(path, limit=_FILE_LIMIT, *, size=None):
    value = local_read(path, limit, expected=size)
    if not isinstance(value, bytes):
        raise ValueError("required transfer file missing or exceeds its bound")
    return value


def _anchored(value, pin, label):
    if sha256(value).hexdigest() != pin:
        raise ValueError(f"{label} differs from its expected SHA-256")
    return value


def _payload(data, entry):
    if len(data) != entry["size"] or sha256(data).hexdigest() != entry["sha256"]:
        raise ValueError("transfer payload differs from its file receipt")
    return data


def _write(path, data):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _direct_snapshot(root, pin):
    snapshot = decode_json(_anchored(_read(root/"snapshot.json"), pin, "snapshot"))
    modes = ("files", "toolkit")
    if (not isinstance(snapshot, dict) or type(snapshot.get("schema")) is not int or snapshot["schema"] != 3
            or snapshot.get("provider") or snapshot.get("controller")
            or snapshot.get("source") not in (*modes, "recovery")
            or snapshot.get("original_source", snapshot["source"]) not in modes):
        raise ValueError("transfer supports direct schema-3 files or toolkit snapshots only")
    return snapshot


def _run_files(root, pin):
    # Ask the verified manifest which exact objects it needed, never enumerate
    # the caller's saved run tree. Unrelated exports and scratch files stay put.
    snapshot = _direct_snapshot(root, pin)
    files = set(_FIXED_RUN)
    if "schedule" in snapshot:
        files.add("schedule.json")
    for number, device in enumerate(snapshot["devices"]):
        files.add(f"journal/{number}.json")
        # No session setup or API envelopes have a place in an offline files or
        # toolkit run. Replay already checked the proof/sidecar relationships.
        for result in device["results"]:
            key = result["dataset"]
            if result["sha256"] is not None:
                files.add(f"raw/{number}-{key}.bin")
            rows = result["rows"]
            if isinstance(rows, dict):
                files.update("tables/" + page["name"] for page in rows["pages"])
            if len(files) > _ENTRY_LIMIT:
                raise ValueError("too many evidence files for one transfer")
    return files


def _paths(sources, anchors):
    paths = {}
    for role, root in sources.items():
        paths[role+"/"] = (root, True)
        if role == "review":
            files = _REVIEW_FILES
        else:
            for folder in _RUN_DIRS:
                paths[f"{role}/{folder}/"] = (local_folder(root/folder, strict=True), True)
            files = _run_files(root, anchors[role])
        for rel in files:
            member = role+"/"+rel
            paths[member] = (root/PurePosixPath(rel), False)
        if len(paths) > _ENTRY_LIMIT:
            raise ValueError("too many evidence files for one transfer")
    return paths


def _index(paths, anchors):
    entries = []
    total = 0
    for name, (file, directory) in sorted(paths.items()):
        if directory:
            entry = {"path": name, "kind": "dir", "size": 0, "sha256": None}
        else:
            value = _read(file)
            total += len(value)
            if total > _TOTAL_LIMIT:
                raise ValueError("transfer payload exceeds 256 MiB")
            entry = {"path": name, "kind": "file", "size": len(value), "sha256": sha256(value).hexdigest()}
        entries.append(entry)
    raw = encode({"schema": 1, "kind": "relaymap_review_transfer", "anchors": anchors, "entries": entries})
    return validate_project_index(raw), raw


def _info(name, kind):
    info = ZipInfo(name, date_time=ZIP_TIMESTAMP)
    info.create_system = 3
    info.compress_type = ZIP_STORED
    info.external_attr = DIR_EXTERNAL_ATTR if kind == "dir" else FILE_EXTERNAL_ATTR
    return info


def _write_zip(path, index, raw, paths, *, index_path=_INDEX):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
        with ZipFile(stream, "w", compression=ZIP_STORED, allowZip64=False) as archive:
            archive.writestr(_info(index_path, "file"), raw)
            for entry in index["entries"]:
                name = entry["path"]
                file, directory = paths[name]
                data = b"" if directory else _payload(_read(file, size=entry["size"]), entry)
                archive.writestr(_info(name, entry["kind"]), data)
        stream.flush()
        os.fsync(stream.fileno())


@contextmanager
def _opened_archive(path, expected=None, *, private_copy=None):
    path = local_output(Path(path))
    if path.suffix.casefold() != ".zip":
        raise ValueError("choose a local .zip evidence transfer")
    original = path.lstat()
    if (not _plain(original) or not stat.S_ISREG(original.st_mode) or original.st_nlink != 1
            or not 22 <= original.st_size <= _ARCHIVE_LIMIT):
        raise ValueError("transfer archive is unavailable, unsafe or above its bound")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(original, opened) or opened.st_nlink != 1:
            raise ValueError("transfer archive changed while opening")
        remaining = original.st_size
        hashed = sha256()
        while remaining:
            block = stream.read(min(remaining, _BLOCK))
            if not block:
                raise ValueError("transfer archive changed while reading")
            remaining -= len(block)
            hashed.update(block)
            if private_copy is not None and private_copy.write(block) != len(block):
                raise ValueError("cannot write exact private transfer staging copy")
        pin = hashed.hexdigest()
        if expected is not None and pin != expected:
            raise ValueError("transfer archive digest mismatch")
        stream.seek(0)
        yield stream, original.st_size, pin
        current = os.fstat(stream.fileno())
        local_folder(path.parent, strict=True)
        if (not os.path.samestat(current, original) or current.st_nlink != 1
                or current.st_size != original.st_size or current.st_mtime_ns != original.st_mtime_ns
                or not os.path.samestat(current, path.lstat())):
            raise ValueError("transfer archive changed while reading")


def _extract(archive, index, staged):
    for entry in index["entries"]:
        member = entry["path"]
        path = staged/PurePosixPath(member)
        if entry["kind"] == "dir":
            path.mkdir(mode=0o700)
            continue
        with archive.open(member, "r") as source:
            data = source.read(entry["size"] + 1)
        _write(path, _payload(data, entry))


def _verify_payload_tree(root, index, *, index_present, index_path=_INDEX):
    # Only the three reviewed roles and their fixed-depth directories have
    # admissible children. Refuse unknown output without descending into it.
    branches = {"": {index_path} if index_present else set()}
    for entry in index["entries"]:
        name = entry["path"].rstrip("/")
        rel = PurePosixPath(name)
        parent = "" if rel.parent == PurePosixPath(".") else rel.parent.as_posix()
        branches[parent].add(rel.name)
        if entry["kind"] == "dir":
            branches[name] = set()
    for name, allowed in branches.items():
        folder = local_folder(root/PurePosixPath(name), strict=True)
        count = 0
        with os.scandir(folder) as items:
            for item in items:
                count += 1
                if count > len(allowed) or item.name not in allowed:
                    raise ValueError("transferred project has an unlisted file or folder")
        if count != len(allowed):
            raise ValueError("transferred project is missing a required file or folder")
    for entry in index["entries"]:
        if entry["kind"] == "file":
            _payload(_read(root/PurePosixPath(entry["path"]), size=entry["size"]), entry)
    return None


def _verify_tree(root, index, *, index_present):
    _verify_payload_tree(root, index, index_present=index_present)
    pins = index["anchors"]
    sources = {"review": root/"review", "current": root/"current"}
    if pins["baseline"] is not None:
        sources["baseline"] = root/"baseline"
    for role in ("current", "baseline"):
        if role in sources:
            _direct_snapshot(sources[role], pins[role])
    proof = verify_saved_review(sources["review"], sources["current"], before=sources.get("baseline"),
                                expected_review=pins["review"], expected_run=pins["current"],
                                expected_before=pins["baseline"])
    # Recompute the same include-list after verification; a validly pinned
    # attacker-authored index cannot silently add a similarly named payload.
    if set(_paths(sources, pins)) != {entry["path"] for entry in index["entries"]}:
        raise ValueError("transfer index does not name exactly the evidence needed for replay")
    return proof


def _summary(index, raw, proof, *, archive_pin=None, report=None):
    result = {"kind": "relaymap_review_transfer", "integrity": "verified", "scope": _SCOPE,
              "index_sha256": sha256(raw).hexdigest(), "counts": proof["counts"],
              "anchors": index["anchors"], "entries": len(index["entries"]),
              "bytes": sum(row["size"] for row in index["entries"])}
    if archive_pin is not None:
        result["archive_sha256"] = archive_pin
    if report is not None:
        result["report"] = str(report)
    return result


def _replay_zip(file, stage, expected, *, expected_index=None):
    try:
        with _opened_archive(file, expected) as (source, size, pin):
            archive, index, raw = check_project_archive(source, size)
            with archive:
                if expected_index is not None:
                    _anchored(raw, expected_index, "archived project index")
                _extract(archive, index, stage)
            proof = _verify_tree(stage, index, index_present=False)
    except (BadZipFile, EOFError, NotImplementedError):
        raise ValueError("invalid or incomplete evidence transfer archive") from None
    return index, raw, proof, pin


def build_project_transfer(review_folder, current_folder, archive_path, *, expected_review,
                           expected_current, baseline=None, expected_baseline=None):
    """Verify both explicit pins and an exact cold replay before creating a ZIP."""
    pins = {"review": _pin(expected_review, "saved review"),
            "current": _pin(expected_current, "current snapshot"), "baseline": None}
    if (baseline is None) != (expected_baseline is None):
        raise ValueError("supply the baseline folder and its separate SHA-256 together")
    out = _new(archive_path, zip_suffix=True)
    sources = {"review": local_folder(review_folder, strict=True),
               "current": local_folder(current_folder, strict=True)}
    if baseline is not None:
        sources["baseline"] = local_folder(baseline, strict=True)
        pins["baseline"] = _pin(expected_baseline, "baseline snapshot")
    _outside(out, tuple(sources.values()))
    for role, root in sources.items():
        if any(other != role and inside_local_folder(root, folder)
               for other, folder in sources.items()):
            raise ValueError("review and snapshot sources must be separate folders")
    # The original may include other harmless or private files; only the
    # exact explicit inputs enter the new transfer.
    _anchored(_read(sources["review"]/"review.json", 16 << 20), pins["review"], "saved review")
    for role in ("current", "baseline"):
        if role in sources:
            _direct_snapshot(sources[role], pins[role])
    verify_saved_review(sources["review"], sources["current"], before=sources.get("baseline"),
                        expected_review=pins["review"], expected_run=pins["current"],
                        expected_before=pins["baseline"])
    paths = _paths(sources, pins)
    index, raw = _index(paths, pins)
    with TemporaryDirectory(prefix=".relaymap-transfer-", dir=out.parent) as work:
        base = Path(work)
        pending = base/"verified.zip"
        staged = base/"staged"
        staged.mkdir(mode=0o700)
        _write_zip(pending, index, raw, paths)
        checked, readback, proof, archive_pin = _replay_zip(pending, staged, None)
        if checked != index or readback != raw:
            raise ValueError("new archive failed its staged replay")
        out = _new(out, zip_suffix=True)
        _outside(out, tuple(sources.values()))
        try:
            # A private original and an exclusive same-volume hard link make
            # a verified archive visible all at once and never overwrite.
            os.link(pending, out)
        except FileExistsError:
            raise ValueError("the transfer destination already exists") from None
        except OSError:
            raise ValueError("cannot publish exclusively; choose a local volume that supports hard links") from None
    return _summary(index, raw, proof, archive_pin=archive_pin)


def reopen_project_transfer(archive_path, output_folder, *, expected_archive, expected_index=None):
    """Bind the exact ZIP and optional creation index before extracting evidence."""
    pin = _pin(expected_archive, "transfer archive")
    index_pin = None if expected_index is None else _pin(expected_index, "archived project index")
    out = _new(output_folder)
    with TemporaryDirectory(prefix=".relaymap-transfer-", dir=out.parent) as work:
        staged = Path(work)
        index, raw, proof, actual = _replay_zip(Path(archive_path), staged, pin, expected_index=index_pin)
        out = _new(out)
        out.mkdir(mode=0o700)
        # Never erase or reuse an existing output. If the final copy is
        # interrupted, the new partial folder has no verified project.json.
        for entry in index["entries"]:
            rel = PurePosixPath(entry["path"])
            dest = out/rel
            if entry["kind"] == "dir":
                dest.mkdir(mode=0o700)
            else:
                _write(dest, _payload(_read(staged/rel, size=entry["size"]), entry))
        proof = _verify_tree(out, index, index_present=False)
        _write(out/_INDEX, raw)
        _anchored(_read(out/_INDEX, _INDEX_LIMIT), sha256(raw).hexdigest(), "transferred project index")
    return _summary(index, raw, proof, archive_pin=actual, report=out/"review"/"index.html")


def verify_project_transfer(folder, *, expected_index):
    """Reopen a complete moved project with no writes or original paths."""
    pin = _pin(expected_index, "transferred project index")
    source = local_folder(Path(folder), strict=True)
    raw = _anchored(_read(source/_INDEX, _INDEX_LIMIT), pin, "transferred project index")
    index = validate_project_index(raw)
    proof = _verify_tree(source, index, index_present=True)
    return _summary(index, raw, proof, report=source/"review"/"index.html")
