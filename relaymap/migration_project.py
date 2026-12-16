"""Portable pinned migration worksheet projects, not evidence reviews."""

from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from zipfile import BadZipFile

from .engine import encode
from .migration_project_index import (INDEX_PATH, KIND, WORKSHEET_LIMITS,
                                      check_migration_project_archive, validate_migration_project_index)
from .migration_worksheet import MAX_PLAN_BYTES
from .migration_worksheet_csv import render_migration_worksheet_csv
from .migration_worksheet_entry import compare_saved_migration_plan
from .migration_worksheet_report import render_migration_worksheet
from .project_index import MAX_ENTRIES, MAX_INDEX_BYTES, MAX_TOTAL_BYTES
from .project_transfer import (_RUN_DIRS, _anchored, _direct_snapshot, _extract, _new, _opened_archive,
                               _outside, _payload, _pin, _read, _run_files, _verify_payload_tree,
                               _write, _write_zip)
from .storage import inside_local_folder, local_folder, local_output


_SCOPE = (
    "Private unencrypted worksheet replay. The two saved snapshot roles, reviewed plan and "
    "generated receipt are independently bound to exact bytes. A held row stays held. "
    "No network, physical landing or cutover decision is established. Original raw replies "
    "and inventory are included; this is not an anonymizing or sharing workflow."
)
_ROLES = ("source", "target")


def _digest(data):
    return sha256(data).hexdigest()


def _sources(source, target, source_pin, target_pin):
    paths = {role: local_folder(Path(value), strict=True)
             for role, value in zip(_ROLES, (source, target), strict=True)}
    left, right = (paths[k] for k in _ROLES)
    if (source_pin == target_pin or left.samefile(right)
            or inside_local_folder(left, right) or inside_local_folder(right, left)):
        raise ValueError("worksheet project requires distinct, non-nested source and target snapshots")
    return paths


def _render(sources, plan, pins):
    # Reject provider/remote histories before invoking the existing worksheet
    # reader. Both plan/pin roles and saved snapshot replay are checked there.
    for role in _ROLES:
        _direct_snapshot(sources[role], pins[role])
    data = compare_saved_migration_plan(
        sources["source"], sources["target"], plan, source_expected=pins["source"],
        target_expected=pins["target"], expected_plan=pins["plan"],
    )
    rendered = {"receipt.json": encode(data), "index.html": render_migration_worksheet(data),
                "worksheet.csv": render_migration_worksheet_csv(data)}
    if any(not value or len(value) > WORKSHEET_LIMITS[name] for name, value in rendered.items()):
        raise ValueError("worksheet project export exceeds its report bound")
    return data, rendered


def _paths(sources, worksheet, anchors):
    # Include only replay inputs, not unrelated exports or tool history.
    paths = {"worksheet/": (worksheet, True)}
    for name in WORKSHEET_LIMITS:
        paths["worksheet/" + name] = (worksheet / name, False)
    for role, root in sources.items():
        paths[role + "/"] = (root, True)
        for folder in _RUN_DIRS:
            paths[f"{role}/{folder}/"] = (local_folder(root / folder, strict=True), True)
        for name in _run_files(root, anchors[role]):
            paths[f"{role}/{name}"] = (root / PurePosixPath(name), False)
        if len(paths) > MAX_ENTRIES:
            raise ValueError("too many evidence files for one worksheet project")
    return paths


def _index(paths, anchors):
    total = 0
    rows = []
    for name, (path, is_directory) in sorted(paths.items()):
        if is_directory:
            item = {"path": name, "kind": "dir", "size": 0, "sha256": None}
        else:
            if name.startswith("worksheet/"):
                value = _read(path, WORKSHEET_LIMITS[path.name])
            else:
                value = _read(path)
            total += len(value)
            if total > MAX_TOTAL_BYTES:
                raise ValueError("worksheet project payload exceeds 256 MiB")
            item = {"path": name, "kind": "file", "size": len(value), "sha256": _digest(value)}
        rows.append(item)
    raw = encode({"schema": 1, "kind": KIND, "anchors": anchors, "entries": rows})
    return validate_migration_project_index(raw), raw


def _verify_tree(root, index, *, index_present):
    _verify_payload_tree(root, index, index_present=index_present, index_path=INDEX_PATH)
    anchors = index["anchors"]
    sources = _sources(root / "source", root / "target", anchors["source"], anchors["target"])
    worksheet = local_folder(root / "worksheet", strict=True)
    _anchored(_read(worksheet / "plan.json", MAX_PLAN_BYTES), anchors["plan"], "worksheet plan")
    data, rendered = _render(sources, worksheet / "plan.json", anchors)
    _anchored(rendered["receipt.json"], anchors["receipt"], "regenerated worksheet receipt")
    for name, body in rendered.items():
        if _read(worksheet / name, WORKSHEET_LIMITS[name]) != body:
            raise ValueError(f"worksheet {name} differs from independent regeneration")
    if set(_paths(sources, worksheet, anchors)) != {row["path"] for row in index["entries"]}:
        raise ValueError("worksheet index does not name exactly the replay files")
    return data


def _replay_copy(path, staged, expected):
    """Hash the caller's bounded stream once and parse only its private mirror."""
    copy = staged.parent / "archive-copy.zip"
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        with os.fdopen(os.open(copy, flags, 0o600), "w+b") as mirror:
            with _opened_archive(path, expected, private_copy=mirror) as (_, size, actual):
                mirror.flush()
                os.fsync(mirror.fileno())
            archive, index, raw = check_migration_project_archive(mirror, size)
            with archive:
                _extract(archive, index, staged)
            proof = _verify_tree(staged, index, index_present=False)
    except (BadZipFile, EOFError, NotImplementedError):
        raise ValueError("invalid or incomplete worksheet project archive") from None
    return index, raw, proof, actual


def _summary(index, raw, proof, *, archive=None, root=None):
    result = {"kind": KIND, "integrity": "verified", "scope": _SCOPE,
              "worksheet_status": proof["status"], "counts": proof["counts"],
              "anchors": index["anchors"], "index_sha256": _digest(raw),
              "entries": len(index["entries"]), "bytes": sum(row["size"] for row in index["entries"])}
    if archive is not None:
        result["archive_sha256"] = archive
    if root is not None:
        result.update(report=str(root / "worksheet" / "index.html"),
                      csv=str(root / "worksheet" / "worksheet.csv"),
                      receipt=str(root / "worksheet" / "receipt.json"))
    return result


def _publish_exclusive(pending, target):
    try:
        os.link(pending, target)
    except FileExistsError:
        raise ValueError("the worksheet project destination already exists") from None
    except OSError:
        raise ValueError("cannot publish exclusively; choose a local volume that supports hard links") from None


def export_migration_project(source, target, plan, output, *, source_expected, target_expected,
                             expected_plan, expected_receipt=None):
    """Build a new exact ZIP from reviewed independent saved input roles."""
    pins = {"source": _pin(source_expected, "saved source snapshot"),
            "target": _pin(target_expected, "saved target snapshot"),
            "plan": _pin(expected_plan, "migration plan")}
    receipt = None if expected_receipt is None else _pin(expected_receipt, "canonical worksheet receipt")
    sources = _sources(source, target, pins["source"], pins["target"])
    out = _new(output, zip_suffix=True)
    _outside(out, tuple(sources.values()))
    plan_bytes = _anchored(_read(local_output(Path(plan)), MAX_PLAN_BYTES), pins["plan"], "migration plan")
    with TemporaryDirectory(prefix=".relaymap-worksheet-", dir=out.parent) as work:
        base = Path(work)
        rendered = base / "build"
        staged = base / "replay"
        pending = base / "new.zip"
        rendered.mkdir(mode=0o700)
        staged.mkdir(mode=0o700)
        plan_path = rendered / "plan.json"
        _write(plan_path, plan_bytes)
        _, payloads = _render(sources, plan_path, pins)
        pins["receipt"] = _digest(payloads["receipt.json"])
        if receipt is not None:
            _anchored(payloads["receipt.json"], receipt, "regenerated worksheet receipt")
        for name, body in payloads.items():
            _write(rendered / name, body)
        paths = _paths(sources, rendered, pins)
        index, raw = _index(paths, pins)
        _write_zip(pending, index, raw, paths, index_path=INDEX_PATH)
        checked, readback, proof, archive = _replay_copy(pending, staged, None)
        if checked != index or readback != raw:
            raise ValueError("new worksheet archive failed staged replay")
        out = _new(out, zip_suffix=True)
        _outside(out, tuple(sources.values()))
        _publish_exclusive(pending, out)
    return _summary(index, raw, proof, archive=archive)


def reopen_migration_project(archive, output, *, expected_archive):
    """Replay from a privately copied exact ZIP, then write a fresh folder."""
    pin = _pin(expected_archive, "worksheet project archive")
    out = _new(output)
    with TemporaryDirectory(prefix=".relaymap-worksheet-", dir=out.parent) as work:
        staged = Path(work) / "replay"
        staged.mkdir(mode=0o700)
        index, raw, _, actual = _replay_copy(Path(archive), staged, pin)
        out = _new(out)
        out.mkdir(mode=0o700)
        for entry in index["entries"]:
            relative = PurePosixPath(entry["path"])
            target = out / relative
            if entry["kind"] == "dir":
                target.mkdir(mode=0o700)
            else:
                _write(target, _payload(_read(staged / relative, size=entry["size"]), entry))
        proof = _verify_tree(out, index, index_present=False)
        # Write and check the complete index privately. Only link it into the
        # new destination after the final folder independently replays.
        pending_index = Path(work) / INDEX_PATH
        _write(pending_index, raw)
        _anchored(_read(pending_index, MAX_INDEX_BYTES), _digest(raw), "worksheet project index")
        _publish_exclusive(pending_index, out / INDEX_PATH)
    return _summary(index, raw, proof, archive=actual, root=out)


def verify_migration_project(folder, *, expected_index):
    """Reopen a moved full directory read-only using the independently kept index digest."""
    pin = _pin(expected_index, "worksheet project index")
    root = local_folder(Path(folder), strict=True)
    raw = _anchored(_read(root / INDEX_PATH, MAX_INDEX_BYTES), pin, "worksheet project index")
    index = validate_migration_project_index(raw)
    proof = _verify_tree(root, index, index_present=True)
    return _summary(index, raw, proof, root=root)
