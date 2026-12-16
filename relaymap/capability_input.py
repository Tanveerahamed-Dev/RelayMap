"""Validate exact local snapshot pins before comparing observed capabilities."""

from pathlib import Path
import re

from .engine import digest, verify
from .inventory import decode_json, read_file
from .observed_capability import MAX_INPUTS, summarize_observed_capabilities
from .storage import inside_local_folder, local_folder, local_output, write_new_local_html


_MAX_MANIFEST = 64 << 10
_MAX_REPORT = 8 << 20
_MAX_TOTAL_INPUT_BYTES = 64 << 20
_SHA = re.compile(r"[0-9a-f]{64}")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,63}")


def _folder(parent, value):
    if (not isinstance(value, str) or not value or value.strip() != value or len(value) > 2048
            or any(ord(ch) < 32 or ch == '"' for ch in value)
            or value.startswith(("//", "\\\\"))
            or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", value) and not re.match(r"^[A-Za-z]:[/\\]", value)):
        raise ValueError("capability inputs must be explicitly chosen local snapshot folders")
    path = Path(value)
    if ".." in path.parts or path.drive and not path.is_absolute():
        raise ValueError("do not use parent segments or drive-relative paths in capability inputs")
    return local_folder(path if path.is_absolute() else parent / path, strict=True)


def compare_saved_capabilities(manifest_file, *, expected_manifest=None, report=None):
    """Read only the operator's explicit, SHA-256-pinned snapshots."""
    manifest_file = local_output(Path(manifest_file))
    parent = manifest_file.parent
    data = read_file(manifest_file, _MAX_MANIFEST)
    manifest_sha = digest(data)
    if expected_manifest is not None and expected_manifest != manifest_sha:
        raise ValueError("capability input manifest digest mismatch")
    record = decode_json(data)
    if (type(record) is not dict or record.keys() != {"schema", "snapshots"}
            or type(record["schema"]) is not int or record["schema"] != 1
            or type(record["snapshots"]) is not list or not 1 <= len(record["snapshots"]) <= MAX_INPUTS):
        raise ValueError("use a version 1 capability manifest with 1 to 24 local snapshot choices")
    wanted = []
    labels = set()
    for item in record["snapshots"]:
        if type(item) is not dict or item.keys() != {"label", "folder", "expected_sha256"}:
            raise ValueError("each capability input needs a label, folder and exact expected_sha256")
        label, sha = item["label"], item["expected_sha256"]
        if (not isinstance(label, str) or not _LABEL.fullmatch(label) or label != label.strip()
                or label.casefold() in labels or not isinstance(sha, str) or not _SHA.fullmatch(sha)):
            raise ValueError("use distinct capability labels and lowercase SHA-256 input pins")
        labels.add(label.casefold())
        wanted.append((label, _folder(parent, item["folder"]), sha))

    target = None
    if report is not None:
        target = local_output(Path(report))
        if target.suffix.lower() != ".html":
            raise ValueError("use a new local .html capability report path")
        if any(inside_local_folder(target, folder) for _, folder, _ in wanted):
            raise ValueError("save the capability report outside all input snapshot folders")
        if target == manifest_file:
            raise ValueError("save the capability report separately from the input manifest")

    inputs, verified = {}, {}
    result_pins = []
    remaining = _MAX_TOTAL_INPUT_BYTES
    for label, folder, sha in wanted:
        if folder not in verified:
            seal = read_file(folder / "snapshot.json", remaining)
            remaining -= len(seal)
            if digest(seal) != sha:
                raise ValueError("capability snapshot digest mismatch")
            verified[folder] = (sha, verify(folder, expected=sha))
        earlier_pin, snapshot = verified[folder]
        if earlier_pin != sha:
            raise ValueError("different pins supplied for the same capability input")
        inputs[label] = snapshot
        result_pins.append({"label": label, "snapshot": snapshot["id"], "sha256": sha})
    result = {
        **summarize_observed_capabilities(inputs), "input_pins": sorted(result_pins, key=lambda item: item["label"]),
        "input_manifest_sha256": manifest_sha, "expected_manifest_checked": expected_manifest is not None,
        "max_total_snapshot_manifest_bytes": _MAX_TOTAL_INPUT_BYTES,
    }

    if target is not None:
        from .capability_report import render_capability_report
        write_new_local_html(target, render_capability_report(result), source_folders=verified,
                             limit=_MAX_REPORT, outside_message="save the capability report outside all input snapshot folders")
    return result
