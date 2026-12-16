"""Bounded manifest for the separate saved migration worksheet transfer."""

from .engine import encode
from .inventory import decode_json
from .migration_worksheet import MAX_PLAN_BYTES
from .project_index import (MAX_ENTRIES, MAX_FILE_BYTES, MAX_INDEX_BYTES, MAX_TOTAL_BYTES,
                            ProjectIndexError, _RUN_DIRS, _RUN_FILES, _check_transfer_archive,
                            _digest, _file_allowed, _keys)


INDEX_PATH = "worksheet-project.json"
KIND = "relaymap_migration_transfer"
_ROLES = ("source", "target")
WORKSHEET_LIMITS = {"plan.json": MAX_PLAN_BYTES, "receipt.json": 8 << 20,
                    "index.html": 2 << 20, "worksheet.csv": 512 << 10}
ANCHOR_FILES = {"source": "source/snapshot.json", "target": "target/snapshot.json",
                "plan": "worksheet/plan.json", "receipt": "worksheet/receipt.json"}
_DIRS = ({"worksheet/"} | {f"{role}/" for role in _ROLES}
         | {f"{role}/{part}/" for role in _ROLES for part in _RUN_DIRS})
_FILES = ({f"worksheet/{name}" for name in WORKSHEET_LIMITS}
          | {f"{role}/{name}" for role in _ROLES for name in _RUN_FILES})
_REQUIRED = _DIRS | _FILES


def validate_migration_project_index(raw):
    """Validate exact private complete evidence closure before any extraction."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_INDEX_BYTES or not raw.isascii():
        raise ProjectIndexError("worksheet project index exceeds its bound or is not ASCII")
    try:
        index = decode_json(raw)
    except ValueError:
        raise ProjectIndexError("invalid worksheet project index JSON") from None
    if (not _keys(index, {"schema", "kind", "anchors", "entries"})
            or type(index["schema"]) is not int or index["schema"] != 1 or index["kind"] != KIND):
        raise ProjectIndexError("unrecognized worksheet project index schema")
    anchors = index["anchors"]
    if (not _keys(anchors, set(ANCHOR_FILES)) or not all(_digest(value) for value in anchors.values())
            or len(set(anchors.values())) != len(ANCHOR_FILES)):
        raise ProjectIndexError("worksheet project needs distinct role anchors")
    entries = index["entries"]
    if not isinstance(entries, list) or not len(_REQUIRED) <= len(entries) <= MAX_ENTRIES:
        raise ProjectIndexError("worksheet project member count outside its bound")

    paths, folded = {}, set()
    previous, total = "", 0
    for item in entries:
        if not _keys(item, {"path", "kind", "size", "sha256"}):
            raise ProjectIndexError("unrecognized worksheet project member fields")
        name, kind, size, pin = (item[k] for k in ("path", "kind", "size", "sha256"))
        if (not isinstance(name, str) or not 0 < len(name) <= 144 or not name.isascii()
                or name <= previous or name.casefold() in folded or type(size) is not int):
            raise ProjectIndexError("invalid, duplicate or unordered worksheet project member")
        if kind == "dir":
            if name not in _DIRS or size != 0 or pin is not None:
                raise ProjectIndexError("invalid worksheet project directory receipt")
        elif kind == "file":
            allowed = name in _FILES or (
                name.split("/", 1)[0] in _ROLES and _file_allowed(name, _ROLES))
            if not allowed or not 0 <= size <= MAX_FILE_BYTES or not _digest(pin):
                raise ProjectIndexError("invalid worksheet project file receipt")
            if name.startswith("worksheet/") and not 0 < size <= WORKSHEET_LIMITS[name.split("/", 1)[1]]:
                raise ProjectIndexError("worksheet artifact size outside its bound")
            total += size
            if total > MAX_TOTAL_BYTES:
                raise ProjectIndexError("worksheet project payload exceeds its total bound")
        else:
            raise ProjectIndexError("unrecognized worksheet project member kind")
        previous = name
        folded.add(name.casefold())
        paths[name] = pin
    if not _REQUIRED <= paths.keys():
        raise ProjectIndexError("worksheet project is missing required evidence entries")
    if any(paths[path] != anchors[role] for role, path in ANCHOR_FILES.items()):
        raise ProjectIndexError("worksheet project receipt differs from its role anchor")
    if encode(index) != raw:
        raise ProjectIndexError("worksheet project index bytes are not canonical")
    return index


def check_migration_project_archive(stream, size):
    """Read only the exact worksheet archive envelope, not the member bodies."""
    return _check_transfer_archive(stream, size, index_path=INDEX_PATH,
                                   validate_index=validate_migration_project_index)
