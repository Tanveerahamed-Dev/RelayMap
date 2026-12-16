"""Add exact saved version bytes to a read-only feature plan explanation."""

from .engine import digest
from .feature_plan_evidence import explain_feature_plan
from .inventory import checked_subdir, read_file


def explain_saved_feature_plan(root, snapshot, device, goal, *, scope=None):
    """Read at most one existing version response. Never generate a command."""
    matches = [(i, d) for i, d in enumerate(snapshot["devices"]) if d["name"] == device]
    if len(matches) != 1:
        raise ValueError("choose one exact inventory device name")
    index, record = matches[0]
    body = None
    if snapshot.get("schema") == 3 and not snapshot.get("provider"):
        version = next((r for r in record["results"] if r["dataset"] == "version"), None)
        if version is not None and version.get("sha256"):
            raw = checked_subdir(root, "raw")
            body = read_file(raw / f"{index}-version.bin", snapshot["max_bytes"])
            if digest(body) != version["sha256"]:
                raise ValueError("version response changed after verification")
    return explain_feature_plan(snapshot, device, goal, scope=scope, version_body=body)
