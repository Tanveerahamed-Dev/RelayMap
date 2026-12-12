"""Inspection and review of local collection progress. Never opens a device."""

from collections import Counter

from .engine import _progress, _validate_plan, continuation, digest, encode, verify
from .inventory import checked_subdir, read_json
from .storage import local_folder


def preview(devices, recovery=None, *, expected=None):
    if not recovery:
        if expected:
            raise ValueError("a parent digest requires a continuation")
        return [device.preview() for device in devices]
    info, retained = continuation(recovery, devices, expected=expected)
    items = []
    for i, device in enumerate(devices):
        if i in retained:
            entry = {**device.record(), "action": "retain_device", "commands": {},
                     "prior_status": retained[i]["status"], "captured": retained[i]["started"]}
        else:
            entry = {**device.preview(), "action": "restart_device" if device.seed else "if_observed"}
        items.append(entry)
    return {"parent": info, "devices": items}


def _entry(journal, index, plan_hash):
    """A concurrent final rename can retire a checkpoint between stat and read."""
    final = journal / f"{index}.json"
    pending = final.with_suffix(".progress")
    for _ in range(2):
        try:
            if final.exists(follow_symlinks=False):
                return "device_journal", read_json(final)
            if pending.exists(follow_symlinks=False):
                return "command_checkpoint", _progress(pending, plan_hash, index)
            if not final.exists(follow_symlinks=False):
                return "no_receipt", None
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return "receipt_unreadable", None


def job_status(root):
    """A progress file does not establish that a collector is still running."""
    root = local_folder(root)
    metadata = read_json(root / "plan.json", 8 << 20)
    devices = _validate_plan(metadata)
    plan_hash = digest(encode(metadata))
    sealed = (root / "snapshot.sha256").exists(follow_symlinks=False)
    snapshot = verify(root) if sealed else None
    journal = checked_subdir(root, "journal")
    states = Counter()
    items = []
    for i, device in enumerate(devices):
        if sealed:
            state, record = "verified", snapshot["devices"][i]
        else:
            state, record = _entry(journal, i, plan_hash)
        row = {"device": device.name, "requested": len(device.datasets), "captured": 0,
               "parsed": 0, "uncertain": 0}
        if record is not None:
            try:
                results = record["results"]
                if record["name"] != device.name or [r["dataset"] for r in results] != list(device.datasets):
                    raise ValueError
                row.update(captured=sum(r["sha256"] is not None for r in results),
                           parsed=sum(r["status"] == "ok" for r in results),
                           uncertain=sum(r.get("delivery") == "uncertain" for r in results))
            except (KeyError, TypeError, ValueError, AttributeError):
                state = "receipt_unreadable"
        states[state] += 1
        row["state"] = state
        items.append(row)
    return {"id": metadata["id"], "source": metadata["source"],
            "state": "verified" if sealed else "unsealed", "receipts": dict(states),
            "scope": ("Snapshot and report replayed." if sealed else
                      "Point-in-time receipt counts only. Process status and raw evidence are unverified."),
            "devices": items}
