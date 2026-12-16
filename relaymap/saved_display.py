"""Bind an exact direct saved table before a typed display auditor reads it."""

from datetime import datetime
import re

from .catalog import command_for
from .engine import digest
from .inventory import checked_subdir, read_file
from .refresh import previous, prior_origin


_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)


def display_device(snapshot, device):
    matches = [(i, item) for i, item in enumerate(snapshot["devices"]) if item["name"] == device]
    if len(matches) != 1:
        raise ValueError("choose one exact inventory device name")
    index, record = matches[0]
    origin = prior_origin(snapshot, index)
    provider = bool(snapshot.get("provider") or snapshot.get("controller"))
    basis = ("controller" if provider else "recovery" if snapshot.get("source") == "recovery"
             else "retained" if str(index) in previous(snapshot) else "continued" if origin
             else "current")
    return index, record, {
        "snapshot": snapshot["id"], "snapshot_source": snapshot.get("source"),
        "device": device, "platform": record.get("platform"), "basis": basis,
        "origin_snapshot": origin["id"] if origin else snapshot["id"],
        "origin_snapshot_sha256": origin["sha256"] if origin else None,
    }


def _bound(table, command):
    pin = table.get("sha256")
    captured = table.get("captured")
    try:
        dated = isinstance(captured, str) and datetime.fromisoformat(captured).utcoffset() is not None
    except ValueError:
        dated = False
    return dated and table.get("command") == command and isinstance(pin, str) and bool(_SHA.fullmatch(pin))


def display_payload(root, snapshot, index, record, basis, dataset):
    """Return receipt/hold/body/rows. The snapshot must already be verified."""
    results = [(i, r) for i, r in enumerate(record["results"], 1) if r["dataset"] == dataset]
    if len(results) != 1:
        return None, "not_recorded" if not results else "duplicate_dataset", None, None
    number, table = results[0]
    receipt = {"dataset": dataset, "device_number": index+1, "result_number": number,
               "status": table["status"], "sha256": table.get("sha256"),
               "captured": table.get("captured"), "error": table.get("error"),
               "parsed_rows": len(table["rows"]) if table["status"] == "ok" else None}
    if table["status"] != "ok":
        return receipt, "native_result_not_accepted", None, None
    if not _bound(table, command_for(record["platform"], dataset)):
        return receipt, "native_receipt_unbound", None, None
    if basis != "current":
        return receipt, "earlier_or_recovered", None, None
    raw = checked_subdir(root, "raw")
    body = read_file(raw/f"{index}-{dataset}.bin", snapshot["max_bytes"])
    if digest(body) != receipt["sha256"]:
        raise ValueError("saved display changed after verification")
    return receipt, None, body, table["rows"]
