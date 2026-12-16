"""Assignment deconfliction for explicit saved Files assurance, not old HTML."""

import re

from .refresh import carried, previous, prior_origin

_SHA256 = re.compile(r"[a-f0-9]{64}", re.ASCII)


def _review_source(finding, by_key):
    """Use the exact source tuple, not a value or hash shared across devices."""
    sides = set()
    devices = []
    for ref in finding.get("evidence", ()):
        if (not isinstance(ref, dict) or not isinstance(ref.get("device"), str)
                or not isinstance(ref.get("dataset"), str)):
            return {"basis": "unbound"}
        slot = by_key.get((ref["device"], ref["dataset"]))
        if slot is None:
            return {"basis": "unbound"}
        basis, dataset = slot
        row, sha = ref.get("row"), ref.get("sha256")
        if (dataset["status"] != "ok" or type(row) is not int
                or not 1 <= row <= len(dataset["rows"])
                or not isinstance(sha, str) or not _SHA256.fullmatch(sha)
                or sha != dataset["sha256"]):
            return {"basis": "unbound"}
        sides.add("assigned" if basis == "assigned" else "earlier")
        item = {"device": ref["device"], "assignment": basis}
        if item not in devices:
            devices.append(item)
    if not sides:
        return {"basis": "unbound"}
    basis = "mixed" if len(sides) == 2 else "assigned_only" if "assigned" in sides else "historical_only"
    return {"basis": basis, "devices": devices}


def review_assignment(snapshot, findings):
    """Project stored result age without redefining the historical counters."""
    continuation = snapshot.get("continuation", {}).get("retained", {})
    if (snapshot.get("schema") != 3 or snapshot.get("source") != "files"
            or snapshot.get("provider") or snapshot.get("controller") or not continuation):
        return None
    retained = previous(snapshot)
    earlier_records = carried(snapshot)
    groups = {label: {"requested": 0, "parsed": 0}
              for label in ("assigned", "retained", "continued")}
    earlier_devices = []
    by_key = {}
    for index, device in enumerate(snapshot["devices"]):
        key = str(index)
        basis = "retained" if key in retained else "continued" if key in continuation else "assigned"
        counts = {"requested": len(device["results"]),
                  "parsed": sum(result["status"] == "ok" for result in device["results"])}
        for measure in counts:
            groups[basis][measure] += counts[measure]
        if basis != "assigned":
            origin = prior_origin(snapshot, index)
            earlier_devices.append({
                "device": device["name"], "device_number": index + 1, "basis": basis,
                "result_positions": counts,
                "origin": {"snapshot": origin["id"], "snapshot_sha256": origin["sha256"],
                           "device_record_sha256": earlier_records[key]},
            })
        for result in device["results"]:
            identity = device["name"], result["dataset"]
            # A duplicate cannot support an exact finding, even if one row agrees.
            by_key[identity] = None if identity in by_key else (basis, result)
    return {
        "status": "held_earlier_assignments",
        "requested_result_positions": sum(group["requested"] for group in groups.values()),
        "result_positions_by_assignment": groups,
        "earlier_devices": earlier_devices,
        "review_sources": [{"review_number": number, **_review_source(finding, by_key)}
                           for number, finding in enumerate(findings, 1)],
        "scope": "Saved result positions only. Parsed historical observations are not new assignments. "
                 "Review source numbers refer to the unchanged findings in this answer.",
    }
