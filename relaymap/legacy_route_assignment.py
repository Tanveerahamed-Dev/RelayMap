"""Hold earlier selected roles in an otherwise complete legacy route model."""

from .refresh import carried
from .route_evidence import _origin, _receipt

MAX_RECEIPTS = 256


def earlier_selected_roles(snapshot, model):
    """Use existing exact receipt binding; never retrace or change the model."""
    if snapshot.get("schema") != 3 or snapshot.get("provider") or snapshot.get("controller"):
        return None
    source = snapshot.get("source")
    continuation = snapshot.get("continuation", {})
    recovered = (source == "recovery" and snapshot.get("original_source") == "files"
                 and not snapshot.get("refresh")
                 and (not continuation or bool(continuation.get("retained"))))
    if not recovered and (source != "files" or not continuation.get("retained")):
        return None
    old = carried(snapshot)
    devices = snapshot["devices"]
    # The interrupted plan is not a sealed predecessor. An inherited role
    # can have its own recorded origin, but this cannot qualify another role.
    earlier = {device["name"]: old.get(str(i)) for i, device in enumerate(devices)
               if recovered or str(i) in old}
    origins = {device["name"]: _origin(snapshot, i) for i, device in enumerate(devices)
               if device["name"] in earlier}
    # Only exact earlier device/result selectors are indexed. The modeled
    # selected branch, not raw-byte equality or the inventory size, drives this hold.
    tables = {(device["name"], table["dataset"]): table
              for device in devices if device["name"] in earlier for table in device["results"]}
    positions = []
    count = 0

    def add(ref, role, branch_number, step_number, owner_number=None):
        nonlocal count
        name = ref["device"]
        if name not in earlier:
            return
        count += 1
        if len(positions) < MAX_RECEIPTS:
            positions.append({
                "branch_number": branch_number, "step_number": step_number,
                "role": role, "owner_number": owner_number,
                "origin_device_record_sha256": earlier[name],
                "receipt": _receipt(origins, tables, ref),
            })

    for branch_number, branch in enumerate(model["branches"], 1):
        for step_number, step in enumerate(branch["steps"], 1):
            add(step, "routing_row", branch_number, step_number)
            for owner_number, ref in enumerate(step["owners"], 1):
                add(ref, "next_hop_owner", branch_number, step_number, owner_number)
    if not count:
        return None
    return {
        "status": "held_earlier_selected_roles",
        "earlier_role_count": count,
        "earlier_receipts_truncated": count > len(positions),
        "earlier_receipts": positions,
        **({"source_mode": "recovery", "original_source": "files",
            "recovered_from": snapshot["recovered_from"]} if recovered else {}),
        "scope": "Only the modeled branch's selected native RIB and owner witnesses. "
                 "Recorded earlier origins are not independent parent replay, a current path, "
                 "a shared routing domain or packet delivery.",
    }
