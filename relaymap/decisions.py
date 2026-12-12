"""A replayed record of profile selection. No raw version text in the report."""

from collections import Counter

from .inventory import inventory
from .refresh import previous, prior_origin


def decisions(snapshot, name=None):
    if snapshot.get("provider") or snapshot.get("schema") != 3:
        return []
    fleet = inventory({"devices": snapshot["inventory"]})
    output = []
    for i, (device, record) in enumerate(zip(fleet, snapshot["devices"], strict=True)):
        if (name is not None and device.name != name) or (
            device.platform != "auto" and not device.confirm_platform
        ):
            continue
        origin = prior_origin(snapshot, i)
        basis = (
            "retained"
            if str(i) in previous(snapshot)
            else "continued"
            if origin
            else ("recovery" if snapshot["source"] == "recovery" else "current")
        )
        first = record["results"][0]
        detail = first.get("identification")
        if not detail:
            state = "earlier_format" if first.get("sha256") else "no_response"
        elif first["status"] == "ok":
            state = "selected" if device.platform == "auto" else "confirmed"
        else:
            state = "withheld"
        match = detail.get("matched_profile") if detail else None
        chosen = match if state in {"selected", "confirmed"} else None
        permitted = device.preview().get("after_identification", {})
        if device.confirm_platform:
            permitted = {
                device.platform: {
                    k: v for k, v in device.commands.items() if k != "version"
                }
            }
        output.append(
            {
                "device": device.name,
                "host": device.host,
                "basis": basis,
                "source_snapshot": origin["id"] if origin else snapshot["id"],
                "mode": "branches"
                if device.branches
                else "confirm"
                if device.confirm_platform
                else "auto",
                "state": state,
                "declared": device.platform,
                "selected": chosen,
                "match": match,
                "reason": first.get("error"),
                "probe": first["command"],
                "sha256": first.get("sha256"),
                "captured": first.get("captured"),
                "delivery": first.get("delivery"),
                "outcomes": detail["outcomes"] if detail else None,
                "sections": detail["sections"] if detail else None,
                "permitted": {
                    profile: [
                        {"dataset": key, "command": value}
                        for key, value in values.items()
                    ]
                    for profile, values in permitted.items()
                },
                "followups": [
                    {
                        k: r.get(k)
                        for k in (
                            "dataset",
                            "command",
                            "status",
                            "delivery",
                            "error",
                            "sha256",
                        )
                    }
                    for r in record["results"][1:]
                ],
            }
        )
    return output


def summary(snapshot, name=None):
    items = decisions(snapshot, name)
    if name is not None and not items:
        raise ValueError("no identification selection for that inventory name")
    uncertain = not items or any(
        r["state"] not in {"selected", "confirmed"} or r["basis"] != "current"
        for r in items
    )
    return {
        "snapshot": snapshot["id"],
        "source": snapshot["source"],
        "counts": dict(Counter(r["state"] for r in items)),
        "devices": items,
        "uncertain": uncertain,
    }
