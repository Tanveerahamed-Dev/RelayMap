"""Selective collection with an independent inventory and immutable earlier evidence."""

import re
from datetime import datetime

from . import collection_scope
from .storage import local_folder


def _require(test):
    if not test:
        raise ValueError("invalid refresh selection or evidence")


def _identity(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{32}", value)


def _sha(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def previous(snapshot):
    return snapshot.get("refresh", {}).get("retained", {})


def retained_names(snapshot):
    return {snapshot["devices"][int(index)]["name"] for index in previous(snapshot)}


def context(snapshot):
    if "refresh" not in snapshot:
        return {}
    info = snapshot["refresh"]
    return {
        "observation_times": {
            "parent_id": info["parent_id"],
            "parent_sha256": info["parent_sha256"],
            "selected": info["selected"],
            "retained": sorted(retained_names(snapshot)),
            "allow_retained_discovery": info["allow_retained_discovery"],
        }
    }


def coverage(snapshot):
    current = [row for row in freshness(snapshot) if row["basis"] == "selected"]
    return {
        "current_devices": len(current),
        "earlier_devices": len(snapshot["devices"]) - len(current),
        "requested": sum(row["requested"] for row in current),
        "parsed": sum(row["parsed"] for row in current),
    }


def carried(snapshot):
    """Retained baseline devices and completed transactions from a continuation are disjoint."""
    return {
        **previous(snapshot),
        **snapshot.get("continuation", {}).get("retained", {}),
    }


def prior_origin(snapshot, index):
    key = str(index)
    if key in previous(snapshot):
        return snapshot["refresh"]["origins"][key]
    continuation = snapshot.get("continuation", {})
    if key in continuation.get("retained", {}):
        return {
            "id": continuation["parent_id"],
            "sha256": continuation["parent_sha256"],
        }
    return None


def _chosen(devices, names, allow_retained,starts=None):
    if (
        not isinstance(names, (list, tuple))
        or not names
        or not all(isinstance(n, str) for n in names)
        or len(names) != len(set(names))
        or type(allow_retained) is not bool
    ):
        raise ValueError("select one or more distinct inventory names for refresh")
    wanted = set(names)
    chosen = [i for i, d in enumerate(devices) if d.name in wanted]
    if len(chosen) != len(names):
        raise ValueError("selected device is outside the approved inventory")
    initial=(starts or {}).get("selected",{})
    if not allow_retained and not any(devices[i].seed or devices[i].name in initial for i in chosen):
        raise ValueError(
            "select a seed for fresh discovery or explicitly approve retained discovery evidence"
        )
    return chosen


def validate(plan, devices):
    info = plan["refresh"]
    _require(
        isinstance(info, dict)
        and set(info)
        == {
            "parent_id",
            "parent_sha256",
            "parent_finished",
            "original_source",
            "selected",
            "retained",
            "origins",
            "allow_retained_discovery",
        }
    )
    _require(
        _identity(info["parent_id"])
        and info["parent_id"] != plan["id"]
        and _sha(info["parent_sha256"])
    )
    _require(datetime.fromisoformat(info["parent_finished"]).utcoffset() is not None)
    _require(info["original_source"] == plan.get("original_source", plan["source"]))
    chosen = _chosen(devices, info["selected"], info["allow_retained_discovery"],plan.get("seed_history"))
    _require(info["selected"] == [devices[i].name for i in chosen])
    retained = {str(i) for i in set(range(len(devices))) - set(chosen)}
    _require(
        isinstance(info["retained"], dict)
        and set(info["retained"]) == retained
        and isinstance(info["origins"], dict)
        and set(info["origins"]) == retained
    )
    _require(
        not retained.intersection(plan.get("continuation", {}).get("retained", {}))
    )
    for key in retained:
        origin = info["origins"][key]
        _require(
            _sha(info["retained"][key])
            and isinstance(origin, dict)
            and set(origin) == {"id", "sha256"}
            and _identity(origin["id"])
            and _sha(origin["sha256"])
            and origin["id"] != plan["id"]
        )
        if origin["id"] == info["parent_id"]:
            _require(origin["sha256"] == info["parent_sha256"])


def baseline_for(root, devices, *, expected=None, source=None, limit=None):
    """The old plan cannot introduce devices, operations, credentials or network origins."""
    from .engine import verify

    baseline = verify(local_folder(root), expected=expected)
    if baseline["schema"] != 3 or baseline["source"] == "recovery":
        raise ValueError(
            "refresh requires a sealed device snapshot, use continuation for a recovery"
        )
    if (baseline["inventory"] != [device.record() for device in devices]
            or not collection_scope.same_receipt(baseline,devices)):
        raise ValueError("refresh inventory differs from the verified parent")
    if source is not None and source != baseline["source"]:
        raise ValueError("refresh collection source differs from the verified parent")
    if limit is not None and limit < baseline["max_bytes"]:
        raise ValueError(
            "refresh requires a capture limit at least as large as the parent"
        )
    return baseline


def prepare(
    root,
    devices,
    names,
    *,
    expected=None,
    source=None,
    limit=None,
    allow_retained=False,
    parent_settings=None,
    starts=None,
    assignment=None,
):
    from . import seed_history, site_jobs
    from .engine import digest, encode

    chosen = _chosen(devices, names, allow_retained,starts)
    baseline = baseline_for(
        root, devices, expected=expected, source=source, limit=limit
    )
    seed_history.compatible(baseline,starts)
    site_jobs.same(baseline,assignment)
    chosen_set = set(chosen)
    old = {i: d for i, d in enumerate(baseline["devices"]) if i not in chosen_set}
    parent = {"id": baseline["id"], "sha256": digest(encode(baseline))}
    info = {
        "parent_id": parent["id"],
        "parent_sha256": parent["sha256"],
        "parent_finished": baseline["finished"],
        "original_source": baseline["source"],
        "selected": [devices[i].name for i in chosen],
        "allow_retained_discovery": allow_retained,
        "retained": {str(i): digest(encode(row)) for i, row in old.items()},
        "origins": {str(i): prior_origin(baseline, i) or parent for i in old},
    }
    if parent_settings is not None:
        parent_settings.update(baseline["settings"])
    return info, old


def assert_lineage(parent, child):
    """Verify an independent baseline against a refresh, not just an adjacent digest."""
    from .engine import digest, encode

    if "refresh" not in child:
        raise ValueError("this run has no selective refresh parent")
    info = child["refresh"]
    if (
        parent["id"] != info["parent_id"]
        or digest(encode(parent)) != info["parent_sha256"]
        or parent["source"] != info["original_source"]
        or parent["finished"] != info["parent_finished"]
        or parent.get("inventory") != child.get("inventory")
        or parent.get("collection_scope") != child.get("collection_scope")
        or parent.get("seed_history") != child.get("seed_history")
        or parent.get("site_job") != child.get("site_job")
    ):
        raise ValueError("refresh does not match the supplied parent")
    for key, expected in info["retained"].items():
        index = int(key)
        source = parent["devices"][index]
        origin = prior_origin(parent, index) or {
            "id": parent["id"],
            "sha256": info["parent_sha256"],
        }
        if (
            digest(encode(source)) != expected
            or digest(encode(child["devices"][index])) != expected
            or info["origins"][key] != origin
        ):
            raise ValueError("retained record differs from its parent")
    return {
        "parent": parent["id"],
        "snapshot": child["id"],
        "parent_sha256": info["parent_sha256"],
        "retained_verified": len(info["retained"]),
        "selected": info["selected"],
    }


def freshness(snapshot):
    """Every row describes evidence age and assignment, never a live state claim."""
    rows = []
    history = previous(snapshot)
    continued = snapshot.get("continuation", {}).get("retained", {})
    for i, device in enumerate(snapshot["devices"]):
        mode = (
            "retained"
            if str(i) in history
            else "continued"
            if str(i) in continued
            else "selected"
        )
        origin = prior_origin(snapshot, i)
        rows.append(
            {
                "device": device["name"],
                "host": device["host"],
                "basis": mode,
                "snapshot": origin["id"] if origin else snapshot["id"],
                "source_sha256": origin["sha256"] if origin else None,
                "started": device.get("started"),
                "finished": device.get("finished"),
                "status": device["status"],
                "evidence": sum(bool(r["sha256"]) for r in device["results"]),
                "requested": len(device["results"]),
                "parsed": sum(r["status"] == "ok" for r in device["results"]),
            }
        )
    return rows
