"""Inspection and review of local collection progress. Never opens a device."""

from collections import Counter

from . import collection_scope, tree_scopes
from .engine import (
    _progress,
    _validate_plan,
    continuation,
    digest,
    encode,
    verify,
    write,
)
from .inventory import checked_subdir, read_file, read_json
from .refresh import carried, prior_origin
from .refresh import prepare as refresh_selection
from .scopes import decision
from .storage import local_folder


def preview(devices, recovery=None, *, expected=None,refresh=None,selected=(),allow_retained=False,
            parent_settings=None,starts=None,assignment=None):
    if refresh is not None:
        if recovery is not None:
            raise ValueError("choose either refresh or continuation")
        info,retained=refresh_selection(refresh,devices,selected,expected=expected,allow_retained=allow_retained,
                                        parent_settings=parent_settings,starts=starts,assignment=assignment)
        items=[]
        for i,d in enumerate(devices):
            if i in retained:
                items.append({**d.record(),"action":"retain_device","commands":{},
                              "prior_status":retained[i]["status"],"captured":retained[i]["started"],
                              "origin":info["origins"][str(i)]["id"]})
            else:
                items.append({**d.preview(),"action":"refresh_device" if d.seed else "if_observed"})
        return {"refresh":info,"devices":items,**collection_scope.summary(devices)}
    if selected or allow_retained:
        raise ValueError("a selection or prior evidence permission requires a refresh parent")
    if not recovery:
        if expected:
            raise ValueError("a parent digest requires a continuation")
        items=[device.preview() for device in devices]
        if isinstance(devices,collection_scope.Selection):
            return {"collection_scope":devices.review(),"devices":items}
        return items
    info, retained = continuation(recovery, devices, expected=expected, parent_settings=parent_settings,
                                  starts=starts,assignment=assignment)
    items = []
    for i, device in enumerate(devices):
        if i in retained:
            entry = {**device.record(), "action": "retain_device", "commands": {},
                     "prior_status": retained[i]["status"], "captured": retained[i]["started"]}
        else:
            entry = {**device.preview(), "action": "restart_device" if device.seed else "if_observed"}
        items.append(entry)
    return {"parent": info, "devices": items,**collection_scope.summary(devices)}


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
    if not (root/"plan.json").exists(follow_symlinks=False) and (root/"preparing.json").exists(follow_symlinks=False):
        plan=read_json(root/"preparing.json",8 << 20)
        _validate_plan(plan)
        if "refresh" not in plan:
            raise ValueError("unexpected preparation marker")
        return {"state":"preparing","id":plan["id"],"source":plan["source"],"incomplete":True,
                "scope":"The retained copy has no committed plan. No collection session is authorized yet."}
    metadata = read_json(root / "plan.json", 8 << 20)
    if metadata.get("provider") == "apic":
        from .apic_capture import count, validate
        from .apic_model import summary
        validate(metadata)
        if not (root / "snapshot.sha256").exists(follow_symlinks=False):
            return {"state": "unsealed", "committed_requests": count(root),
                    "scope": "Unverified APIC receipt count. No network call made."}
        snapshot = verify(root)
        return {"state": "verified", "id": snapshot["id"], "source": snapshot["source"], **summary(snapshot)}
    if metadata.get("provider") == "catalyst_center":
        from .catalyst_capture import count, validate
        validate(metadata)
        if not (root / "snapshot.sha256").exists(follow_symlinks=False):
            return {"state": "unsealed", "committed_requests": count(root),
                    "scope": "Unverified Catalyst Center receipt count. No network call made."}
        snapshot = verify(root)
        meta = snapshot["catalyst"]
        return {"state": "verified", "id": snapshot["id"], "source": snapshot["source"],
                "receipts": len(meta["receipts"]), "incomplete": meta["incomplete"],
                "halt": meta["halt"], "review": meta["review"]}
    if metadata.get("provider")=="sdwan_manager":
        from .manager_capture import count, validate
        validate(metadata)
        if not (root/"snapshot.sha256").exists(follow_symlinks=False):
            return {"state":"unsealed","committed_requests":count(root),
                    "scope":"Unverified Manager receipts. No connection made."}
        snapshot=verify(root)
        return {"state":"verified","id":snapshot["id"],"source":snapshot["source"],
                "receipts":len(snapshot["manager"]["receipts"]),"incomplete":snapshot["manager"]["incomplete"]}
    if metadata.get("provider") == "meraki":
        if not (root/"snapshot.sha256").exists(follow_symlinks=False):
            from .meraki_capture import interrupted_count
            return {"state": "unsealed", "committed_requests": interrupted_count(root),
                    "scope": "Unverified Dashboard receipt count. No network call made."}
        snap = verify(root)
        return {"state":"verified","id":snap["id"],"source":snap["source"],
                "requests":len(snap["controller"]["requests"]),"incomplete":snap["controller"]["incomplete"]}
    devices = _validate_plan(metadata)
    plan_hash = digest(encode(metadata))
    sealed = (root / "snapshot.sha256").exists(follow_symlinks=False)
    snapshot = verify(root) if sealed else None
    journal = checked_subdir(root, "journal")
    states = Counter()
    items = []
    retained=carried(metadata)
    for i, device in enumerate(devices):
        if sealed:
            state, record = "verified", snapshot["devices"][i]
        else:
            state, record = _entry(journal, i, plan_hash)
        row = {"device": device.name, "requested": len(device.datasets), "captured": 0,
               "parsed": 0, "uncertain": 0}
        if "refresh" in metadata:
            row["retained"]=str(i) in retained
        if record is not None:
            try:
                results = record["results"]
                active=list(device.active_datasets(record["platform"]))
                if record["name"] != device.name or [r["dataset"] for r in results] != active:
                    raise ValueError
                row["requested"]=len(active)
                row.update(captured=sum(r["sha256"] is not None for r in results),
                           parsed=sum(r["status"] == "ok" for r in results),
                           uncertain=sum(r.get("delivery") == "uncertain" for r in results))
            except (KeyError, TypeError, ValueError, AttributeError):
                state = "receipt_unreadable"
        states[state] += 1
        row["state"] = state
        items.append(row)
    return {"id": metadata["id"], "source": metadata["source"],
            **({"site_job":metadata["site_job"]} if "site_job" in metadata else {}),
            **collection_scope.summary(devices),
            "state": "verified" if sealed else "unsealed", "receipts": dict(states),
            "scope": ("Snapshot and report replayed." if sealed else
                      "Point-in-time receipt counts only. Process status and raw evidence are unverified."),
            "devices": items}


def inspect_result(root, name, key, *, offset=0, limit=100, raw_out=None):
    """Page verified rows and optionally save one original response to a new file."""
    if offset < 0 or not 1 <= limit <= 10000:
        raise ValueError("use a nonnegative offset and 1 to 10000 rows")
    snap = verify(root)
    for index, device in enumerate(snap["devices"]):
        if device["name"] != name:
            continue
        result = next((r for r in device["results"] if r["dataset"] == key), None)
        if result is None:
            raise ValueError("dataset was not requested on this device")
        if raw_out is not None:
            if snap.get("provider") == "apic":
                raise ValueError("APIC retains selected properties only. See source_rows and projections.")
            if snap.get("provider") == "catalyst_center":
                raise ValueError("Catalyst Center pages are stored in responses. Check source_rows.")
            if snap.get("provider") == "meraki":
                raise ValueError("controller runs retain selected JSON under responses, not raw CLI bodies")
            if snap.get("provider")=="sdwan_manager":
                raise ValueError("Manager source responses are in the separate responses directory")
            if not result["sha256"]:
                raise ValueError("no complete response body was stored")
            local_folder(raw_out.parent)
            data = read_file(root/"raw"/f"{index}-{result['dataset']}.bin", snap["max_bytes"])
            if digest(data) != result["sha256"]:
                raise ValueError("response changed after verification")
            write(raw_out, data)
        total = len(result["rows"])
        end = min(offset+limit, total)
        routing_scope = decision(device["platform"],key,device["results"])
        tree_scope = tree_scopes.decision(device["platform"],key,device["results"])
        from .route_limit_view import for_result
        routing_limit = for_result(snap, device, key)
        if "health_context" in result:
            result = {**result, "health_context": result["health_context"][offset:end]}
        if "ipv4_context" in result:
            result={**result,"ipv4_context":result["ipv4_context"][offset:end]}
        if "cdp_context" in result:
            result = {**result, "cdp_context": result["cdp_context"][offset:end]}
        proof = result.get("forwarding_proof")
        if proof and "starred" in proof:
            from .forwarding import marked
            result={**result,"forwarding_proof":{**{k:v for k,v in proof.items() if k!="starred"},
                    "marked_rows":list(marked(result,offset,end))}}
        return {"snapshot": snap["id"], "device": name,
                **({"route_limit":routing_limit} if routing_limit else {}),
                **({"source_rows": result["source_rows"][offset:end]} if ("catalyst" in snap or "apic" in snap) else {}),
                **({"vlan_selection":tree_scope} if tree_scope else {}),
                **({"prior_origin":prior_origin(snap,index)} if "refresh" in snap else {}),
                **({"routing_scope":routing_scope} if routing_scope else {}),
                **{k: v for k, v in result.items()
                   if k != "rows" and not (k == "source_rows" and ("catalyst" in snap or "apic" in snap))},
                "total": total, "offset": offset, "next_offset": end if end < total else None,
                "rows": result["rows"][offset:end]}
    raise ValueError("unknown inventory device")
