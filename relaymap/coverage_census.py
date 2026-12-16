"""Count a closed set of reviewed native feature inputs in one saved run."""

from collections import Counter
import hashlib
import json
import re

from . import collection_scope
from .feature_plan_evidence import _requested_scope, _routing_request, explain_feature_plan


MAX_REQUIREMENTS = 64
_GOALS = {"endpoint", "ipv4-rib"}
# Controller device identities can contain literal namespaces (e.g. APIC
# node DNs). They may be reviewed and classified unsupported, never opened as
# paths. Dot segments and leading slashes are not identity segments.
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}(?:/[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}){0,7}")
_COVERED = {"current_nonempty", "current_empty"}
_STATEMENT = (
    "The denominator is two required native input positions per explicitly reviewed "
    "device, feature and scope. Prerequisites are counted separately and must qualify. "
    "Retained, continued, recovered, absent, excluded or wrong-scope inputs never count "
    "as current. An accepted empty result covers only that recorded input; this census "
    "does not establish inventory completeness, fleet visibility, forwarding or delivery."
)


def _review(requirements):
    if type(requirements) is not list or not 1 <= len(requirements) <= MAX_REQUIREMENTS:
        raise ValueError("review between 1 and 64 explicit feature requirements")
    seen = set()
    ordered = []
    for item in requirements:
        if type(item) is not dict or set(item) != {"device", "goal", "scope"}:
            raise ValueError("each requirement needs only device, goal and scope")
        device, goal, scope = (item[key] for key in ("device", "goal", "scope"))
        if (not isinstance(device, str) or len(device) > 256 or not _NAME.fullmatch(device)
                or any(part.endswith(".") for part in device.split("/"))
                or not isinstance(goal, str) or goal not in _GOALS):
            raise ValueError("invalid exact device or feature requirement")
        scope = _requested_scope(goal, scope)
        ident = device, goal, scope
        if ident in seen:
            raise ValueError("duplicate feature requirement")
        seen.add(ident)
        ordered.append({"device": device, "goal": goal, "scope": scope})
    ordered.sort(key=lambda item: (item["device"], item["goal"], item["scope"] is not None,
                                   item["scope"] or ""))
    raw = json.dumps(ordered, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True, allow_nan=False).encode("ascii")
    return ordered, hashlib.sha256(raw).hexdigest()


def _scope_records(snapshot):
    if snapshot.get("provider") or snapshot.get("schema") != 3 or "collection_scope" not in snapshot:
        return None, {}
    selection = collection_scope.bind(snapshot)
    review = selection.review()
    return review["sha256"], {r["device"]: (i, r) for i, r in enumerate(review["entries"], 1)}


def _scope_exclusion(entry, scope_sha, dataset, effective, *, whole=False):
    if entry is None:
        return None
    ordinal, record = entry
    if whole:
        if record["state"] != "excluded":
            return None
        return {"scope_sha256": scope_sha, "source_device_row": ordinal, "omission_row": None,
                "state": "excluded", "reasons": list(record["reasons"])}
    if not effective or record["state"] != "reduced":
        return None
    possibles = [(i, item) for i, item in enumerate(record["omitted"], 1)
                 if item["dataset"] == dataset and item["profile"] == effective]
    if len(possibles) != 1:
        return None
    number, item = possibles[0]
    return {"scope_sha256": scope_sha, "source_device_row": ordinal, "omission_row": number,
            "state": "task_excluded", "reasons": [item["reason"]]}


def _slots(goal, scope, effective):
    if goal == "endpoint":
        return (("arp", "address_resolution"), ("mac", "learned_forwarding"))
    route, _ = _routing_request(effective, scope)
    return (("interfaces", "interface_context"), (route, "ipv4_rib"))


def _from_absent(requirement, entry, scope_sha):
    exclusion = _scope_exclusion(entry, scope_sha, None, None, whole=True)
    effective = entry[1]["platform"] if entry else None
    state = "excluded" if exclusion else "absent_device"
    reason = "device_excluded_by_saved_scope" if exclusion else "device_not_in_verified_run"
    return {
        **requirement, "status": "unresolved", "basis": None,
        "inputs": [
            {"dataset": dataset, "role": role, "state": state, "coverage": "not_recorded",
             "plan": None, "reason": reason, "receipt": None, "exclusion": exclusion}
            for dataset, role in _slots(requirement["goal"], requirement["scope"], effective)
        ],
        "dependencies": [],
        "evidence_gaps": [{"reason": reason}],
    }


def _reached(dependency):
    receipt = dependency.get("receipt")
    return bool(receipt and receipt.get("sha256")
                and receipt.get("delivery") not in {None, "not_sent", "uncertain"}
                and receipt.get("phase") not in {"skipped", "interrupted"})


def _disposition(view, key, role, table, exclusion):
    if exclusion:
        return "excluded", "task_excluded_by_saved_scope"
    if view["profile"] is None:
        return "unsupported", "requires_direct_schema3"
    key_gaps = [g["reason"] for g in view["evidence_gaps"] if g.get("dataset") == key]
    if "unsupported_profile_for_feature" in key_gaps:
        return "unsupported", "unsupported_profile_for_feature"
    if table is None:
        return "not_recorded", "required_table_receipt_missing"
    coverage, receipt, plan = (table[field] for field in ("coverage", "receipt", "plan"))
    if not receipt and plan in {"not_planned", "not_chosen"}:
        return "unselected", "feature_table_not_selected"
    guards = [guard for guard in view["dependencies"] if key in guard["targets"]]
    for guard in guards:
        if guard["state"] == "withheld":
            reached = _reached(guard)
            if receipt and receipt.get("phase") == "dependency":
                reached = True
            state = "withheld_by_prerequisite" if reached else "prerequisite_not_reached"
            return state, guard["reason"]
    if not receipt and plan == "conditional":
        return "prerequisite_not_reached", "conditional_branch_not_activated"
    if not receipt:
        if any(guard["state"] == "not_evaluated" for guard in guards):
            return "prerequisite_not_reached", "required_gate_not_accepted"
        return "not_recorded", "required_table_receipt_missing"
    if coverage == "skipped":
        if receipt["delivery"] == "uncertain":
            return "uncertain_delivery", receipt["reason"]
        if receipt["phase"] == "dependency":
            return "withheld_by_prerequisite", receipt["reason"]
        if any(guard["state"] == "not_evaluated" for guard in guards):
            return "prerequisite_not_reached", receipt["reason"] or "required_gate_not_accepted"
        return "not_attempted", receipt["reason"]
    if coverage == "missing":
        return "missing", receipt["reason"]
    if coverage == "failed":
        if receipt["delivery"] == "uncertain":
            return "uncertain_delivery", receipt["reason"]
        return "failed", receipt["reason"]
    if view["snapshot_source"] == "recovery":
        return "recovery", "not_current_recorded_input"
    if view["basis"] in {"retained", "continued", "recovery"}:
        return view["basis"], "not_current_recorded_input"
    if role == "ipv4_rib" and view["routing_scope"] and view["routing_scope"]["reason"]:
        return "scope_not_qualified", view["routing_scope"]["reason"]
    if "feature_receipt_not_bound" in key_gaps or "feature_table_not_selected" in key_gaps:
        return "unbound", "feature_receipt_not_bound"
    if any(guard["state"] != "accepted" for guard in guards):
        return "prerequisite_not_reached", "required_gate_not_accepted"
    if view["basis"] != "current":
        return "unbound", "input_origin_not_established"
    if coverage == "known_empty":
        return "current_empty", None
    if coverage == "parsed":
        return "current_nonempty", None
    return "not_recorded", "required_table_receipt_missing"


def _from_saved(snapshot, requirement, entry, scope_sha):
    view = explain_feature_plan(snapshot, requirement["device"], requirement["goal"],
                                scope=requirement["scope"])
    profile = view["profile"]
    effective = profile["effective"] if profile else None
    by_key = {table["dataset"]: table for table in view["tables"]}
    out = {**requirement, "status": "unresolved", "basis": view.get("basis"), "inputs": [],
           "dependencies": view["dependencies"], "evidence_gaps": view["evidence_gaps"]}
    for dataset, role in _slots(requirement["goal"], requirement["scope"], effective):
        table = by_key.get(dataset)
        exclusion = (
            _scope_exclusion(entry, scope_sha, dataset, effective)
            if table is None or (table["receipt"] is None and table["plan"] in {"not_planned", "not_chosen"})
            else None
        )
        state, reason = _disposition(view, dataset, role, table, exclusion)
        out["inputs"].append({
            "dataset": dataset, "role": role, "state": state, "reason": reason,
            "coverage": table["coverage"] if table else "not_recorded",
            "plan": table["plan"] if table else None, "receipt": table["receipt"] if table else None,
            "exclusion": exclusion,
        })
    if (view["status"] == "inputs_recorded" and all(item["state"] in _COVERED for item in out["inputs"])
            and all(dep["state"] == "accepted" for dep in out["dependencies"])):
        out["status"] = "complete"
    return out


def explain_coverage_census(snapshot, requirements):
    """Review explicit requirements; the caller has verified the saved run."""
    reviewed, digest = _review(requirements)
    scope_sha, scope_records = _scope_records(snapshot)
    devices = {d["name"] for d in snapshot["devices"]}
    rows = [
        _from_saved(snapshot, req, scope_records.get(req["device"]), scope_sha)
        if req["device"] in devices
        else _from_absent(req, scope_records.get(req["device"]), scope_sha)
        for req in reviewed
    ]
    by_state = Counter(item["state"] for requirement in rows for item in requirement["inputs"])
    gates = Counter(item["state"] for requirement in rows for item in requirement["dependencies"])
    total = 2 * len(reviewed)
    covered = sum(by_state[state] for state in _COVERED)
    complete = sum(requirement["status"] == "complete" for requirement in rows)
    return {
        "snapshot": snapshot["id"], "snapshot_source": snapshot.get("source"),
        "requirements_sha256": digest, "collection_scope_sha256": scope_sha,
        "status": "recorded_scope_complete" if covered == total and complete == len(reviewed)
        else "inconclusive",
        "counts": {
            "requirements": len(reviewed), "completed_requirements": complete,
            "required_inputs": total, "covered_inputs": covered, "unresolved_inputs": total - covered,
            "by_state": dict(sorted(by_state.items())), "gates": dict(sorted(gates.items())),
        },
        "requirements": rows, "statement_scope": _STATEMENT,
    }
