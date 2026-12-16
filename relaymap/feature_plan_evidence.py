"""Explain recorded feature inputs without adding or running commands."""

import hashlib
import re

from . import collection_scope, route_limits, scopes
from .catalog import COMMANDS, profile_commands
from .family_evidence import classify_with_family_evidence
from .identification import VERSION_PROFILES
from .refresh import previous, prior_origin
from .routing import select_route_table


_SHA256 = re.compile(r"[0-9a-f]{64}")
_GOALS = {"endpoint", "ipv4-rib"}
_UNKNOWN = (
    "address_or_workload_identity", "cross_device_scope_equivalence",
    "physical_attachment", "topology", "forwarding", "policy", "nat",
    "service_reachability", "packet_delivery",
)
_SCOPE = (
    "A feature input review for one verified saved device. A recorded command is not "
    "permission to send it again. Offline capture times record local processing, not "
    "device observation time. Accepted native rows or an accepted empty reply do not "
    "establish complete collection, relationships, attachment, path or packet delivery."
)


def _requested_scope(goal, scope):
    if scope is None:
        return None
    if goal != "ipv4-rib" or not isinstance(scope, str):
        raise ValueError("an explicit routing scope applies only to ipv4-rib")
    if scope == "@unnamed" or scope.casefold() in {"default", "global"}:
        return scope
    return scopes.name_of("routes." + scope)


def _basis(snapshot, index):
    origin = prior_origin(snapshot, index)
    if str(index) in previous(snapshot):
        basis = "retained"
    elif origin:
        basis = "continued"
    elif snapshot.get("source") == "recovery":
        basis = "recovery"
    else:
        basis = "current"
    return {
        "basis": basis,
        "origin_snapshot": origin["id"] if origin else snapshot["id"],
        "origin_snapshot_sha256": origin["sha256"] if origin else None,
    }


def _receipt(result, number, origin, mode):
    if result is None:
        return None
    capture = result.get("captured")
    return {
        "result_number": number,
        "command": result.get("command"),
        "status": result.get("status"),
        "reason": result.get("error"),
        "phase": result.get("phase"),
        "delivery": result.get("delivery"),
        "sha256": result.get("sha256"),
        "captured": capture,
        "clock": ("local_processing" if mode in {"files", "toolkit"} else "local_capture")
        if capture else None,
        "row_count": len(result["rows"]) if result["status"] == "ok" else None,
        **origin,
    }


def _advisory(snapshot, plan, effective, version, body):
    if body is None:
        return None
    if type(body) is not bytes:
        raise ValueError("saved version evidence must be bytes")
    if version is None or version["status"] != "ok":
        return {"state": "withheld", "reason": "version_not_accepted"}
    sha = version.get("sha256")
    if (len(body) > snapshot["max_bytes"] or not _SHA256.fullmatch(sha or "")
            or hashlib.sha256(body).hexdigest() != sha):
        return {"state": "withheld", "reason": "version_digest_mismatch"}
    if effective not in VERSION_PROFILES:
        return {"state": "withheld", "reason": "profile_not_qualified_for_family", "sha256": sha}
    candidates = plan.candidates if plan.platform == "auto" or plan.confirm_platform else (effective,)
    decision, family = classify_with_family_evidence(body, candidates)
    if decision["matched_profile"] != effective:
        return {"state": "withheld", "reason": decision["error"] or "version_profile_mismatch",
                "sha256": sha}
    return {**family, "sha256": sha}


def _profile(snapshot, plan, record, version, version_receipt, body):
    reported = record.get("platform")
    effective = reported if reported in COMMANDS else None
    detail = version.get("identification") if version else None
    match = detail.get("matched_profile") if detail else None
    needs = plan.platform == "auto" or plan.confirm_platform
    accepted = (match if match == effective and _bound(version_receipt, plan.commands.get("version"))
                else None)
    if not needs:
        state = "declared"
    elif accepted:
        state = "auto_selected" if plan.platform == "auto" else "confirmed"
    elif detail:
        state = "withheld"
    elif version and version.get("sha256"):
        state = "decision_not_retained"
    else:
        state = "no_version_response"
    return {
        "declared": plan.platform,
        "effective": effective,
        "selection": state,
        "version_required": needs,
        "candidate_version_match": match,
        "accepted_version_match": accepted,
        "version_receipt": version_receipt,
        "family_evidence": _advisory(snapshot, plan, effective, version, body),
    }


def _bound(receipt, command):
    return bool(receipt and receipt["status"] == "ok" and command is not None
                and receipt["command"] == command and receipt["captured"]
                and _SHA256.fullmatch(receipt["sha256"] or ""))


def _coverage(receipt):
    if not receipt:
        return "not_recorded"
    if receipt["status"] == "ok":
        return "parsed" if receipt["row_count"] else "known_empty"
    if receipt["status"] == "skipped":
        return "skipped"
    if receipt["reason"] == "missing_capture":
        return "missing"
    return "failed"


def _routing_request(effective, scope):
    base = "route_detail" if effective == "huawei_vrp" else "routes"
    if scope is None:
        return base, "base"
    if scope == "@unnamed" or scope.casefold() in {"default", "global"}:
        return base, "native_literal"
    return "routes." + scope, "guarded_named"


def explain_feature_plan(snapshot, device, goal, *, scope=None, version_body=None):
    """Review one already verified snapshot. No raw reply is returned or read here."""
    if not isinstance(goal, str) or goal not in _GOALS:
        raise ValueError("choose endpoint or ipv4-rib")
    scope = _requested_scope(goal, scope)
    if not isinstance(device, str):
        raise ValueError("choose one exact saved device name")
    found = [(i, d) for i, d in enumerate(snapshot["devices"]) if d["name"] == device]
    if len(found) != 1:
        raise ValueError("choose one exact saved device name")
    index, record = found[0]
    out = {
        "snapshot": snapshot["id"], "snapshot_source": snapshot.get("source"),
        "device": device, "goal": goal, "scope_requested": scope,
        "status": "inconclusive", "profile": None, "tables": [], "dependencies": [],
        "transport": None, "basis": None, "origin_snapshot": None, "origin_snapshot_sha256": None,
        "routing_scope": None,
        "normalization": {"native_inputs": "not_established", "ios_scoped_projection": "not_applicable",
                          "unestablished": list(_UNKNOWN)},
        "evidence_gaps": [], "statement_scope": _SCOPE,
    }
    if snapshot.get("provider") or snapshot.get("schema") != 3:
        out["evidence_gaps"] = [{"reason": "requires_direct_schema3"}]
        return out

    plan = collection_scope.bind(snapshot)[index]
    origin = _basis(snapshot, index)
    mode = record["session"]["mode"]
    results = record["results"]
    by_key = {item["dataset"]: (i, item) for i, item in enumerate(results, 1)}

    def receipt(key):
        number, item = by_key.get(key, (None, None))
        return _receipt(item, number, origin, mode)

    version = by_key.get("version", (None, None))[1]
    profile = _profile(snapshot, plan, record, version, receipt("version"), version_body)
    out.update(profile=profile, transport=record.get("transport"), **origin)
    effective = profile["effective"]
    preview = plan.preview()
    commands = dict(preview["commands"])
    alternatives = preview.get("after_identification", {})
    if profile["selection"] == "auto_selected":
        commands.update(alternatives.get(effective, {}))

    gaps = out["evidence_gaps"]

    def gap(reason, dataset=None):
        entry = {"reason": reason}
        if dataset is not None:
            entry["dataset"] = dataset
        if entry not in gaps:
            gaps.append(entry)

    if snapshot["source"] == "recovery" or origin["basis"] != "current":
        gap("earlier_or_recovered_evidence")
    if not effective:
        gap("profile_not_resolved")
    identity_ready = not profile["version_required"] or profile["accepted_version_match"] is not None
    if not identity_ready:
        gap("required_profile_decision_not_accepted", "version")

    dependencies = out["dependencies"]
    guarded = {}
    roles = {}
    if "version" in commands or version is not None:
        roles["version"] = "identification"
    route_key, scope_kind = None, None
    if goal == "endpoint":
        required = ("arp", "mac")
        roles.update(arp="address_resolution", mac="learned_forwarding")
    else:
        route_key, scope_kind = _routing_request(effective, scope)
        required = ("interfaces", route_key)
        roles.update(interfaces="interface_context")
        roles[route_key] = "ipv4_rib"
        if scope_kind == "guarded_named":
            roles["vrfs"] = "prerequisite"
            guarded.setdefault(route_key, []).append("vrfs")
        rule = next((rule for rule in plan.route_limits if rule.target == route_key), None)
        if rule:
            roles[rule.summary] = "prerequisite"
            guarded.setdefault(route_key, []).append(rule.summary)
            if scope_kind == "guarded_named":
                guarded.setdefault(rule.summary, []).append("vrfs")

    if profile["version_required"]:
        for key in roles:
            if key != "version":
                guarded.setdefault(key, []).insert(0, "version")
        dependencies.append({
            "kind": "version_profile", "dataset": "version", "targets": list(required),
            "state": "accepted" if identity_ready else "withheld",
            "reason": None if identity_ready else "required_profile_decision_not_accepted",
            "receipt": receipt("version"),
        })

    for key in required:
        if not effective:
            continue
        if key.startswith("routes.") and effective not in scopes.PROFILES:
            gap("unsupported_profile_for_feature", key)
        elif not key.startswith("routes.") and key not in profile_commands(effective):
            gap("unsupported_profile_for_feature", key)

    if route_key and route_key in commands:
        number, route = by_key.get(route_key, (len(results) + 1, None))
        earlier = results[:number - 1]
        no_attempt = None
        if not identity_ready:
            no_attempt = "profile_decision_withheld"
        elif route is None or route.get("phase") in {"skipped", "interrupted"}:
            no_attempt = "no_recorded_gate_attempt"
        named_block = False
        if scope_kind == "guarded_named" and effective in scopes.PROFILES:
            detail = scopes.decision(effective, route_key, earlier) if not no_attempt else None
            reason = detail["reason"] if detail else no_attempt
            if not reason and not _bound(receipt("vrfs"), commands.get("vrfs")):
                reason = "prerequisite_receipt_not_bound"
            dependencies.append({
                "kind": "named_vrf", "dataset": "vrfs", "targets": [route_key],
                "state": "not_evaluated" if no_attempt else "withheld" if reason else "accepted",
                "reason": reason, "receipt": receipt("vrfs"), "detail": detail,
            })
            if reason and not no_attempt:
                gap(reason, route_key)
                named_block = True
        rule = next((limit for limit in plan.route_limits if limit.target == route_key), None)
        if rule is not None:
            summary_key = rule.summary
            count_not_attempted = no_attempt or ("named_vrf_prerequisite_withheld" if named_block else None)
            limit = route_limits.decision(effective, route_key, earlier, plan.route_limits) if not count_not_attempted else None
            reason = limit["reason"] if limit else count_not_attempted
            if not reason and not _bound(receipt(summary_key), commands.get(summary_key)):
                reason = "prerequisite_receipt_not_bound"
            dependencies.append({
                "kind": "route_count", "dataset": summary_key, "targets": [route_key],
                "state": "not_evaluated" if count_not_attempted else "withheld" if reason else "accepted",
                "reason": reason, "receipt": receipt(summary_key), "detail": limit,
            })
            if reason and not count_not_attempted:
                gap(reason, route_key)

    ordered = list(dict.fromkeys([*commands, *by_key, *roles]))
    for key in ordered:
        if key not in roles:
            continue
        bound = receipt(key)
        conditional = [{"profile": tag, "command": options[key]}
                       for tag, options in alternatives.items() if key in options]
        command = commands.get(key)
        guard = guarded.get(key, [])
        coverage = _coverage(bound)
        state = ("guarded" if guard else "approved") if command is not None else (
            ("not_chosen" if identity_ready else "conditional") if conditional else "not_planned"
        )
        row = {"dataset": key, "role": roles[key], "plan": state,
               "planned_command": command, "conditional_commands": conditional,
               "guarded_by": guard, "receipt": bound, "coverage": coverage}
        out["tables"].append(row)
        if key not in required:
            continue
        if command is None:
            gap("feature_table_not_selected", key)
        if coverage not in {"parsed", "known_empty"}:
            gap((bound and bound["reason"]) or coverage, key)
        elif not _bound(bound, command):
            gap("feature_receipt_not_bound", key)

    if route_key:
        state, reason = "base_table_no_vrf_selected", None
        if scope_kind != "base":
            native = "" if scope == "@unnamed" else scope
            route = by_key.get(route_key, (None, None))[1]
            state, reason = "withheld", "routing_scope_not_observed"
            if route is not None and route["status"] == "ok" and route_key in commands:
                if scope_kind == "guarded_named":
                    chosen, _, failure = select_route_table(record, native)
                    if failure:
                        reason = failure["reason"]
                    elif chosen is route:
                        state, reason = "recorded_scope", None
                elif any(row.get("vrf") == native for row in route["rows"]):
                    state, reason = "recorded_scope", None
            if reason:
                gap(reason, route_key)
        out["routing_scope"] = {
            "kind": scope_kind, "requested": scope, "dataset": route_key,
            "state": state, "reason": reason,
        }

    if goal == "endpoint" and effective == "cisco_ios":
        out["normalization"]["ios_scoped_projection"] = (
            "requires_separate_device_vlan_query" if not gaps else "inputs_not_established"
        )
    if not gaps:
        out["status"] = "inputs_recorded"
        out["normalization"]["native_inputs"] = "accepted_native_inputs"
    return out
