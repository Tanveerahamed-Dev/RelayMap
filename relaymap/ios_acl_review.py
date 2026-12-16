"""Same-run literal ACL reference and separately modeled reviewed saved display."""

from datetime import datetime
from pathlib import Path
import re

from .catalog import command_for
from .engine import digest, verify
from .inventory import checked_subdir, decode_json, read_file
from .ios_acl_reference_audit import _DIRECTIONAL, _INTERFACE, _NAMED, audit_ios_acl_reference
from .ipv4_acl_evidence import MAX_ACL_BYTES, explain_ipv4_acl
from .refresh import previous, prior_origin
from .storage import local_output


_DATASET = "ip_interfaces"
_SHA = re.compile(r"[0-9a-f]{64}")
_RUN = re.compile(r"[0-9a-f]{32}")
_INPUT_MAX = 32 << 10
_POLICY_FIELDS = {"schema", "snapshot", "device", "interface", "direction", "acl", "flow", "expected_sequences"}
_SCOPE = (
    "Two independently checked saved artifacts: one printed interface ACL name reference, "
    "and one operator-associated reviewed ACL display for one declared tuple. "
    "Matching names/digests do not authenticate the origin of the separately supplied display "
    "or establish deployed attachment, rule order against other policies, packet treatment, "
    "firewall state, NAT, forwarding, return traffic or service reachability."
)


def _selector(interface, direction, name):
    if (not isinstance(interface, str) or not _INTERFACE.fullmatch(interface) or _DIRECTIONAL.search(interface)):
        raise ValueError("choose one exact IOS interface label")
    if not isinstance(direction, str) or direction not in {"inbound", "outgoing"}:
        raise ValueError("choose inbound or outgoing exactly")
    if (not isinstance(name, str) or not _NAMED.fullmatch(name) or name.casefold() in {"not", "set"}):
        raise ValueError("choose one exact named IPv4 ACL label")


def _capture_bound(value):
    try:
        return isinstance(value, str) and datetime.fromisoformat(value).utcoffset() is not None
    except ValueError:
        return False


def explain_saved_acl_reference(root, snapshot, device, interface, direction, acl_name):
    """Bind the raw IOS display to its source digest and exact native reference."""
    _selector(interface, direction, acl_name)
    matches = [(i, d) for i, d in enumerate(snapshot["devices"]) if d["name"] == device]
    if len(matches) != 1:
        raise ValueError("choose one exact inventory device name")
    index, record = matches[0]
    prior = prior_origin(snapshot, index)
    provider = bool(snapshot.get("provider") or snapshot.get("controller"))
    basis = ("controller" if provider else
             "recovery" if snapshot.get("source") == "recovery" else
             "retained" if str(index) in previous(snapshot) else
             "continued" if prior else "current")
    platform = record.get("platform")
    out = {
        "schema": 1, "kind": "saved_ios_acl_reference", "snapshot": snapshot["id"],
        "snapshot_source": snapshot.get("source"), "device": device, "platform": platform,
        "interface": interface, "direction": direction, "acl": acl_name, "basis": basis,
        "origin_snapshot": prior["id"] if prior else snapshot["id"],
        "origin_snapshot_sha256": prior["sha256"] if prior else None,
        "status": "inconclusive", "reason": None, "receipt": None, "raw_audit": None,
        "statement_scope": _SCOPE,
    }

    def held(reason):
        return {**out, "reason": reason}

    if provider or snapshot.get("schema") != 3:
        return held("requires_direct_schema3")
    if platform != "cisco_ios":
        return held("unsupported_profile")
    choices = [(i, table) for i, table in enumerate(record["results"], 1) if table["dataset"] == _DATASET]
    if len(choices) != 1:
        return held("not_recorded" if not choices else "duplicate_dataset")
    number, table = choices[0]
    out["receipt"] = {
        "dataset": _DATASET, "device_number": index + 1, "result_number": number,
        "status": table["status"], "sha256": table.get("sha256"), "captured": table.get("captured"),
        "error": table.get("error"), "rows": len(table["rows"]) if table["status"] == "ok" else None,
    }
    if table["status"] != "ok":
        return held("native_result_not_accepted")
    if (table.get("command") != command_for(platform, _DATASET)
            or not isinstance(table.get("sha256"), str) or not _SHA.fullmatch(table["sha256"])
            or not _capture_bound(table.get("captured"))):
        return held("native_receipt_unbound")
    if basis != "current":
        return held("earlier_or_recovered")
    raw_dir = checked_subdir(root, "raw")
    reply = read_file(raw_dir / f"{index}-{_DATASET}.bin", snapshot["max_bytes"])
    if digest(reply) != table["sha256"]:
        raise ValueError("IPv4 interface response changed after verification")
    check = audit_ios_acl_reference(reply, table["rows"], table.get("ipv4_context"),
                                    interface=interface, direction=direction, acl_name=acl_name)
    out["raw_audit"] = check
    if check["status"] != "recorded_reference":
        return held(check["reason"])
    if check["source"]["sha256"] != table["sha256"]:
        return held("reference_source_hash_mismatch")
    return {**out, "status": "recorded_reference", "reason": "exact_printed_interface_reference"}


def explain_reviewed_acl_pair(root, declaration_file, display_file, *, expected, expected_declaration, expected_display):
    """Compare one literal observed reference with an explicitly associated saved model."""
    for pin, label in ((expected, "snapshot"), (expected_declaration, "review declaration"),
                       (expected_display, "reviewed ACL display")):
        if not isinstance(pin, str) or not _SHA.fullmatch(pin):
            raise ValueError(f"provide the exact lowercase SHA-256 for {label}")
    declaration = read_file(local_output(Path(declaration_file)), _INPUT_MAX)
    if digest(declaration) != expected_declaration:
        raise ValueError("ACL review declaration digest mismatch")
    body = read_file(local_output(Path(display_file)), MAX_ACL_BYTES)
    if digest(body) != expected_display:
        raise ValueError("reviewed ACL display digest mismatch")
    request = decode_json(declaration)
    if (type(request) is not dict or request.keys() != _POLICY_FIELDS
            or type(request["schema"]) is not int or request["schema"] != 1
            or not isinstance(request["snapshot"], str) or not _RUN.fullmatch(request["snapshot"])
            or not isinstance(request["device"], str) or not request["device"] or len(request["device"]) > 96):
        raise ValueError("use a versioned ACL review declaration for one snapshot, device, interface and direction")
    _selector(request["interface"], request["direction"], request["acl"])
    # The reviewed declaration must list a nonempty explicit sequence set.
    # Numeric and ordering checks stay with the standalone strict ACL parser.
    sequences = request["expected_sequences"]
    if not isinstance(sequences, list) or not sequences:
        raise ValueError("the ACL review declaration needs an ordered nonempty sequence list")
    snapshot = verify(root, expected=expected)
    out = {
        "schema": 1, "kind": "saved_acl_reference_and_model", "snapshot": snapshot["id"],
        "status": "inconclusive", "reason": None, "reference": None, "model": None,
        "input_pins": {"snapshot_sha256": expected, "declaration_sha256": expected_declaration,
                       "reviewed_display_sha256": expected_display},
        "association_basis": "operator_supplied_display_with_exact_digest_and_literal_name",
        "unestablished": [
            "display_attribution", "actual_interface_attachment", "applied_order", "policy_enforcement",
            "nat", "active_fib", "packet_treatment", "return_traffic", "service_reachability",
        ],
        "statement_scope": _SCOPE,
    }
    if request["snapshot"] != snapshot["id"]:
        return {**out, "reason": "declaration_snapshot_mismatch"}
    out["reference"] = explain_saved_acl_reference(root, snapshot, request["device"], request["interface"],
                                                   request["direction"], request["acl"])
    out["model"] = explain_ipv4_acl(body, request["flow"], acl=request["acl"],
                                    expected_sha256=expected_display, expected_sequences=sequences)
    if out["reference"]["status"] != "recorded_reference":
        return {**out, "reason": "saved_reference_unqualified"}
    if out["model"]["status"] not in ("modeled_permit", "modeled_deny"):
        return {**out, "reason": "saved_display_model_unqualified"}
    return {**out, "status": "reviewed_reference_and_model"}
