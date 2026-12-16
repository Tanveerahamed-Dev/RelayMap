"""Read-only, evidence-linked local checks. No expressions or executable rules."""

import io
import re
from collections import Counter, defaultdict
from functools import lru_cache
from importlib.resources import files

import textfsm

from . import ios_health, junos_tables, route_limits, tree_scopes, vedge_tables
from .catalog import COMMANDS, template_files
from .catalyst_contract import FIELDS as CATALYST_FIELDS
from .facts import inventory_facts, observed
from .meraki_contract import DATASETS, PROFILE
from .meraki_contract import FIELDS as DASHBOARD_FIELDS
from .refresh import context, retained_names
from .scopes import name_of, route_command
from .topology import circuits
from .wireless import wireless_facts

OPERATORS = {"equals", "not_equals", "contains", "one_of", "at_least", "at_most"}


@lru_cache(maxsize=256)
def columns(platform, dataset):
    if platform == ios_health.PROFILE and dataset in ios_health.COLUMNS:
        return ios_health.COLUMNS[dataset]
    if platform==junos_tables.PROFILE and dataset in junos_tables.COLUMNS:
        return junos_tables.COLUMNS[dataset]
    if route_limits.special(platform,dataset):
        return route_limits.columns(platform,dataset)
    if platform == "cisco_apic":
        from . import apic_contract
        if dataset not in apic_contract.DATASETS:
            raise ValueError("unknown APIC node dataset")
        return tuple(apic_contract.FIELDS[apic_contract.DATASETS[dataset]])
    if platform == "cisco_catalyst_center":
        if dataset not in ("devices", "interfaces", "catalyst_links"):
            raise ValueError("unknown Catalyst Center dataset")
        return tuple(CATALYST_FIELDS["links" if dataset == "catalyst_links" else dataset])
    if platform=="cisco_sdwan_manager":
        from .manager_contract import PROPERTIES
        if dataset not in PROPERTIES:
            raise ValueError("unknown Manager dataset")
        return tuple(PROPERTIES[dataset])
    if tree_scopes.tag(dataset):
        tree_scopes.command(platform,dataset)
        return columns("cisco_ios","stp")
    if name_of(dataset):
        route_command(platform, dataset)
        return columns(platform, "routes")
    if platform == PROFILE:
        op=next((key for key, value in DATASETS.items() if value==dataset),None)
        if not op:
            raise ValueError("unknown Dashboard dataset")
        return tuple(DASHBOARD_FIELDS[op])
    if platform not in COMMANDS or dataset not in COMMANDS[platform]:
        raise ValueError("unknown profile or dataset")
    lib = files("ntc_templates") / "templates"
    names = []
    for name in template_files(platform, dataset):
        template = textfsm.TextFSM(io.StringIO((lib / name).read_text("utf-8")))
        names.extend(k.lower() for k in template.header)
    if (platform,dataset)==(vedge_tables.PROFILE,"control_connections"):
        names.extend(vedge_tables.EXTRA)
    return tuple(dict.fromkeys(names))


def validate_rules(document):
    if not isinstance(document, dict) or set(document) != {"checks"}:
        raise ValueError("expected the RelayMap checks list")
    rules = document["checks"]
    if not isinstance(rules, list) or not 1 <= len(rules) <= 100:
        raise ValueError("provide 1 to 100 checks")
    names = set()
    required = {"name", "platform", "dataset", "column", "test", "expect"}
    for r in rules:
        if (not isinstance(r, dict) or not required <= r.keys() or r.keys() - required - {"where", "devices"}
                or any(not isinstance(r[k], str) or not 1 <= len(r[k]) <= 120 for k in required - {"expect"})
                or r["name"] in names or r["test"] not in OPERATORS):
            raise ValueError("invalid or duplicate check")
        names.add(r["name"])
        valid = columns(r["platform"], r["dataset"])
        where = r.get("where", {})
        if (r["column"] not in valid or not isinstance(where, dict)
                or any(k not in valid or not isinstance(v, str) or not 1 <= len(v) <= 256 for k, v in where.items())):
            raise ValueError("unknown column or invalid filter")
        devices = r.get("devices")
        if "devices" in r and (not isinstance(devices, list) or not devices or
                               any(not isinstance(d, str) or not d for d in devices) or len(set(devices)) != len(devices)):
            raise ValueError("expected a nonempty list of distinct device names")
        value = r["expect"]
        if r["test"] in {"at_least", "at_most"}:
            if type(value) is not int:
                raise ValueError("a threshold must be an integer")
        elif r["test"] == "one_of":
            if (not isinstance(value, list) or not 1 <= len(value) <= 100
                    or any(not isinstance(s, str) or not 1 <= len(s) <= 256 for s in value)):
                raise ValueError("expected a nonempty list of allowed values")
        elif type(value) is bool and r["test"] in {"equals","not_equals"}:
            continue
        elif not isinstance(value, str) or not 1 <= len(value) <= 256:
            raise ValueError("expected nonempty text")
    return rules


def _match(value, test, expected):
    if value is None or value == "" or value == []:
        return None
    if test == "contains" and isinstance(value, (str, list)):
        return expected in value
    if type(value) is bool or type(expected) is bool:
        if type(value) is not bool or type(expected) is not bool:
            return None
        return value == expected if test=="equals" else value != expected
    if type(value) is int and test in {"at_least", "at_most"}:
        return value>=expected if test=="at_least" else value<=expected
    if not isinstance(value, str):
        return None
    if test == "equals":
        return value == expected
    if test == "not_equals":
        return value != expected
    if test == "one_of":
        return value in expected
    if not re.fullmatch(r"-?[0-9]{1,48}", value):
        return None
    return int(value) >= expected if test == "at_least" else int(value) <= expected


def _evaluate(device, rule):
    table = next((t for t in device["results"] if t["dataset"] == rule["dataset"]), None)
    if table is None or table["status"] != "ok":
        return {"state": "unknown", "reason": table["error"] if table else "not_requested"}
    counts = Counter()
    samples = []
    for number, row in enumerate(table["rows"], 1):
        tests = [_match(row.get(k), "equals", value) for k, value in rule.get("where", {}).items()]
        if False in tests:
            continue
        value = row.get(rule["column"])
        match = None if None in tests else _match(value, rule["test"], rule["expect"])
        state = {True: "pass", False: "fail", None: "unknown"}[match]
        counts[state] += 1
        if state != "pass" and len(samples) < 20:
            samples.append({"row": number, "state": state, "value": value})
    state = "fail" if counts["fail"] else "unknown" if counts["unknown"] or not counts else "pass"
    return {"state": state, "counts": dict(counts), "samples": samples, "sha256": table["sha256"],
            "reason": "no_matching_rows" if not counts else "noncomparable_values" if counts["unknown"] else None}


def _held_earlier(snapshot, index, device, rule):
    """A valid saved capture can remain earlier without answering a current rule."""
    continuation = snapshot.get("continuation", {})
    record = continuation.get("retained", {}).get(str(index))
    recovered = (
        snapshot.get("schema") == 3 and snapshot["source"] == "recovery"
        and snapshot.get("original_source") == "files"
        and not snapshot.get("provider") and not snapshot.get("controller")
    )
    if record is None and not recovered:
        return None
    selected = next(((position, table) for position, table in enumerate(device["results"], 1)
                     if table["dataset"] == rule["dataset"]), None)
    # Missing, skipped and failed results already retain better specific
    # reasons. Do not replace those reasons with a historical positive.
    if selected is None or selected[1]["status"] != "ok":
        return None
    position, table = selected
    if record is not None:
        kind = "continued"
        origin = {"snapshot": continuation["parent_id"], "snapshot_sha256": continuation["parent_sha256"],
                  "device_record_sha256": record}
    else:
        kind = "recovered"
        origin = {"snapshot": snapshot["id"], "recovered_from": snapshot["recovered_from"],
                  "original_source": snapshot["original_source"]}
    return {"state": "unknown", "reason": kind + "_evidence",
            "receipt": {"basis": kind, "snapshot": snapshot["id"], "device_number": index + 1,
                        "result_number": position, "dataset": rule["dataset"], "raw_sha256": table["sha256"],
                        "origin": origin}}


def evaluate(snapshot, document):
    """Evaluate only the declared local columns. Unknown coverage cannot pass."""
    review = []
    by_name = {d["name"]: d for d in snapshot["devices"]}
    indices = {d["name"]: index for index, d in enumerate(snapshot["devices"])}
    retained=retained_names(snapshot)
    for rule in validate_rules(document):
        targets = rule.get("devices") or [n for n, d in by_name.items() if d["platform"] == rule["platform"]]
        for name in targets or [None]:
            device = by_name.get(name)
            item = {"name": rule["name"], "device": name, "dataset": rule["dataset"], "column": rule["column"]}
            if device is None or device["platform"] != rule["platform"]:
                review.append({**item, "state": "unknown", "reason": "outside_snapshot_scope"})
            elif name in retained:
                review.append({**item,"state":"unknown","reason":"not_refreshed"})
            else:
                held = _held_earlier(snapshot, indices[name], device, rule)
                review.append({**item, **(held if held is not None else _evaluate(device, rule))})
    return {"snapshot": snapshot["id"], "source": snapshot["source"], "checks": document["checks"],**context(snapshot),
            "summary": dict(Counter(r["state"] for r in review)), "evaluations": review}


def _ref(row):
    return {k: row[k] for k in ("device", "dataset", "row", "sha256")}


def assurance(snapshot, facts=None, *, wireless=None):
    """Review candidates. This is separate from explicit operator rules."""
    if facts is None:
        facts = inventory_facts(snapshot)
    issues = []
    counts = Counter()
    gaps = []
    for asset in facts["identity_review"]:
        issues.append({"check": asset["kind"], "devices": asset["devices"], "subject": asset["value"],
                       "detail": asset["scope"], "evidence": []})
    wireless = wireless_facts(snapshot, wired=False) if wireless is None else wireless
    issues.extend(wireless["review"])
    for d in snapshot["devices"]:
        for r in d["results"]:
            counts[r["status"]] += 1
            if r["status"] != "ok":
                gaps.append({"device": d["name"], "dataset": r["dataset"], "error": r["error"]})
        bindings = defaultdict(list)
        for row, ref in observed(d, "arp"):
            from .endpoint import _mac
            mac = _mac(row["mac_address"])
            if mac:
                scope = row.get("vrf") or row.get("vpn_instance")
                bindings[scope, row["ip_address"]].append((mac, ref))
        for (scope, ip), observations in bindings.items():
            if len({m for m, _ in observations}) > 1:
                issues.append({"check": "multiple_arp_macs", "devices": [d["name"]], "subject": ip,
                               "detail": scope, "evidence": [ref for _, ref in observations]})
    for port in facts["interfaces"]:
        if (str(port["admin"]).casefold() in {"admin-up", "up", "enabled"} and
                str(port["link"]).casefold() in {"link-down", "down"}):
            issues.append({"check": "admin_up_link_down", "devices": [port["device"]],
                           "subject": port["name"], "detail": port["link"], "evidence": [_ref(port)]})
    for peer in facts["peers"]:
        if (peer["protocol"] == "BGP" and peer["state"]
                and re.match(r"^(?:idle|active|connect|opensent|openconfirm)\b", peer["state"], re.IGNORECASE)):
            issues.append({"check": "bgp_transitional_state", "devices": [peer["device"]],
                           "subject": peer["peer"], "detail": peer["state"], "evidence": [_ref(peer)]})
    from . import junos_chassis
    if junos_chassis.available(snapshot):
        for finding in junos_chassis.observations(snapshot)["review"]:
            issues.append({"check":"chassis_review", "devices":[finding["device"]],
                           "subject":finding["subject"], "detail":finding["reason"], "evidence":finding["proof"]})
    # Controller link assertions are not direct discovery advertisements.
    if "apic" in snapshot:
        from .apic_model import review
        issues.extend(review(snapshot))
        pairs = []
    elif "catalyst" in snapshot:
        from .catalyst_model import review
        issues.extend(review(snapshot))
        pairs = []
    else:
        pairs = circuits(snapshot["links"])
    for link in pairs:
        if not link["both_ends"]:
            inputs = [snapshot["links"][i-1] for i in link["observations"]]
            first = inputs[0]
            reason = "one_sided" if link["target"] else first["match"]
            if first.get("local_port_source") in {"ambiguous", "disagreement", "unreported"}:
                reason = first["local_port_source"]
            issues.append({"check": "neighbor_review", "devices": [link["source"]],
                           "subject": first["neighbor"], "detail": reason,
                           "evidence": [{"device": r["source"],
                                         "dataset": "neighbors" if "controller" in snapshot else r["protocol"].lower(),
                                         "row": r.get("row"), "sha256": r["sha256"]} for r in inputs]})
    return {"snapshot": snapshot["id"], "source": snapshot["source"], "dataset_coverage": dict(counts),
            **context(snapshot),
            "gaps": gaps, "review": issues,
            "evaluated": {"interface_rows": len(facts["interfaces"]), "peer_rows": len(facts["peers"]),
                          "neighbor_pairs": len(pairs), "identity_records": len(facts["devices"])},
            "scope": "Review candidates from captured rows only. Missing and unrequested tables are unevaluated."}
