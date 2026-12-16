"""Project only explicitly selected, raw-qualified edges from a rebuilt saved review."""

from collections import Counter, defaultdict
from datetime import datetime
from hashlib import sha256
from json import JSONEncoder
import re

from .engine import digest, encode
from .ios_cdp_port_audit import _PORT as _IOS_CDP_PORT
from .lldp_port_audit import _LOCAL as _LLDP_LOCAL, _REMOTE as _LLDP_REMOTE
from .review_request import validate_review_request


_MAX_REVIEW = 16 << 20
_MAX_LOCATORS = 16
_MAX_CHAIN_ITEMS = 64
_ENCODER = JSONEncoder(ensure_ascii=True, allow_nan=False, separators=(",", ":"), sort_keys=True)
_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
_RUN = re.compile(r"[0-9a-f]{32}", re.ASCII)
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", re.ASCII)
_PORT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63}", re.ASCII)
_TOKEN = re.compile(r"[a-z][a-z0-9_]{0,95}", re.ASCII)
_DIRECT = {"files", "toolkit", "ssh", "network"}
_BASES = {"current", "retained", "continued", "recovery", "controller"}
_THREE = {"adjacency", "lldp_pair", "cdp_pair"}
_STATES = ("drawable", "evidence_only", "needs_review", "not_selected")
_PAIR = {
    "lldp_pair": ("lldp", "saved_lldp_port_pair", "recorded_reciprocal_lldp_detail", "recorded_lldp_detail_ports"),
    "cdp_pair": ("cdp", "saved_ios_cdp_port_pair", "recorded_reciprocal_ios_cdp_detail",
                 "recorded_ios_cdp_detail_ports"),
}
_SCOPE = (
    "Only the exact explicitly reviewed port pairs are in scope. Drawn edges summarize two current, "
    "raw-qualified detailed neighbor observations from the same saved run; the same pair selected again "
    "is not additional corroboration. Summary and legacy adjacency remain evidence-only. A conflicting "
    "current detailed observation withholds drawing without erasing the underlying observations. "
    "Unselected or withheld does not mean no link. No device identity, physical wiring, live link state, "
    "complete topology, VLAN path, forwarding or packet delivery is established."
)


def _match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _positive(value):
    return type(value) is int and 1 <= value <= (1 << 31) - 1


def _basis_stamp(value):
    if not isinstance(value, str) or len(value) > 40:
        return False
    try:
        return datetime.fromisoformat(value).utcoffset() is not None
    except (ValueError, OverflowError):
        return False


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, list) else []


def _anchor(value):
    return (type(value) is dict and value.keys() == {"id", "source", "finished", "sha256"}
            and _match(_RUN, value["id"]) and _match(_TOKEN, value["source"])
            and _match(_SHA, value["sha256"]) and _basis_stamp(value["finished"]))


def _review_digest(value):
    hashed = sha256()
    length = 1
    buffer = bytearray()
    try:
        for part in _ENCODER.iterencode(value):
            length += len(part)
            if length > _MAX_REVIEW:
                raise ValueError("saved review exceeds the topology projection byte limit")
            buffer.extend(part.encode("ascii"))
            if len(buffer) >= 32768:
                hashed.update(buffer)
                buffer.clear()
    except (TypeError, OverflowError, RecursionError, UnicodeError):
        raise ValueError("invalid saved review representation") from None
    buffer.extend(b"\n")
    hashed.update(buffer)
    return hashed.hexdigest()


def _validated(review, expected):
    if not _match(_SHA, expected):
        raise ValueError("supply the exact lowercase saved review SHA-256")
    if (type(review) is not dict or review.keys() != {
            "schema", "kind", "request_sha256", "run", "baseline", "lineage", "questions", "counts", "scope",
        } or type(review["schema"]) is not int or review["schema"] not in (1, 2)
            or review["kind"] != "saved_snapshot_evidence_review" or not _anchor(review["run"])
            or not _match(_SHA, review["request_sha256"])
            or (review["baseline"] is not None and (not _anchor(review["baseline"])
                or review["baseline"]["id"] == review["run"]["id"]))
            or (review["lineage"] is not None and not isinstance(review["lineage"], dict))
            or not isinstance(review["scope"], str) or type(review["questions"]) is not list
            or not 1 <= len(review["questions"]) <= 24):
        raise ValueError("invalid rebuilt saved review envelope for topology projection")
    items = review["questions"]
    if any(type(item) is not dict or item.keys() != {"request", "qualification", "evidence"}
           or not isinstance(item["evidence"], dict)
           or item["qualification"] not in ("recorded", "needs_review") for item in items):
        raise ValueError("invalid rebuilt topology review question envelope")
    questions = [item["request"] for item in items]
    if validate_review_request({"schema": 1, "questions": questions})["questions"] != questions:
        raise ValueError("saved topology question selectors are not canonical")
    counts = Counter(item["qualification"] for item in items)
    if (not isinstance(review["counts"], dict) or any(type(v) is not int for v in review["counts"].values())
            or review["counts"] != {key: counts[key] for key in ("recorded", "needs_review")}):
        raise ValueError("saved topology review count mismatch")
    if _review_digest(review) != expected:
        raise ValueError("saved topology review SHA-256 mismatch")


def _reason(value):
    return value if _match(_TOKEN, value) else None


def _reasons(values):
    result = []
    for item in _list(values)[:_MAX_CHAIN_ITEMS]:
        token = _reason(item.get("reason")) if isinstance(item, dict) else _reason(item)
        if token and token not in result:
            result.append(token)
            if len(result) == _MAX_LOCATORS:
                break
    return result


def _run_echo(view, q, run):
    return ((view.get("snapshot"), view.get("snapshot_source"), view.get("source"), view.get("target"))
            == (run["id"], run["source"], q["source"], q["target"]))


def _edge(value, q):
    if (type(value) is not dict or value.keys() != {"from", "from_port", "to", "to_port"}
            or (value["from"], value["to"]) != (q["source"], q["target"])
            or value["from"] == value["to"] or not _match(_PORT, value["from_port"])
            or not _match(_PORT, value["to_port"])):
        return None
    return dict(value)


def _ports_fit(dataset, side, local, remote):
    profile = side.get("platform")
    if dataset == "cdp":
        return profile == "cisco_ios" and _match(_IOS_CDP_PORT, local) and _match(_IOS_CDP_PORT, remote)
    return (isinstance(profile, str) and profile in _LLDP_LOCAL
            and _match(_LLDP_LOCAL[profile], local) and _match(_LLDP_REMOTE, remote))


def _origin(view, run):
    basis, origin, pin = (view.get(k) for k in ("basis", "origin_snapshot", "origin_snapshot_sha256"))
    if (not isinstance(basis, str) or basis not in _BASES or not _match(_RUN, origin) or (pin is not None and not _match(_SHA, pin))
            or (basis == "current" and (origin != run["id"] or pin is not None))
            or (basis in {"retained", "continued"} and (origin == run["id"] or pin is None))):
        return None
    return {"basis": basis, "origin_snapshot": origin, "origin_snapshot_sha256": pin}


def _locator(ref, source, run, *, dataset, proof, device, peer, local, remote, direction, observation, lines=None):
    origin = _origin(source, run)
    if (origin is None or not _match(_LABEL, device) or not _match(_LABEL, peer)
            or not _match(_PORT, local) or not _match(_PORT, remote)
            or not isinstance(ref, dict) or ref.get("dataset") != dataset
            or ref.get("binding") != "bound" or not _positive(ref.get("row"))
            or not _match(_SHA, ref.get("sha256")) or not _basis_stamp(ref.get("captured"))
            or not _positive(observation)):
        return None
    return {"proof": proof, "direction": direction, "device": device, "peer": peer,
            "local_port": local, "remote_port": remote, "dataset": dataset, "row": ref["row"],
            "sha256": ref["sha256"], "captured": ref["captured"], "observation": observation,
            **origin, "raw_lines": lines or {}}


def _side_locator(view, edge, run, direction, dataset, positive):
    if not isinstance(view, dict) or view.get("direction") != direction:
        return None
    a, b = ("from", "to") if direction == "forward" else ("to", "from")
    device, peer, local, remote = (edge[a], edge[b], edge[a + "_port"], edge[b + "_port"])
    if ((view.get("snapshot"), view.get("snapshot_source"), view.get("device"),
         view.get("local_port"), view.get("remote_port")) != (run["id"], run["source"], device, local, remote)):
        return None
    ref = view.get("receipt")
    found = _locator(ref, view, run, dataset=dataset, proof="native_only", device=device, peer=peer,
                     local=local, remote=remote, direction=direction, observation=view.get("observation"))
    if found is None or found["basis"] != "current" or run["source"] not in _DIRECT:
        return found
    table, audit = _dict(view.get("table_receipt")), _dict(view.get("raw_audit"))
    witness = _dict(audit.get("witness"))
    raw_fields = ("local_line", "remote_line", "name_line", "management_line") if dataset == "cdp" else (
        "local_line", "remote_line", "name_line", "address_line",
    )
    count = table.get("parsed_rows")
    reported = audit.get("declared_entries")
    complete = (all(_positive(audit.get(key)) and audit[key] == count for key in ("raw_count", "parsed_count"))
                and ((dataset == "cdp" and _positive(audit.get("context_count")) and audit["context_count"] == count
                      and (reported is None or _positive(reported) and reported == count))
                     or (dataset == "lldp" and _positive(reported) and reported == count)))
    if (view.get("status") == positive and view.get("reason") is None and audit.get("status") == "qualified" and complete
            and audit.get("reason") is None and _ports_fit(dataset, view, local, remote)
            and table.get("status") == "ok" and table.get("error") is None and table.get("dataset") == dataset
            and (table.get("sha256"), table.get("captured")) == (found["sha256"], found["captured"])
            and all(_positive(table.get(k)) for k in ("device_number", "result_number", "parsed_rows"))
            and _positive(witness.get("row_number")) and witness["row_number"] == found["row"] <= table["parsed_rows"]
            and (witness.get("local_port"), witness.get("remote_port")) == (local, remote)
            and all(_positive(witness.get(key)) for key in raw_fields)
            and (witness["name_line"] < witness["local_line"] == witness["remote_line"] < witness["management_line"]
                 and witness.get("address_state") in ("explicit", "entry_differs") if dataset == "cdp"
                 else witness["local_line"] != witness["remote_line"] and
                 max(witness["local_line"], witness["remote_line"]) < witness["name_line"] < witness["address_line"])):
        return {**found, "proof": "raw_detailed", "raw_lines": {key: witness[key] for key in raw_fields}}
    return found


def _legacy_locators(view, question, run):
    hops = _list(view.get("hops"))
    found, truncated = [], len(hops) > _MAX_CHAIN_ITEMS
    for hop in hops[:_MAX_CHAIN_ITEMS]:
        witnesses = _list(_dict(hop).get("witnesses"))
        truncated = truncated or len(witnesses) > _MAX_CHAIN_ITEMS
        for w in witnesses[:_MAX_CHAIN_ITEMS]:
            witness = _dict(w)
            direction = witness.get("direction")
            if direction not in ("forward", "reverse"):
                continue
            a, b = ("from", "to") if direction == "forward" else ("to", "from")
            device, peer, local, remote = (hop.get(a), hop.get(b), hop.get(a + "_port"), hop.get(b + "_port"))
            protocol = witness.get("protocol")
            dataset = {"LLDP": "lldp", "CDP": "cdp"}.get(protocol) if isinstance(protocol, str) else None
            if (dataset is None or witness.get("source") != device
                    or (device, peer) not in ((question["source"], question["target"]),
                                              (question["target"], question["source"]))):
                continue
            origins = [(witness.get("receipt"), dataset, "legacy_native")]
            if dataset == "lldp" and witness.get("local_port_source") in ("summary", "corroborated"):
                origins.append((witness.get("local_port_receipt"), "lldp_summary", "legacy_summary"))
            for receipt, key, proof in origins:
                locator = _locator(receipt, witness, run, dataset=key, proof=proof, device=device, peer=peer,
                                   local=local, remote=remote, direction=direction, observation=witness.get("observation"))
                if locator is None:
                    continue
                if len(found) == _MAX_LOCATORS:
                    return found, True
                found.append(locator)
    return found, truncated


def _selected(item, run):
    question, evidence = item["request"], item["evidence"]
    kind = question["kind"]
    card = {
        "id": question["id"], "kind": kind,
        "source": question["source"] if kind in _THREE else None,
        "target": question["target"] if kind in _THREE else None,
        "saved_qualification": item["qualification"], "source_status": _reason(evidence.get("status")),
        "status": "not_selected", "reason": "outside_selected_topology_questions", "evidence_gaps": [],
        "selected_hop_count": None, "observed_edge": None, "edge_id": None, "locators": [],
        "locators_truncated": False, "conflict_witnesses": [], "conflict_witnesses_truncated": False,
    }
    if kind not in _THREE:
        return card
    gaps = _reasons(evidence.get("evidence_gaps"))
    why = _reason(evidence.get("reason")) or (gaps[0] if gaps else None)
    echo = _run_echo(evidence, question, run)
    card.update(evidence_gaps=gaps, status="needs_review", reason=why or "saved_topology_evidence_withheld")
    if kind == "adjacency":
        if echo and type(evidence.get("hops")) is list:
            card["selected_hop_count"] = len(evidence["hops"])
            card["locators"], card["locators_truncated"] = _legacy_locators(evidence, question, run)
        if echo and item["qualification"] == "recorded" and evidence.get("status") == "recorded_adjacency":
            card.update(status="evidence_only", reason="legacy_adjacency_is_evidence_only")
        return card
    dataset, expected_kind, positive, source_status = _PAIR[kind]
    if not echo or type(evidence.get("schema")) is not int or evidence["schema"] != 1 or evidence.get("kind") != expected_kind:
        if item["qualification"] == "recorded":
            card["reason"] = "saved_detailed_pair_anchor_mismatch"
        return card
    hops = evidence.get("selected_hop_count")
    card["selected_hop_count"] = hops if type(hops) is int and 0 <= hops <= _MAX_CHAIN_ITEMS else None
    edge = _edge(evidence.get("edge"), question)
    if edge is None or type(hops) is not int or hops != 1:
        if item["qualification"] == "recorded":
            card["reason"] = "saved_detailed_pair_requires_one_exact_edge"
        return card
    card["observed_edge"] = edge
    views = _list(evidence.get("inputs"))
    # A recognized one-sided result may preserve its own exact typed proof. A
    # positive pair always requires ordered forward and then reverse receipts.
    for index, direction in enumerate(("forward", "reverse")):
        if index >= len(views):
            continue
        entry = _side_locator(views[index], edge, run, direction, dataset, source_status)
        if entry is not None:
            if evidence.get("projection_status") != "recorded_adjacency" and entry["proof"] == "raw_detailed":
                entry = {**entry, "proof": "native_only", "raw_lines": {}}
            card["locators"].append(entry)
    distinct = len(card["locators"]) == 2 and card["locators"][0]["observation"] != card["locators"][1]["observation"]
    if (item["qualification"] == "recorded" and evidence.get("status") == positive
            and evidence.get("reason") is None and evidence.get("evidence_gaps") == []
            and evidence.get("projection_status") == "recorded_adjacency"
            and len(views) == 2 and distinct and all(p["proof"] == "raw_detailed" for p in card["locators"])):
        card.update(status="drawable", reason=None)
    elif item["qualification"] == "recorded":
        card["reason"] = "saved_detailed_pair_receipts_unbound"
    return card


def _endpoints(edge):
    return ((edge["from"], edge["from_port"]), (edge["to"], edge["to_port"]))


def _id(prefix, descriptor):
    return prefix + "-" + digest(encode(descriptor))[:20]


def _claims(cards):
    claims = defaultdict(lambda: defaultdict(list))
    for card in cards:
        if card["kind"] not in _PAIR:
            continue
        for loc in card["locators"]:
            if loc["proof"] == "raw_detailed" and loc["basis"] == "current":
                start = (loc["device"], loc["local_port"])
                peer = (loc["peer"], loc["remote_port"])
                claims[start][peer].append({
                    "question_id": card["id"], "direction": loc["direction"], "device": start[0], "port": start[1],
                    "peer": peer[0], "peer_port": peer[1], "dataset": loc["dataset"], "row": loc["row"],
                    "sha256": loc["sha256"], "observation": loc["observation"],
                })
    return {endpoint: peers for endpoint, peers in claims.items() if len(peers) > 1}


def _annotate_conflicts(cards, conflicts):
    for card in cards:
        edge = card["observed_edge"]
        if edge is None:
            continue
        left, right = _endpoints(edge)
        opposing = []
        for endpoint, expected in ((left, right), (right, left)):
            opposing.extend(witness for peer, witnesses in conflicts.get(endpoint, {}).items()
                            if peer != expected for witness in witnesses)
        opposing.sort(key=lambda w: (w["device"], w["port"], w["peer"], w["peer_port"],
                                     w["question_id"], w["direction"], w["observation"]))
        if opposing:
            card["conflict_witnesses"] = opposing[:_MAX_LOCATORS]
            card["conflict_witnesses_truncated"] = len(opposing) > _MAX_LOCATORS
            if card["status"] == "drawable":
                card.update(status="needs_review", reason="conflicting_selected_literal_peer")


def _graph(cards):
    links, names, chosen = {}, set(), {}
    for card in cards:
        if card["status"] != "drawable":
            continue
        path = tuple(sorted(_endpoints(card["observed_edge"])))
        edge_id = _id("edge", path)
        old = chosen.setdefault(edge_id, path)
        if old != path:
            raise ValueError("saved topology edge token collision")
        card["edge_id"] = edge_id
        links.setdefault(path, []).append(card)
        names.update(endpoint[0] for endpoint in path)
    nodes = {name: _id("node", name) for name in sorted(names)}
    if len(nodes) != len(set(nodes.values())):
        raise ValueError("saved topology node token collision")
    return (
        [{"id": node, "device": device} for device, node in nodes.items()],
        [{"id": group[0]["edge_id"], "endpoints": [
            {"node": nodes[device], "device": device, "port": port} for device, port in path
        ], "question_ids": sorted(card["id"] for card in group),
            "protocols": sorted({_PAIR[card["kind"]][0].upper() for card in group})}
         for path, group in sorted(links.items())],
    )


def project_saved_topology(review, *, review_sha256):
    """Return only selected saved observations; caller verifies detached source inputs."""
    _validated(review, review_sha256)
    run = review["run"]
    cards = [_selected(item, run) for item in review["questions"]]
    conflicts = _claims(cards)
    _annotate_conflicts(cards, conflicts)
    nodes, edges = _graph(cards)
    states = Counter(card["status"] for card in cards)
    return {
        "schema": 1, "kind": "saved_topology_projection",
        "status": "drawable_selected_edges" if edges else "no_drawable_selected_edges",
        "review_sha256": review_sha256, "request_sha256": review["request_sha256"],
        "run": dict(run), "baseline": None if review["baseline"] is None else dict(review["baseline"]),
        "nodes": nodes, "drawable_edges": edges, "selected_questions": cards,
        "counts": {"questions": len(cards), "topology_questions": len(cards) - states["not_selected"],
                   **{key: states[key] for key in _STATES}, "nodes": len(nodes), "drawable_edges": len(edges),
                   "conflicting_ports": len(conflicts)},
        "statement_scope": _SCOPE,
    }
