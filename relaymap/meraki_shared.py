"""Search and compare shared responses without attaching them to a device."""

from collections import defaultdict

from .meraki_network import STACK_GETS


def shared_tables(snapshot):
    for group in snapshot.get("controller", {}).get("shared", ()):
        scope = "stack" if group["operation"] in STACK_GETS else "network"
        owner = group["switchStackId"] if scope == "stack" else group["networkId"]
        source = {
            "organizationId": snapshot["scope"]["organizationId"],
            "networkId": group["networkId"],
            "kind": scope,
            "owner": owner,
            "operation": group["operation"],
        }
        ordinal = group["request"]
        event = snapshot["controller"]["requests"][ordinal - 1] if ordinal else None
        yield (
            source,
            {
                **group,
                "sha256": event["response_sha256"] if event else None,
                "status": "ok" if group["status"] == "empty" else group["status"],
            },
        )


def _index(snapshot):
    groups = defaultdict(list)
    for source, record in shared_tables(snapshot):
        groups[tuple(source.items())].append(record)
    return groups


def _single(items):
    if len(items) == 1:
        return items[0]
    if not items:
        return None
    return {
        **items[0],
        "status": "withheld",
        "error": "ambiguous_shared_ownership",
        "request": None,
        "sha256": None,
        "rows": [],
    }


def shared_pairs(before, after):
    earlier, current = _index(before), _index(after)
    for key in sorted(earlier.keys() | current.keys(), key=repr):
        source = dict(key)
        left, right = _single(earlier[key]), _single(current[key])
        item = {
            "shared": source,
            "device": None,
            "previous_name": None,
            "host": None,
            "dataset": (left or right)["dataset"],
            "before_request": left["request"] if left else None,
            "after_request": right["request"] if right else None,
            "before_sha256": left["sha256"] if left else None,
            "after_sha256": right["sha256"] if right else None,
        }
        changed = bool(
            left
            and right
            and left["status"] == right["status"] == "ok"
            and source["kind"] == "stack"
            and left["membership"]["verified_serials"]
            != right["membership"]["verified_serials"]
        )
        if source["kind"] == "stack":
            for field, record in (("before_members", left), ("after_members", right)):
                if record and record["status"] == "ok":
                    item[field] = record["membership"]["verified_serials"]
        yield item, left, right, changed
