"""Exact, reciprocal device and port observations. Never used for live discovery."""

from collections import Counter, defaultdict

from .archive_reader import encoded, sha, text
from .archive_tables import listing


class Adjacencies:
    def __init__(self, identify, ip):
        self.identify = identify
        self.ip = ip
        self.owners = defaultdict(set)
        self.observations = []
        self.skipped = Counter()

    def add(self, device, item):
        # Hold conflicting records out of both address ownership and linking.
        if item["state"] not in (None, "api_record"):
            return
        key = item["id"]
        addresses = [device.get("ip")]
        for interface in listing(device, "addresses")[1]:
            values = interface.get("ipList")
            if isinstance(values, list):
                addresses.extend(v.get("ip") for v in values if isinstance(v, dict))
        for value in addresses:
            address = self.ip(value)
            if address:
                self.owners[address].add(key)
        for row_number, row in enumerate(listing(device, "neighbors")[1], 1):
            address = self.ip(row.get("neiIp"))
            local = row.get("srcIntL2Name")
            remote = row.get("dstIntL2Name")
            protocol = row.get("protocols")
            if not isinstance(protocol, list) or not any(
                p in ("lldp", "cdp") for p in protocol
            ):
                self.skipped["other_protocol"] += 1
            elif not address or not text(local, 128) or not text(remote, 128):
                self.skipped["missing_endpoint"] += 1
            else:
                self.observations.append(
                    (
                        key,
                        row_number,
                        local,
                        remote,
                        address,
                        {p for p in protocol if p in ("lldp", "cdp")},
                    )
                )

    def resolve(self):
        counted = Counter(self.skipped)
        edges = defaultdict(list)
        for source, row, local, remote, address, protocols in self.observations:
            owners = self.owners.get(address)
            if not owners:
                counted["unknown_owner"] += 1
            elif len(owners) != 1:
                counted["multiple_owners"] += 1
            elif source in owners:
                counted["self_reference"] += 1
            else:
                target = next(iter(owners))
                edges[source, local, target, remote].append((row, protocols))
        links = []
        for (source, local, target, remote), forward in edges.items():
            reverse = edges.get((target, remote, source, local))
            if not reverse:
                counted["one_direction"] += len(forward)
            elif len(forward) != 1 or len(reverse) != 1:
                counted["ambiguous_pair"] += len(forward)
            elif not forward[0][1] & reverse[0][1]:
                counted["different_protocols"] += 1
            elif source < target:

                def end(device, port, observations):
                    return {
                        "device": device,
                        "port": port if self.identify else None,
                        "port_key": sha(encoded(port)),
                        "row": observations[0][0],
                    }

                links.append(
                    {
                        "a": end(source, local, forward),
                        "b": end(target, remote, reverse),
                        "protocols": sorted(forward[0][1] & reverse[0][1]),
                    }
                )
        return {
            "links": links,
            "unpaired": dict(counted),
            "considered": sum(counted.values()) + 2 * len(links),
        }


def difference(earlier, later, pairs):
    """Compare links only when both endpoint identities are independently paired."""
    index = {
        item["earlier"]: item["later"] for item in pairs if item["state"] == "paired"
    }
    right = {v: v for v in index.values()}

    def group(snapshot, positions):
        table = {}
        held = []
        for i, link in enumerate(snapshot["links"], 1):
            a, b = link["a"], link["b"]
            if a["device"] not in positions or b["device"] not in positions:
                held.append(i)
                continue
            key = tuple(sorted((positions[r["device"]], r["port_key"]) for r in (a, b)))
            table[key] = i
        return table, held

    old, outside_before = group(earlier, index)
    new, outside_after = group(later, right)
    return {
        "shared": sorted([old[k], new[k]] for k in old.keys() & new.keys()),
        "earlier_only": sorted(old[k] for k in old.keys() - new.keys()),
        "later_only": sorted(new[k] for k in new.keys() - old.keys()),
        "unpaired_earlier": outside_before,
        "unpaired_later": outside_after,
    }
