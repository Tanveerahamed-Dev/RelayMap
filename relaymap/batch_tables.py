"""Match direct table positions without trusting record counts alone.

The previous plan carries one acceptance bit for each ordered result. Its
selection digest includes the effective platform and selected operation. The
current snapshot must independently reproduce that digest before pairing.
"""

import hashlib
import re

from .batch_plan import _sha, encoded

# At most 32 KiB of hexadecimal text per source. Larger selections still run.
MAX_TABLES = 131_072
EXAMPLES = 6


def _items(snapshot):
    for position, device in enumerate(snapshot["devices"], 1):
        for result in device["results"]:
            yield position, device, result


def stamp(snapshot, size):
    if size > MAX_TABLES:
        return None
    selection = hashlib.sha256()
    packed = bytearray((size + 7) // 8)
    seen = 0
    for i, (number, device, result) in enumerate(_items(snapshot)):
        record = [
            number,
            device["name"],
            device["host"],
            device["port"],
            device["transport"],
            device["declared_platform"],
            device["platform"],
            result["dataset"],
            result.get("command"),
        ]
        selection.update(encoded(record))
        if result["status"] == "ok":
            packed[i // 8] |= 1 << (i % 8)
        seen += 1
    if seen != size:
        raise ValueError("inconsistent direct table count")
    return {"selection_sha256": selection.hexdigest(), "accepted": packed.hex()}


def valid(mark, total, parsed):
    if total > MAX_TABLES:
        return mark is None
    if (
        type(mark) is not dict
        or set(mark) != {"selection_sha256", "accepted"}
        or not _sha(mark["selection_sha256"])
    ):
        return False
    bits = mark["accepted"]
    if (
        not isinstance(bits, str)
        or len(bits) != 2 * ((total + 7) // 8)
        or not re.fullmatch("[0-9a-f]*", bits)
    ):
        return False
    value = int.from_bytes(bytes.fromhex(bits), byteorder="little")
    return value.bit_length() <= total and value.bit_count() == parsed


def compare(snapshot, previous, current):
    before = previous["tables"]
    if before is None or current is None:
        return {"basis": "limit"}
    if before["selection_sha256"] != current["selection_sha256"]:
        return {"basis": "changed"}
    was = bytes.fromhex(before["accepted"])
    now = bytes.fromhex(current["accepted"])
    if len(was) != len(now) or previous["table_records"] != sum(
        1 for _ in _items(snapshot)
    ):
        raise ValueError("inconsistent ordered selection")
    groups = ("new_gap", "now_accepted", "still_unavailable")
    counts = {kind: 0 for kind in groups}
    examples = {kind: [] for kind in groups}
    for i, (number, _device, result) in enumerate(_items(snapshot)):
        bit = 1 << (i % 8)
        old = bool(was[i // 8] & bit)
        new = bool(now[i // 8] & bit)
        if old and new:
            continue
        kind = "new_gap" if old else "now_accepted" if new else "still_unavailable"
        counts[kind] += 1
        if len(examples[kind]) < EXAMPLES:
            reason = result.get("error")
            examples[kind].append(
                {
                    "device_position": number,
                    "dataset": result["dataset"],
                    "current_error": reason
                    if isinstance(reason, str) and re.fullmatch("[a-z_]{1,60}", reason)
                    else None,
                }
            )
    return {"basis": "ordered_tables", "counts": counts, "examples": examples}
