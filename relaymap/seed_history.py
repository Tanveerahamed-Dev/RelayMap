"""Additional, explicitly reviewed first-round entries from a verified direct run."""

import hashlib
import ipaddress
import json
import re
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from . import collection_scope
from .facts import VERSION_FIELDS, identity
from .inventory import VERSION_PROFILES, classify, read_file
from .reference_match import serial_key
from .refresh import carried, freshness
from .storage import local_folder

FORMAT = 1
# A positive single-serial case in the pinned version corpus is required.
# Adding another parser field cannot enable an earlier connection by itself.
SUPPORTED = ("cisco_ios", "cisco_nxos", "arista_eos", "juniper_junos", "cisco_asa")
MODES = {"files", "network", "ssh"}


def _require(ok):
    if not ok:
        raise ValueError("invalid historical seed evidence")


def _bytes(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode()


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _is_hash(value, n=64):
    return (
        isinstance(value, str) and len(value) == n and re.fullmatch("[a-f0-9]+", value)
    )


def _time(stamp):
    _require(isinstance(stamp, str))
    when = datetime.fromisoformat(stamp)
    _require(when.utcoffset() is not None)
    return when.astimezone(UTC)


def _cutoff(at, days, since):
    instant = _time(at)
    if days is not None and since is None and type(days) is int and 1 <= days <= 3650:
        return instant - timedelta(days=days)
    if (
        days is None
        and isinstance(since, str)
        and re.fullmatch(r"\d{4}-\d{2}-\d{2}", since)
    ):
        try:
            limit = datetime.combine(
                date.fromisoformat(since), datetime.min.time(), tzinfo=UTC
            )
            if limit <= instant:
                return limit
        except ValueError:
            pass
    raise ValueError(
        "select 1 to 3650 days or one non-future UTC date in YYYY-MM-DD format"
    )


def _inventory_id(devices):
    return _sha(
        _bytes(
            {
                "planned": [d.preview() for d in devices],
                "scope": devices.receipt()
                if isinstance(devices, collection_scope.Selection)
                else None,
            }
        )
    )


def _single_serial(platform, rows):
    # Do not collapse two rows, a stack or a component list to the first serial.
    if platform not in SUPPORTED or len(rows) != 1:
        return None
    value = rows[0].get(VERSION_FIELDS[platform][3])
    if isinstance(value, list):
        if len(value) != 1:
            return None
        value = value[0]
    key = serial_key(value)
    return (
        key if key and len(key) <= 128 and key.isascii() and key.isprintable() else None
    )


def _platform_ok(platform, body):
    result = classify(body, VERSION_PROFILES)
    return result.get("matched_profile") == platform and not result.get("error")


def version_error(platform, body, rows, guard):
    if not _platform_ok(platform, body):
        return "history_platform_unconfirmed"
    serial = _single_serial(platform, rows)
    if not serial:
        return "history_serial_unconfirmed"
    if serial != guard["serial"]:
        return "history_serial_changed"
    return None


def entries(record):
    return record.get("seed_history", {}).get("selected", {})


def _conditions(device):
    if device.seed:
        return "original_seed"
    if device.platform not in SUPPORTED:
        return "unsupported_identity_profile"
    if device.datasets[0] != "version":
        return "version_must_be_first"
    if ipaddress.ip_address(device.host).is_link_local:
        return "link_local_address"
    return None


def _candidate(device, context):
    prior, by_name, by_ip, serials, carry, cutoff, root = context
    reason = _conditions(device)
    if reason:
        return reason, None
    if device.name not in by_name:
        return (
            "address_reassigned" if device.host in by_ip else "absent_from_prior"
        ), None
    index = by_name[device.name]
    old = prior["devices"][index]
    if old["host"] != device.host:
        return "address_changed", None
    if (
        old["platform"] != device.platform
        or old["declared_platform"] != device.platform
        or old["port"] != device.port
        or old["transport"] != device.transport
        or any(old.get(k) != device.record().get(k) for k in ("account", "auth_method"))
    ):
        return "assignment_changed", None
    if str(index) in carry:
        return "earlier_transaction", None
    if old["depth"] is None or old["status"] != "complete" or old["session"]["error"]:
        return "incomplete_prior", None
    if prior["source"] != "files" and not old["session"]["authenticated"]:
        return "unconfirmed_login", None
    row = next((r for r in old["results"] if r["dataset"] == "version"), None)
    if not row or row["status"] != "ok" or not row["sha256"]:
        return "version_unavailable", None
    observed = _time(row["captured"])
    if observed < cutoff:
        return "outside_window", None
    if not _time(prior["started"]) <= observed <= _time(prior["finished"]):
        return "invalid_prior_time", None
    serial = _single_serial(device.platform, row["rows"])
    if serial is None or identity(old)["serials"] != [serial]:
        return "unconfirmed_serial", None
    if serials[serial] != 1:
        return "shared_serial", None
    body = read_file(root / "raw" / f"{index}-version.bin", prior["max_bytes"])
    if _sha(body) != row["sha256"]:
        raise ValueError("historical version bytes changed")
    if not _platform_ok(device.platform, body):
        return "unconfirmed_profile", None
    return "eligible", {
        "host": device.host,
        "platform": device.platform,
        "index": index,
        "serial": serial,
        "version_sha256": row["sha256"],
        "captured": row["captured"],
        "round": old["depth"] + 1,
    }


@dataclass(frozen=True)
class Choice:
    # Local path held in memory only. No plan or prior snapshot supplies it.
    folder: Path
    names: tuple[str, ...]
    days: int | None
    since: str | None
    expected: str


def inspect(
    devices, folder, *, days=None, since=None, at=None, source=None, prior_sha256=None
):
    from .engine import digest, encode, verify

    devices = collection_scope.validated(devices)
    root = local_folder(folder)
    current = at or datetime.now(UTC).isoformat(timespec="milliseconds")
    cutoff = _cutoff(current, days, since)
    original = verify(root, expected=prior_sha256)
    if "site_job" in original:
        raise ValueError("an assigned site cannot supply first-round access to an independent inventory")
    if (
        original["schema"] != 3
        or original.get("provider")
        or original["source"] not in MODES
        or source is not None
        and original["source"] != source
    ):
        raise ValueError(
            "historical seeds need a verified direct run using the same collection method"
        )
    if _time(original["finished"]) > _time(current):
        raise ValueError("historical source finished in the future")
    serials = Counter(s for d in original["devices"] for s in identity(d)["serials"])
    lookup = {d["name"]: i for i, d in enumerate(original["devices"])}
    hosts = {d["host"] for d in original["devices"]}
    ctx = (original, lookup, hosts, serials, carried(original), cutoff, root)
    decisions = []
    for device in devices:
        reason, proof = _candidate(device, ctx)
        decisions.append(
            {
                "device": device.name,
                "host": device.host,
                "platform": device.platform,
                "status": reason,
                "proof": proof,
            }
        )
    if isinstance(devices, collection_scope.Selection):
        decisions.extend(
            {
                "device": entry["device"],
                "host": entry["host"],
                "platform": entry["platform"],
                "status": "excluded",
                "proof": None,
            }
            for entry in devices.review()["entries"]
            if entry["state"] == "excluded"
        )
    return {
        "basis": {
            "id": original["id"],
            "sha256": digest(encode(original)),
            "source": original["source"],
            "finished": original["finished"],
        },
        "inventory_sha256": _inventory_id(devices),
        "days": days,
        "since": since,
        "cutoff": cutoff.isoformat(),
        "reviewed": current,
        "decisions": decisions,
        "counts": dict(Counter(item["status"] for item in decisions)),
    }


def decision(report, names):
    if (
        not isinstance(names, (list, tuple))
        or not names
        or not all(isinstance(k, str) for k in names)
        or len(set(names)) != len(names)
    ):
        raise ValueError("choose one or more distinct eligible historical seeds")
    chosen = set(names)
    selected = {
        d["device"]: d["proof"]
        for d in report["decisions"]
        if d["status"] == "eligible" and d["device"] in chosen
    }
    if chosen != selected.keys():
        raise ValueError(
            "historical seed unavailable, outside the time window or excluded by the inventory"
        )
    value = {
        "format": FORMAT,
        "selected": selected,
        **{k: report[k] for k in ("basis", "inventory_sha256", "days", "since")},
    }
    return {**value, "sha256": _sha(_bytes(value))}


def choose(folder, report, names, expected=None):
    receipt = decision(report, names)
    if expected is not None and receipt["sha256"] != expected:
        raise ValueError("historical seed review digest mismatch")
    return Choice(
        local_folder(folder),
        tuple(receipt["selected"]),
        report["days"],
        report["since"],
        receipt["sha256"],
    )


def annotate(review, receipt):
    """Mark conditional requests without changing the user's original inventory."""
    if isinstance(review, list):
        review = {"devices": review}
    for entry in review["devices"]:
        proof = receipt["selected"].get(entry["name"])
        if proof is None or entry.get("action") == "retain_device":
            continue
        entry["action"] = "history_seed"
        entry["after_identity_confirmation"] = {
            key: command
            for key, command in entry["commands"].items()
            if key != "version"
        }
        entry["commands"] = {"version": entry["commands"]["version"]}
        entry["expected_serial"] = proof["serial"]
    return {**review, "seed_history": receipt}


def authorize(devices, choice, source, at=None):
    if choice is None:
        return None
    if not isinstance(choice, Choice):
        raise TypeError("invalid historical seed selection")
    review = inspect(
        devices,
        choice.folder,
        days=choice.days,
        since=choice.since,
        at=at,
        source=source,
    )
    receipt = decision(review, choice.names)
    if receipt["sha256"] != choice.expected:
        raise ValueError("historical seed evidence differs from review")
    return receipt


def validate(record, devices):
    """Validate recorded choices at run start, independent of today's clock."""
    if "seed_history" not in record:
        return
    data = record["seed_history"]
    try:
        _require(
            isinstance(data, dict)
            and set(data)
            == {
                "format",
                "selected",
                "basis",
                "inventory_sha256",
                "days",
                "since",
                "sha256",
            }
        )
        _require(type(data["format"]) is int and data["format"] == FORMAT)
        _require(
            data["sha256"]
            == _sha(_bytes({k: v for k, v in data.items() if k != "sha256"}))
        )
        _require(data["inventory_sha256"] == _inventory_id(devices))
        cutoff = _cutoff(record["started"], data["days"], data["since"])
        prior = data["basis"]
        _require(
            isinstance(prior, dict)
            and set(prior) == {"id", "source", "sha256", "finished"}
        )
        _require(
            _is_hash(prior["id"], 32)
            and prior["id"] != record["id"]
            and _is_hash(prior["sha256"])
        )
        _require(
            prior["source"] in MODES
            and prior["source"] == record.get("original_source", record["source"])
        )
        finished = _time(prior["finished"])
        _require(cutoff <= finished <= _time(record["started"]))
        selected = data["selected"]
        _require(isinstance(selected, dict) and selected)
        lookup = {d.name: d for d in devices}
        positions = set()
        serials = set()
        for name, proof in selected.items():
            device = lookup[name]
            _require(_conditions(device) is None and isinstance(proof, dict))
            _require(
                set(proof)
                == {
                    "host",
                    "platform",
                    "index",
                    "serial",
                    "version_sha256",
                    "captured",
                    "round",
                }
            )
            _require(
                proof["host"] == device.host and proof["platform"] == device.platform
            )
            _require(
                type(proof["index"]) is int
                and 0 <= proof["index"] < 4096
                and proof["index"] not in positions
            )
            _require(type(proof["round"]) is int and 1 <= proof["round"] <= 4096)
            _require(
                _is_hash(proof["version_sha256"])
                and cutoff <= _time(proof["captured"]) <= finished
            )
            s = proof["serial"]
            _require(
                isinstance(s, str)
                and 0 < len(s) <= 128
                and s.isascii()
                and s.isprintable()
                and serial_key(s) == s
                and s not in serials
            )
            serials.add(s)
            positions.add(proof["index"])
    except (TypeError, KeyError, OverflowError, AttributeError, ValueError):
        raise ValueError("invalid historical seed evidence") from None


def compatible(record, receipt):
    if record.get("seed_history") != receipt:
        raise ValueError(
            "reselect the same historical seeds, source and time window as the parent"
        )


def evidence(snapshot, folder=None):
    if "seed_history" not in snapshot:
        raise ValueError("no historical starts in this snapshot")
    receipt = snapshot["seed_history"]
    if folder is not None:
        review = inspect(
            collection_scope.bind(snapshot),
            folder,
            at=snapshot["started"],
            days=receipt["days"],
            since=receipt["since"],
            source=receipt["basis"]["source"],
            prior_sha256=receipt["basis"]["sha256"],
        )
        compatible(snapshot, decision(review, list(receipt["selected"])))
    selected = receipt["selected"]
    decisions = []
    for d, trail, age in zip(
        snapshot["devices"], snapshot["discovery"], freshness(snapshot), strict=True
    ):
        name = d["name"]
        if name not in selected:
            continue
        version = d["results"][0]
        matched = version["status"] == "ok"
        transaction = age["basis"]
        if snapshot["source"] == "recovery" and transaction == "selected":
            transaction = "recovery"
        decisions.append(
            {
                "device": name,
                **selected[name],
                "outcome": d["status"],
                "reason": trail["reason"],
                "actual_round": trail["round"],
                "transaction": transaction,
                "recorded_match": matched,
                "confirmed": matched and transaction == "selected",
                "observed_sha256": version["sha256"],
                "error": version["error"],
                "after_version": sum(
                    r["delivery"] in ("offline", "sent", "uncertain")
                    for r in d["results"][1:]
                ),
            }
        )
    return {
        "snapshot": snapshot["id"],
        "basis": receipt["basis"],
        "sha256": receipt["sha256"],
        "basis_replayed": folder is not None,
        "days": receipt["days"],
        "since": receipt["since"],
        "decisions": decisions,
        "confirmed": sum(r["confirmed"] for r in decisions),
    }


def demo(out, *, stop=None):
    """One omitted discovery response and one changed first response."""
    from .engine import Files, run, verify
    from .inventory import inventory, read_json
    from .storage import create_local_folder
    from .workspace import lab_assets

    class SecondPass:
        mode = "files"

        def __init__(self, root):
            self.files = Files(root)

        def collect(self, device, limit, stop):
            from dataclasses import replace

            for key in device.datasets:
                if device.name == "core-01" and key == "lldp":
                    yield key, "missing_file"
                    continue
                if device.name == "floor-02" and key != "version":
                    raise AssertionError("changed identity received follow-ups")
                target = "floor-03" if device.name == "floor-02" else device.name
                yield from self.files.collect(
                    replace(device, name=target, datasets=(key,)), limit, stop
                )

    out = create_local_folder(out)
    with lab_assets() as assets:
        devices = inventory(read_json(assets / "inventory.json"))
        runs = out / "before", out / "after"
        run(devices, Files(assets / "before"), runs[0], stop=stop)
        review = inspect(devices, runs[0], days=7)
        approved = choose(runs[0], review, ["border-01", "floor-02"])
        run(
            devices,
            SecondPass(assets / "before"),
            runs[1],
            seed_choice=approved,
            stop=stop,
        )
    result = verify(runs[1])
    evidence(result, runs[0])
    return result
