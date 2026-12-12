"""Local comparison artifacts and reconstruction against independently held inputs."""

import csv
import io
from collections import Counter

from .engine import Files, digest, encode, run, verify, write
from .inventory import inventory, read_file, read_json
from .reference_arp import compare_arp
from .reference_input import MAX_BYTES, read_sources
from .reference_match import VALUE_KEYS, match_devices
from .report import workspace
from .storage import create_local_folder, local_folder
from .workspace import MAX_VIEW, lab_assets

FORMAT = 1


def _summary(devices, local, files, arp):
    status = Counter(d["status"] for d in devices)
    fields = Counter(s for d in devices for s in d["fields"].values())
    profiles = Counter(d["profile_review"] for d in devices)
    neighbors = Counter(item["status"] for item in arp)
    compared = sum(f["status"] == "compared" for f in files)
    uncovered = sum(item["relation"] != "paired" for item in local)
    partial = sum(
        item["outcome"] != "complete" for item in local if item["relation"] == "paired"
    )
    review = (
        status["paired"] != len(devices)
        or uncovered > 0
        or partial > 0
        or fields["agree"] != len(devices) * len(VALUE_KEYS)
        or profiles["compatible"] != len(devices)
        or compared != len(files)
        or neighbors["agree"] != len(arp)
    )
    return {
        "inventory": len(devices),
        "paired": status["paired"],
        "outcomes": dict(status),
        "local": len(local),
        "local_without_pair": uncovered,
        "paired_partial": partial,
        "fields": dict(fields),
        "field_total": fields.total(),
        "profiles": dict(profiles),
        "files": len(files),
        "compared": compared,
        "arp": dict(neighbors),
        "arp_total": len(arp),
        "review": review,
    }


def compare(snapshot, table, details):
    """The snapshot must already have passed engine.verify."""
    devices, local = match_devices(snapshot, table["rows"])
    files, arp = compare_arp(snapshot, devices, details)
    return {
        "format": FORMAT,
        "snapshot": {
            "id": snapshot["id"],
            "source": snapshot["source"],
            "finished": snapshot["finished"],
            "sha256": digest(encode(snapshot)),
        },
        "inventory": {k: v for k, v in table.items() if k != "rows"},
        "devices": devices,
        "local": local,
        "files": files,
        "arp": arp,
        "summary": _summary(devices, local, files, arp),
    }


def _excel(value):
    if value is None:
        return ""
    if isinstance(value, list):
        value = ", ".join(map(str, value))
    if isinstance(value, str) and value.lstrip().startswith(
        ("=", "+", "-", "@", "＝", "＋", "－", "＠")
    ):
        return "'" + value
    return value


def _csv(rows):
    data = io.StringIO(newline="")
    writer = csv.writer(data, quoting=csv.QUOTE_ALL)
    for row in rows:
        writer.writerow([_excel(v) for v in row])
    return data.getvalue().encode("utf-8-sig")


def _device_sheet(report):
    yield [
        "Inventory row",
        "Reference name",
        "Login addresses",
        "Hardware serial",
        "Decision",
        "Reason",
        "Address candidates",
        "Serial candidates",
        "Paired device",
        "Profile review",
        "Name comparison",
        "Model comparison",
        "Version comparison",
    ]
    for d in report["devices"]:
        r = d["reference"]
        yield [
            r["row"],
            r["hostname"],
            d["addresses"],
            r["snHw"],
            d["status"],
            d["reason"],
            d["by_address"],
            d["by_serial"],
            d["device"],
            d["profile_review"],
            *(d["fields"].get(key) for key in VALUE_KEYS),
        ]


def _arp_sheet(report):
    yield [
        "Device file",
        "Device",
        "IP",
        "Decision",
        "Reference row",
        "Reference MAC",
        "Reference interface",
        "Observed row",
        "Observed MAC",
        "Observed interface",
        "VRF",
        "VPN",
        "Response SHA-256",
    ]
    for d in report["arp"]:
        r, seen = d["reference"] or {}, d["local"] or {}
        yield [
            d["file"],
            d["device"],
            d["ip"],
            d["status"],
            r.get("row"),
            r.get("mac"),
            r.get("intL3Name"),
            seen.get("row"),
            seen.get("mac"),
            seen.get("interface"),
            seen.get("vrf"),
            seen.get("vpn"),
            seen.get("sha256"),
        ]


def _inputs(folder, source, details, *, snapshot_sha256=None, inventory_sha256=None):
    snapshot = verify(local_folder(folder), expected=snapshot_sha256)
    table, records = read_sources(source, details, expected=inventory_sha256)
    return snapshot, compare(snapshot, table, records)


def _artifacts(snapshot, report):
    yield "comparison.json", encode(report)
    yield "comparison.csv", _csv(_device_sheet(report))
    yield "arp.csv", _csv(_arp_sheet(report))
    yield "report.html", workspace(snapshot, reference=report).encode()


def _receipt(report, hashes):
    return {
        "format": FORMAT,
        "snapshot_sha256": report["snapshot"]["sha256"],
        "inventory_sha256": report["inventory"]["sha256"],
        "device_sha256": [f["sha256"] for f in report["files"]],
        "summary": report["summary"],
        "files": hashes,
    }


def _process(out, snapshot, report, *, create, expected=None):
    hashes = {}

    def check(name, payload):
        if len(payload) > MAX_VIEW:
            raise ValueError("reference comparison too large, select a smaller input")
        if create:
            write(out / name, payload)
        if read_file(out / name, len(payload)) != payload:
            raise ValueError("reference comparison differs from source evidence")

    for name, payload in _artifacts(snapshot, report):
        hashes[name] = digest(payload)
        check(name, payload)
    receipt = _receipt(report, hashes)
    raw = encode(receipt)
    sha = digest(raw)
    if expected is not None and sha != expected:
        raise ValueError("reference receipt digest mismatch")
    check("receipt.json", raw)
    check("receipt.sha256", (sha + "\n").encode("ascii"))
    return {**receipt, "receipt_sha256": sha}


def build_reference(out, folder, source, details=(), **anchors):
    snapshot, report = _inputs(folder, source, details, **anchors)
    return _process(create_local_folder(out), snapshot, report, create=True)


def verify_reference(
    out, folder=None, source=None, details=(), *, expected=None, **anchors
):
    out = local_folder(out)
    if folder is None and source is None and not details:
        folder, source, details = out / "run", out / "devices.csv", [out / "core.json"]
    if folder is None or source is None:
        raise ValueError("supply the original snapshot and inventory together")
    snapshot, report = _inputs(folder, source, details, **anchors)
    return _process(out, snapshot, report, create=False, expected=expected)


def build_demo(out, *, stop=None, progress=None):
    out = create_local_folder(out)
    with lab_assets() as assets:
        for name in ("devices.csv", "core.json"):
            write(out / name, read_file(assets / "reference" / name, MAX_BYTES))
        run(
            inventory(read_json(assets / "inventory.json")),
            Files(assets / "before"),
            out / "run",
            stop=stop,
            progress=progress,
        )
    if stop is not None and stop.is_set():
        raise ValueError("reference demo stopped before comparison")
    snapshot, report = _inputs(out / "run", out / "devices.csv", [out / "core.json"])
    return _process(out, snapshot, report, create=True)
