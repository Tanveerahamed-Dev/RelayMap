"""RelayMap-local timing analysis. Acquisition and local work stay separate."""

from .refresh import previous, prior_origin

FIELDS = ("body_bytes", "envelope_bytes", "capture_us", "parse_us", "table_us")


def summarize(snapshot, device=None, dataset=None, *, include_rows=True):
    if snapshot.get("provider"):
        raise ValueError("command timing is available only for device collections")
    totals = {field: 0 for field in FIELDS}
    entries = []
    selected = earlier = measured = acquired = acquisition_ms = 0
    measurement_count = 0
    available = 0
    for i, d in enumerate(snapshot["devices"]):
        if device is not None and device != d["name"]:
            continue
        prior = prior_origin(snapshot, i)
        kind = (
            "retained"
            if str(i) in previous(snapshot)
            else "continued"
            if prior
            else ("recovery" if snapshot["source"] == "recovery" else "current")
        )
        for r in d["results"]:
            if dataset is not None and r["dataset"] != dataset:
                continue
            detail = r.get("processing")
            elapsed = r.get("elapsed_ms")
            available += 1
            measurement_count += detail is not None
            if prior:
                earlier += 1
            else:
                selected += 1
                if elapsed is not None:
                    acquired += 1
                    acquisition_ms += elapsed
                if detail is not None:
                    measured += 1
                    for field in FIELDS:
                        totals[field] += detail[field]
            if include_rows:
                entries.append(
                    {
                        "device": d["name"],
                        "platform": d["platform"],
                        "dataset": r["dataset"],
                        "basis": kind,
                        "source_snapshot": prior["id"] if prior else snapshot["id"],
                        "status": r["status"],
                        "phase": r.get("phase"),
                        "error": r.get("error"),
                        "delivery": r.get("delivery"),
                        "captured": r.get("captured"),
                        "acquisition_ms": elapsed,
                        "processing": detail,
                        **({"ssh_read":r["ssh_read"]} if "ssh_read" in r else {}),
                        "sha256": r["sha256"],
                    }
                )
    if not available:
        raise ValueError("no matching device and dataset selection")
    return {
        "snapshot": snapshot["id"],
        "source": snapshot["source"],
        "current": {
            "requested": selected,
            "acquisitions_timed": acquired,
            "responses_measured": measured,
            "acquisition_ms": acquisition_ms if acquired else None,
            **{field: totals[field] if measured else None for field in FIELDS},
        },
        "earlier": earlier,
        "measured_including_earlier": measurement_count,
        **({"commands": entries} if include_rows else {}),
        "scope": "Sums exclude earlier records and may overlap in wall time. Local durations are recorded measurements. "
        "Replaying a response does not remeasure its original processing time.",
    }
