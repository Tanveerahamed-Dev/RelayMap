"""Offline scope exercise at the inventory input limit. Optional psutil reports sampled RSS."""

import argparse
import contextlib
import json
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

from relaymap import collection_scope, scheduling
from relaymap.editor import read_inventory
from relaymap.engine import Files, digest, encode, run, verify
from relaymap.inventory import Device

DEMO = Path(__file__).resolve().parents[1] / "examples" / "lab" / "before"
PROFILES = [
    ("cisco_ios", "floor-01"),
    ("cisco_nxos", "core-01"),
    ("arista_eos", "border-01"),
    ("juniper_junos", "lab-01"),
]
TASKS = ("version", "arp", "mac", "vlans", "lldp")


def exercise(root):
    t = time.perf_counter()
    original = [
        Device(
            f"device-{i:04d}",
            f"2001:db8::{4096 + i:x}",
            PROFILES[i % 4][0],
            TASKS,
            account=f"demo-{i % 4}",
        )
        for i in range(4096)
    ]
    filters = {
        "include": ["2001:db8::1000/120"],
        "exclude": ["2001:db8::1080/121"],
        "rules": [{"name": "Version only", "omit": list(TASKS[1:])}],
    }
    selected = collection_scope.prepare(original, filters)
    elapsed = time.perf_counter() - t
    assert len(selected) == 128
    report = selected.review()
    assert report["original_devices"] == 4096 and report["excluded_devices"] == 3968
    assert (
        report["original_selections"] == 20480 and report["removed_selections"] == 20352
    )
    assert [d.name for d in selected] == [item.name for item in original[:128]]
    assert all(d.datasets == ("version",) for d in selected)
    limits = {
        "per_account": 2,
        "sites": [
            {
                "name": "Region-" + str(n),
                "limit": 3,
                "devices": [
                    d.name for d in original if int(d.name.split("-")[-1]) % 3 == n
                ],
            }
            for n in range(3)
        ],
    }
    print(
        json.dumps(
            {
                "listed": 4096,
                "included": 128,
                "excluded": 3968,
                "masked": 20352,
                "scope_bytes": len(selected.document),
                "review_bytes": len(selected.analysis),
                "prepare_seconds": round(elapsed, 3),
            }
        ),
        flush=True,
    )
    saved = root / "scope.json"
    collection_scope.save(selected, saved)
    assert read_inventory(saved, scope_sha256=report["sha256"]) == selected
    files = root / "samples"
    files.mkdir()
    for i, d in enumerate(selected):
        dest = files / d.name
        dest.mkdir()
        source = (DEMO / PROFILES[i % 4][1] / "version.txt").read_bytes()
        (dest / "version.txt").write_bytes(source)
    visited = []

    class Limited(Files):
        def collect(self, device, limit, stop):
            visited.append(device.name)
            assert device.datasets == ("version",)
            yield from super().collect(device, limit, stop)

    dest = root / "filtered"
    start = time.perf_counter()
    snap = run(selected, Limited(files), dest, workers=12, limits=limits)
    collected = time.perf_counter()
    assert sorted(visited) == [d.name for d in selected]
    assert len(snap["devices"]) == 128 and all(
        d["status"] == "complete" for d in snap["devices"]
    )
    assert snap == verify(dest, expected=digest(encode(snap)))
    finished = time.perf_counter()
    audit = scheduling.summary(snap)
    assert audit["processed"] == 128 and 1 <= audit["peak"] <= 8
    assert len(list((dest / "raw").glob("*.bin"))) == 128
    print(
        json.dumps(
            {
                "files_read": len(visited),
                "verified": audit["processed"],
                "peak_slots": audit["peak"],
                "report_bytes": (dest / "report.html").stat().st_size,
                "collection_seconds": round(collected - start, 3),
                "replay_seconds": round(finished - collected, 3),
            }
        )
    )


def main(destination=None):
    try:
        import psutil
    except ImportError:
        psutil = None
    done = threading.Event()
    peak = [0]
    if psutil:
        process = psutil.Process()

        def sample():
            while not done.wait(0.05):
                peak[0] = max(peak[0], process.memory_info().rss)

        sampler = threading.Thread(target=sample, daemon=True)
        sampler.start()
    try:
        with contextlib.ExitStack() as stack:
            stack.enter_context(
                patch("socket.socket", side_effect=AssertionError("local files only"))
            )
            if destination is None:
                root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            else:
                root = destination
                root.mkdir(exist_ok=False)
            exercise(root)
    finally:
        done.set()
        if psutil:
            sampler.join()
            print(json.dumps({"sampled_process_peak_bytes": peak[0]}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--keep", type=Path, help="new local directory for the simulated evidence"
    )
    main(parser.parse_args().keep)
