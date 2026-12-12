"""Bounded file-only workload for reproducible collection and replay measurements.

The different MACs are locally administered and follow the adapted IOS row in
examples/lab. See examples/lab/SOURCES.md. This is not live network performance.
"""

import argparse
import json
import time
from pathlib import Path
from unittest.mock import patch

import psutil

from relaymap import __version__
from relaymap.engine import run, verify
from relaymap.inventory import Device

ROOT = Path(__file__).resolve().parents[1] / "examples" / "lab" / "before" / "floor-01"
DATASETS = ("version", "inventory", "interfaces", "ports", "vlans", "mac", "arp", "lldp", "lldp_summary")


def address(ordinal):
    value = f"{ordinal:08x}"
    return f"0200.{value[:4]}.{value[4:]}"


class Synthetic:
    mode = "files"

    def __init__(self, rows):
        self.rows = rows
        self.excerpts = {key: (ROOT / f"{key}.txt").read_bytes() for key in DATASETS}
        lines = self.excerpts["mac"].splitlines(keepends=True)
        self.header = b"".join(lines[:2])
        self.sample = lines[-1]

    def collect(self, device, limit, stop):
        offset = int(device.name.split("-")[-1]) * self.rows
        for key in device.datasets:
            if key == "mac":
                rows = (self.sample.replace(b"0200.0000.0055", address(offset + i + 1).encode())
                        for i in range(self.rows))
                body = self.header + b"".join(rows)
                if len(body) > limit:
                    raise ValueError("workload exceeds the response limit")
                yield key, body
            else:
                yield key, self.excerpts[key]


def exercise(count, size, root):
    if not 1 <= count <= 128 or not 1 <= size <= 20000 or count * size > 1_300_000:
        raise ValueError("reduce workload to at most 128 devices, 20,000 MACs per device and 1.3M MACs total")
    start, process = time.monotonic(), psutil.Process()

    def report(phase, **values):
        memory = process.memory_info()
        print(json.dumps({"phase": phase, "version": __version__, "elapsed_s": round(time.monotonic()-start, 3),
                          "resident": memory.rss, "peak_windows_working_set": getattr(memory, "peak_wset", None),
                          **values}), flush=True)

    with patch("socket.socket", side_effect=AssertionError("network")):
        devices = [Device(f"test-{i:05}", f"198.18.0.{i+1}", "cisco_ios", DATASETS) for i in range(count)]
        report("start", devices=count, mac_rows_per_device=size)
        snap = run(devices, Synthetic(size), root)
        total = sum(len(r["rows"]) for d in snap["devices"] for r in d["results"])
        if not all(d["status"] == "complete" for d in snap["devices"]):
            raise ValueError("not all selected data was parsed")
        report("collected", rows=total, snapshot_bytes=(root / "snapshot.json").stat().st_size,
               report_bytes=(root / "report.html").stat().st_size,
               stored_bytes=sum(f.stat().st_size for f in root.rglob("*") if f.is_file()))
        del snap
        replay = verify(root)
        if sum(len(r["rows"]) for d in replay["devices"] for r in d["results"]) != total:
            raise ValueError("row count changed")
        report("replayed", rows=total)
        checked = 0
        for d in replay["devices"]:
            table = next(r for r in d["results"] if r["dataset"] == "mac")
            for row in table["rows"]:
                checked += 1
                if row["destination_address"] != address(checked):
                    raise ValueError("row order or contents changed")
        if checked != count * size:
            raise ValueError("missing MAC row")
        report("enumerated", distinct_mac_rows=checked, last=address(checked))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--devices", type=int, default=12)
    parser.add_argument("--rows", type=int, default=2500)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    exercise(args.devices, args.rows, args.out)
