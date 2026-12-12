"""Isolated deterministic scheduling validation without opening device sessions."""

import random
import time
from collections import Counter

from relaymap.inventory import Device
from relaymap.scheduling import Ready, audit, parse_limits, positions


def simulate(assignments, caps, account_cap, worker_cap, rng):
    devices = [
        Device(
            f"device{i:04}",
            f"2001:db8::{i + 1:x}",
            "cisco_nxos",
            ("version",),
            account=account,
        )
        for i, (_, account) in enumerate(assignments)
    ]
    grouped = {}
    for device, (site, _) in zip(devices, assignments, strict=True):
        grouped.setdefault(site, []).append(device.name)
    limits = {
        "per_account": account_cap,
        "sites": [
            {"name": site, "limit": caps[site], "devices": names}
            for site, names in grouped.items()
        ],
    }
    config = parse_limits(limits, devices)
    ready = Ready(range(len(devices)), positions(devices, config), config)
    pending = set(range(len(devices)))
    active = []
    events = []
    site_use = Counter()
    account_use = Counter()
    peak = 0
    while active or pending:
        while len(active) < worker_cap:
            index = ready.take()
            if index is None:
                # An eligible pending entry cannot be blocked by an unrelated group.
                if len(devices) < 1000:
                    assert not any(
                        site_use[assignments[j][0]] < caps[assignments[j][0]]
                        and account_use[assignments[j][1]] < account_cap
                        for j in pending
                    )
                break
            assert index in pending
            site, account = assignments[index]
            if len(devices) < 1000:
                assert not any(
                    j < index and assignments[j] == assignments[index] for j in pending
                )
            pending.remove(index)
            active.append(index)
            site_use[site] += 1
            account_use[account] += 1
            assert site_use[site] <= caps[site] and account_use[account] <= account_cap
            events.append(["start", index, len(events)])
            peak = max(peak, len(active))
        assert active
        count = rng.randint(1, len(active))
        for _ in range(count):
            index = active.pop(rng.randrange(len(active)))
            site, account = assignments[index]
            site_use[site] -= 1
            account_use[account] -= 1
            ready.release(index)
            events.append(["finish", index, len(events)])
    assert not any(site_use.values()) and not any(account_use.values())
    peaks, records = audit(
        devices,
        {"settings": {"limits": limits, "workers": worker_cap}},
        [{"depth": 0, "elapsed_ms": 0} for _ in devices],
        events,
    )
    assert len(records) == len(devices) and peaks["all", None] == peak <= worker_cap
    return peak


def main():
    rng = random.Random(72611)
    count = 0
    for _ in range(1000):
        cap = rng.randint(1, 8)
        workers = rng.randint(1, 32)
        sites = {f"S{i}": rng.randint(1, 7) for i in range(rng.randint(1, 12))}
        accounts = [f"A{i}" for i in range(rng.randint(1, 10))]
        assignments = [
            (rng.choice(list(sites)), rng.choice(accounts))
            for _ in range(rng.randint(1, 96))
        ]
        simulate(assignments, sites, cap, workers, rng)
        count += len(assignments)
    print(
        f"1,000 schedules with {count:,} synthetic positions checked against independent counters."
    )
    sites = {f"S{i}": 2 for i in range(4096)}
    start = time.perf_counter()
    peak = simulate([(name, "Shared") for name in sites], sites, 1, 32, rng)
    assert peak == 1
    print(
        f"4,096 synthetic positions across 4,096 sites, one shared account, peak {peak}. "
        f"Setup, scheduling and audit took {time.perf_counter() - start:.3f}s. No device I/O."
    )


if __name__ == "__main__":
    main()
