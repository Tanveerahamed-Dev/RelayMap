# Limit simultaneous device collection

A limit reserves capacity for a whole device transaction. This protects a small site from a burst of sessions and lets independent sites make progress. The operator still supplies the complete list of approved devices. The scheduling options introduce no device commands, authentication retries or new network destinations.

The [IP Fabric Advanced CLI guide](https://docs.ipfabric.io/8.0/IP_Fabric_Settings/Discovery_and_Snapshots/Discovery_Settings/advanced_cli/) describes setting a maximum number of sessions when authentication services have limited capacity. The site assignments, account limits, files and commands below are RelayMap's own design. This guide does not describe private IP Fabric settings or an API payload.

## Try a run with no network connections

Open **Change lab**. Select **Limit simultaneous work by site and account** and **Refresh only the core and border in the second run**. Select **Run change lab**. Under **Session limits**, switch between snapshots to see six original transactions and two refreshed ones. **Sites and accounts** shows the peak number of reserved slots per group. Select a group to filter the timeline.

```powershell
uv run --locked relaymap lab --site-limits --refresh --out runs/limited
uv run --locked relaymap schedule runs/limited/before
uv run --locked relaymap schedule runs/limited/after
uv run --locked relaymap timings runs/limited/after --device core-01 --dataset version
Invoke-Item -LiteralPath .\runs\limited\report.html
```

The first command returns 3 for the sample's intentional check failure. All three commands that inspect an individual schedule or the selected version record should return 0. The [example limits file](../examples/lab/session-limits.json) gives Backbone two slots, Access one, and the shared account three across both sites. The first run peaks at three reserved slots. The second peaks at one because the border requires a fresh observation from the core. Four retained transactions use no new slots.

## Set limits for your inventory

Open **Session limits** in **Live collection**, **Response files** or **Cisco toolkit**. Set the overall worker limit. A blank overall setting inherits a limited parent's ceiling or defaults to four. Set **Per account** to cap each assigned account label across all sites, including any single shared default account.

To cap an individual site, select its devices, enter the site label and limit, and choose **Assign selected**. All members of a site share the same ceiling. If using sites, assign every inventory entry exactly once, including non-seeds. The local editor checks the complete list before applying. Changing the reviewed device list invalidates an earlier choice. Settings apply to the selected launcher mode. **Save JSON** creates a new local file for the site and account rules. The overall worker limit remains a separate launcher or CLI setting.

Start a CLI review with the same file and worker count you intend to use for collection.

```powershell
uv run --locked relaymap plan examples/lab/inventory.json --limits examples/lab/session-limits.json --workers 4
uv run --locked relaymap preflight examples/lab/inventory.json --limits examples/lab/session-limits.json --workers 4
uv run --locked relaymap import examples/lab/inventory.json examples/lab/before --limits examples/lab/session-limits.json --workers 4 --out runs/limited-import
```

Preflight returns 2 here because no host keys were supplied. The file import is independent of login material. For an authorized device run, use the same two options on [collect](../README.md#collect-over-ssh). Check the exact [command plan](profiles.md), selected accounts, host keys and certificate trust first. Use non-secret labels. A label represents an assignment. Two different labels can point to the same underlying identity, so use a single label when sessions should share a cap.

### Local rules file

| Setting | Meaning |
| --- | --- |
| `per_account` | Optional integer 1–32. One ceiling per account label, including the default assignment. |
| `sites` | Optional list of site objects. Use `name`, `limit` and `devices`, as in the [example](../examples/lab/session-limits.json). Use inventory names with exact case. |
| `name` | Unique label beginning with an ASCII letter, followed by up to 47 letters, digits, underscores or hyphens. Case-only duplicates are rejected. |
| `limit` | Integer 1–32. A cap higher than the worker limit cannot increase parallelism. |

Specify at least one of the two top-level settings. The optional `--workers` value also accepts 1–32. Without a limits file or limited parent, the previous worker-only behavior is unchanged. Each independent process enforces its own ceilings. Two operators starting simultaneous runs can exceed a shared infrastructure budget. Meraki Dashboard uses its own GET workflow and is outside this device scheduler.

## How to read the evidence

The scheduler considers only eligible devices in the current discovery round. It rotates between site and account pairs while preserving inventory order within each pair. A saturated group stays pending while a compatible group can use an available worker. Held reservations count against the global, site and account ceilings. Local parsing and journal completion are inside the reservation. A slot can be reserved before a worker starts, and it may be released after a completed transaction waits for the main thread. Overlap alone is insufficient to prove two actual logins.

- `plan.json` stores the reviewed limits. A limited, sealed run has a separate `schedule.json` containing the plan hash and ordered start and finish events. Event positions identify the inventory index. Relative times use a monotonic clock in microseconds. Events and discovery rounds are validated again before a report is trusted.
- `relaymap schedule RUN --expected DIGEST` checks the snapshot and the recorded limits. Code 0 means the scheduling receipt verified. Collection gaps still require separate review. Code 2 means no verified slot history is available, including a recovered run. A malformed or inconsistent receipt fails verification.
- **Device timeline** uses one-based discovery rounds and start and release event numbers. Short reservations have a minimum visible width. Open the transaction or export the filtered CSV for precise offsets. The view separates retained and unobserved devices. Neither consumes a new slot.
- A [continuation](recovery.md) or [selective refresh](refresh.md) inherits a verified limited parent's settings. An explicitly selected new rule set replaces the site and account settings together. An explicit overall worker count changes only that limit. The child records the effective settings. A recovered run retains its requested limits but makes no claim about original slot order.
- Retain the snapshot SHA-256 independently. Validation checks consistency and original bytes. It cannot prove timing or origin against a complete rewrite by an untrusted party.

## Timing a command

![Command timing table with separate response size, read time, capture, parsing and page preparation measurements](timings.png)

Open **Connections** and choose **Command timings**. Use the column headings to sort. **Read** covers the device exchange or file read in milliseconds. A toolkit import may do work for several datasets during one read. A zero can mean the elapsed time was under one millisecond. SSH login and optional session setup are separate.

For complete bodies the device journal includes the following local observations, even when parsing declines the input.

| Field | Measurement |
| --- | --- |
| `body_bytes` | Saved CLI response size in bytes. A verified API response also has `envelope_bytes` for its separate JSON envelope. |
| `capture_us` | Saving and hashing the response and, when present, its API envelope. |
| `parse_us` | Platform identification when requested, table parsing and value checks. |
| `table_us` | Preparing or writing a table page, including the decision to keep small rows inline. |

Local processing times use microseconds. From 0.13, direct collection, Dashboard requests and session slots use [Python's performance counter](https://docs.python.org/3.12/library/time.html#time.perf_counter_ns) for durations. On a Windows host with CPython 3.12.10, the older monotonic clock had 15.625 ms resolution. Earlier short durations on that runtime may be coarse. Replay preserves them.

These measurements exclude some scheduling and checkpoint overhead. Adding command times from concurrent devices does not give the elapsed run time. Replay checks the actual byte counts, nonnegative durations and the containing device time. No-body failures have no processing measurements. Earlier records remain visible but are excluded from new totals. `relaymap timings RUN` returns 2 for gaps, unmeasured or earlier selections, or a recovered run.

## Reproduce

```powershell
uv run --locked python -m unittest tests.test_scheduling tests.test_scheduling_wire tests.test_limits_dialog tests.test_timings
uv run --locked python -m tests.verify_session_limits
uv run --locked --with playwright python tests/check_schedule_browser.py runs/limited --chromium PATH_TO_CHROMIUM
```

The tests use fictional site and account labels, local files and ephemeral loopback services. The independent simulation compares 1,000 schedules with separate counters. A further case covers 4,096 synthetic positions with one shared account. These tests perform no device I/O. Physical equipment, production authentication services and distributed coordination remain unverified.
