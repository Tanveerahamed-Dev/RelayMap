# Refresh selected devices

To recollect only the missing tables and the prerequisites they need, see [Missing tables](gaps.md). That workflow creates a separate reduced job and carries over no device results.

RelayMap can start from a verified device snapshot and collect only a named subset. Each refresh produces a self-contained, new output directory. The original stays intact. The report separates transactions processed in this run from retained evidence. A retained result cannot establish current reachability, a successful fresh rule check or the absence of change.

[IP Fabric's snapshot overview](https://docs.ipfabric.io/main/overview/snapshots/) describes selected-device refresh. RelayMap's handling of scope, timestamps, historical eligibility, files, recovery and checks is independent. These are local formats and options.

## Try the offline exercise

In **Change lab**, select **Refresh only the core and border in the second run**. In the report, open **Evidence age** and inspect a retained device. Compare the before and after reports using the snapshot picker.

```powershell
uv run --locked relaymap lab --refresh --out runs/refresh
uv run --locked relaymap freshness runs/refresh/after --parent runs/refresh/before
Invoke-Item -LiteralPath .\runs\refresh\report.html
```

The lab intentionally returns 3 for a failing condition. In the first run six simulated devices supply 51 datasets. The follow-up processes 19 datasets from the core and border only. Four have changed values, one has a timer-only change and 14 match. The remaining 32 are marked **Not refreshed**. Five checks are unknown and one fails. The two-device follow-up contains no new response for any of the four retained switches.


## Choose the parent

Use a sealed RelayMap device snapshot from 0.3 or later, an independently supplied inventory, and the same collection source. A plain-file parent accepts another plain import. An indexed toolkit parent requires that format. Live SSH or mixed HTTPS runs need another authorized live run. A controller snapshot has a different request model and does not support this workflow. For unsealed work, use [recovery and continuation](recovery.md).

All inventory settings must still match, including device order, IPs, labels, ports, profiles, selected commands, account assignments and discovery rules. Use an ordinary new run when the inventory has changed. The capture limit must cover the parent's recorded limit. The CLI can set `--max-bytes`. The Windows launcher uses 4 MiB per device response.

In **Response files**, **Cisco toolkit** or **Live collection**, choose the original inventory and select **Selective refresh**. Choose the parent snapshot folder. The launcher verifies the stored evidence before showing the selection list. Select individual rows with Ctrl-click, or start with **Prior gaps** or **Seeds**. The matching tool selects by device name, IP or account label. Check the resulting count. **Use selection** sets the scope without making a network connection. **Clear refresh** returns to a full run.

On a live plan the window shows the parent hash, selected devices, retained transactions, account groups and any permission to use earlier observations. Only active groups need credentials. A changed parent fails revalidation. This does not replace independent verification of the original digest.

## Plan and run from the CLI

Here is an offline example using the [six-device fixtures](../examples/lab/README.md). Run it from the repository root and choose new destination folders.

```powershell
uv run --locked relaymap import examples/lab/inventory.json examples/lab/before --out runs/original
uv run --locked relaymap plan examples/lab/inventory.json --refresh-from runs/original --select core-01 --select border-01
uv run --locked relaymap import examples/lab/inventory.json examples/lab/after --refresh-from runs/original --select core-01 --select border-01 --out runs/selected
uv run --locked relaymap freshness runs/selected --parent runs/original
uv run --locked relaymap changes runs/original runs/selected
```

Repeat `--select` for each exact, case-sensitive inventory name. No wildcard or subnet selects devices. Duplicate or unknown names are rejected. A refresh cannot be combined with `--continue-from`. Use `--parent-sha256 DIGEST` to compare the parent with a digest kept outside its directory. When available, supply both `--expected CHILD_DIGEST` and `--parent-sha256 PARENT_DIGEST` to `freshness` with `--parent`.

For a live parent, add the same refresh arguments to [preflight and collect](accounts.md). The `collect` command initiates a live run. Provide current trust material for active targets. Review the literal command list and conditional selection before using authorized read-only credentials. Neither a parent nor a newly observed neighbor can introduce an address outside your inventory.

## How discovery works

- By default, conditional targets require evidence from a selected seed or another qualifying selected device in this run. Include a seed to start. Old observations from a reselected device are excluded, even if its new result is missing.
- The optional `--allow-retained-discovery` setting also permits accepted evidence from unselected devices in the verified parent. The Windows picker presents the same option. This can qualify a single conditional target when its previous neighbor is being retained. Those observations may be stale. The [target's discovery rules](discovery.md), exact listed IP, scope restrictions and conflict checks still apply.
- Only selected targets can start sessions. If a conditional target is no longer observed, it receives a gap. A failed refresh of a selected device never reuses its previous success. The older original is still available for comparison.
- A later refresh can use an earlier refresh as a parent. Retained records keep their earlier snapshot references and processing times. A transaction retained from a recovery is separately identified. An imported file's processing time is not the collection time on the originating device.

To exercise historical eligibility offline after creating `runs/original`, run the following local command.

```powershell
uv run --locked relaymap import examples/lab/inventory.json examples/lab/after --refresh-from runs/original --select border-01 --allow-retained-discovery --out runs/one
uv run --locked relaymap discovery runs/one
```

The discovery receipt for the border device points to earlier evidence from the core. Without explicit permission, a conditional-only selection has no starting seed.

## Interpret the result

| View | Reading |
| --- | --- |
| Evidence age | Selected, retained and continued transactions, their recorded processing times, source snapshot ID and response count. Open **Details** for the parent digest. |
| Connections | Only work attempted during the current run contributes to the current connection totals. A retained device's original session can still be inspected. |
| Changes | Carried tables do not count as unchanged. Failed or missing new inputs remain coverage gaps. |
| Intent checks | A rule that would require a retained device's current state returns unknown. |
| Topology, endpoint and route views | Observations can originate from different times. A possible relationship or route is not proof of simultaneous state or packet delivery. |
| CSV | In a refresh report, the device list, device evidence tables and search results carry a Basis column for the corresponding device. |

A mixed-time capture, import or replay returns 2 to distinguish it from a complete new collection. Its JSON includes current coverage and the device list by origin. The separate `freshness` command reports the selection and returns 0 for a completed selection without current gaps. A successful comparison with an explicitly supplied parent returns a verified parent record. A missing parent argument leaves that comparison unverified. A digest adjacent to the data does not independently establish authenticity.

### Check the evidence for one adjacency chain

~~~powershell
uv run --locked relaymap path runs/original core-01 floor-02 --evidence --expected SHA256
~~~

The optional digest is kept separately from the snapshot. Exit 0 describes recorded adjacency only; exit 2 means inconclusive, and exit 1 means an input or verification error. Without the evidence option, the original path view is unchanged.

A reported reciprocal link can combine a newly processed neighbor reply with a retained reply from a different run. An evidence-qualified adjacency report keeps the chosen port pairs and the original chain status, and labels each participating reply by its source run. Inspect the one-based observation and native row positions, reply digest, recorded capture time, and any LLDP summary row used to identify the local port. The report does not open the parent files.

A chain qualifies as recorded adjacency only when each hop has both directions supported by bound LLDP or CDP device receipts from this run. An earlier, recovered, one-sided or controller-only observation cannot supply a missing direction. Unrelated retained devices do not disqualify a chain. The qualifier describes the one chain already selected: an inconclusive result does not prove that no other observation path exists. An import time is not the originating device's observation time; a qualified chain establishes neither simultaneity nor packet delivery.

## Integrity and interruption

A verified copy includes original per-device journals, raw responses, API envelopes when present and any compressed table pages. The collector checks the parent, copies retained evidence and commits the new plan before opening collection sessions. Incomplete preparation has a separate marker. Start that refresh again from the parent. After the plan is committed, use `status`, `recover` and an explicit continuation with the unchanged inventory. A continuation preserves both the original selection and its historical-discovery setting. No previous approval is interpreted as permission to retry additional devices.

The child can replay independently with the parent offline. Use `freshness --parent` to compare both verified snapshots and recompute each retained record's digest. If a parent was itself a refresh, the immediate parent comparison preserves its origin references. Checking more distant ancestry requires its corresponding original snapshots. A standalone copy is not a signature or a trusted timestamp.
