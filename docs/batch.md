# Collect several sources together

Use a mixed collection when a reviewed CLI inventory and one or more controller scopes belong in a single review. Each job keeps its own settings, credentials and progress. A completed job has its own evidence and sealed snapshot. The top-level report links to the verified sources and a combined inventory. It keeps overlapping addresses and serial numbers visible and preserves each source identity.


[IP Fabric describes combining CLI and API discovery](https://docs.ipfabric.io/latest/overview/How_Discovery_Works/API_discovery/). RelayMap implements this workflow locally. The batch file, directory layout, digests and controls on this page belong to RelayMap. They are independent of any vendor interface. No service has to run between collections.

To rerun only a few jobs, use [Repeat selected sources](repeat.md). It checks the earlier report before selected jobs can start. If a source was left out, its earlier records stay out of the new inventory.

## Start with the offline example

In Windows, open **Mixed collection → Four-source example → Run example**. Select a job and choose **Open source report**, or choose **Open combined inventory**. In the combined inventory, site labels correspond to the job names. A label alone does not establish a physical location.

To try the file-based workflow, choose **Review a saved plan** and select [demo.batch.json](../examples/batch/demo.batch.json). Open **Command sources → Use selected batch** to inspect the command and property references without making any connection. Back in **Mixed collection**, review the source list and choose **Run offline**.

| Job | Accepted tables | Receipts | Review |
| --- | ---: | ---: | --- |
| Access | 10 of 12 | No controller requests | Eleven access review rows. The conditional fourth device has no session. |
| Wireless | 39 of 39 | 28 | Includes six network and stack tables. |
| WAN | 22 of 24 | One local export | Six Manager review rows. No live connection is made for the export. |
| Fabric | 7 of 7 | 10 | Four controller review rows. Even a full list of accepted tables can have inconsistent topology. |

The four snapshots have 16 device records, 78 accepted tables out of 82 and 39 controller receipts. The combined inventory lists 72 accepted device tables out of 76 because it excludes the six shared tables. The 21 review rows are observations, which can overlap and need not represent 21 different faults. Three sources require review.

From a checkout, run the following in PowerShell. Each output directory must be new.

```powershell
$plan = uv run --locked relaymap batch plan examples/batch/demo.batch.json | ConvertFrom-Json
$plan.jobs | Select-Object name, type, mode, live
$source = uv run --locked relaymap sources build --plan examples/batch/demo.batch.json --out runs/batch-sources | ConvertFrom-Json
$source.plan_sha256 -eq $plan.plan_sha256
$result = uv run --locked relaymap batch run examples/batch/demo.batch.json --plan-sha256 $plan.plan_sha256 --out runs/combined | ConvertFrom-Json
uv run --locked relaymap batch verify runs/combined --expected $result.sha256 --plan-sha256 $plan.plan_sha256
Invoke-Item -LiteralPath .\runs\combined\report.html
```

To run the same four sources using bundled assets alone, use this shortcut.

```powershell
uv run --locked relaymap batch demo --out runs/mixed-example
```

Expect exit code 2 for the example, its verification and a status check because review is required. A checked result without review items exits with 0. A usage or verification failure is reported separately. In the portable build, replace `uv run --locked relaymap` with `.\RelayMap-CLI.exe` in the extracted folder. No Python installation is needed for the executables.

## Build a plan

Select **Build batch**. Add a label and choose the source type. Select the existing inventory, site job or controller scope and the matching input folder or file. Choose the maximum number of sources to run at once. Save to a new private `.batch.json` file. The builder saves local file references. It does not save user names, passwords or controller tokens.

The required root fields are `parallel` and `jobs`. Choose 1–4 parallel sources and up to 32 jobs. Each requires a unique `name` and `type`. Names begin with a letter or digit and can contain letters, digits, underscores or hyphens. The maximum length is 48 characters. Use neutral job names as these appear in reports. Paths are local and can be absolute or relative to the batch file.

| RelayMap type | Selection in `plan` | Local input in `files` | Live option |
| --- | --- | --- | --- |
| `devices` | [Inventory](operator.md), [filtered selection](collection-scope.md) or [site job](sites.md) | Per-device response folder | [SSH](sessions.md), [NX-API or eAPI](vendor-api.md) as selected by the inventory |
| `toolkit` | Compatible Cisco inventory or toolkit site job | [Indexed capture folder](toolkit.md) | File input only |
| `dashboard` | [Meraki Dashboard scope](meraki.md) | Saved response folder | Existing Dashboard HTTPS reader |
| `manager` | [SD-WAN Manager scope](manager.md) | Saved response folder | Existing Manager HTTPS reader |
| `manager_export` | Omit | A single [DevNet export](manager.md) | File input only |
| `catalyst` | [Catalyst Center scope](catalyst-center.md) | Saved response folder | Existing Catalyst Center HTTPS reader |
| `apic` | [APIC class selection](apic.md) | Saved class responses | One APIC origin with an existing session |
| `apic_export` | Omit | One [ACI export](apic.md#use-existing-files) | File input only |

Each source defaults to files. For a live source set `live` to true and omit `files`. Select `known_hosts` for live SSH. An optional `ca_file` applies to direct HTTPS, Manager, Catalyst Center and APIC. The Dashboard origin and trust behavior come from its adapter.

Direct file and device jobs can specify `workers` and an optional `limits` path to [session limits](session-limits.md). A `.site.json` assignment requires the corresponding `job_sha256`, label and method. The original assignment supplies workers and limits. A mixed run starts fresh collections. Use the [source selection workflow](repeat.md) for complete jobs. Use individual collectors for selective device refresh, historical seeds or continuation.

The runner checks the largest simultaneous combination of approved workers. Each controller occupies one source slot. The combined maximum is 32 slots. Two live sources cannot select the same origin and port. A controller-reported address never becomes a direct target. Separate local inputs may contain overlapping addresses.

## Live authorization

Use **Open command sources** in the review dialog to save an offline reference and finish the review without running the jobs. The CLI accepts `--sources-out` with `batch plan` and `batch repeat-plan`. Check the [visible selections and source references](command-sources.md) against the plan digest before proceeding.

Use only approved targets, pinned host keys or validated certificates, and accounts authorized for the exact operations. In **Review a saved plan**, inspect the device targets, conditional commands, controller scopes and maximum slots. A live batch requires an explicit authorization check before the credential prompts. Cancelling before dispatch leaves every job unstarted.

On the CLI, inspect `batch plan` on the intended machine, then supply its reviewed digest as `--plan-sha256` to `batch run` along with `--live` and a new destination. An offline job stays offline in a mixed batch. Do not add credentials to JSON, arguments or logs. Each live source requests its own account assignments, token or existing APIC session value. A reviewed site digest must come from the issuing manifest.

The runner reloads plans and trust files after credential entry. A changed selection or trust digest prevents dispatch. The review binds the manifest, effective operations, input location references, selected configuration files and the exact bytes of any single Manager or APIC export. Contents of response directories can change. Per-snapshot receipts and raw hashes describe the actual inputs consumed. No scope review can establish live privileges, device state or response completeness.

## Monitor and recover

During collection, choose a source in **Source activity** and open **Activity**. A program that needs progress can put `--activity` before `batch run` or `batch demo`. The optional stream reports job position and local counts on standard error. Keep the terminal private. The separate HTML activity option belongs to individual collections.

The collection overview reports worker intervals relative to dispatch, including local work. A failure in one adapter does not authorize a retry, a different login, a different transport or a broader scope. Other jobs can finish. **Stop** prevents dispatching further jobs and signals the active workers. It may take time for a current operation to return.

The collector writes and checks a preparation file before it makes the final batch receipt visible. If collection is interrupted during finalization, the original folder can contain a `batch.pending` file. This file is not a verified batch receipt. Do not rename it.

If `batch.sha256` exists but batch verification fails, keep the folder unchanged. Do not remove or replace the final file to try recovery. Check that you used the correct folder and separately retained digests. Keep the result under review if the discrepancy cannot be resolved.

If the launcher exits unexpectedly, first check whether the collector is still active. `relaymap batch status` on an unsealed folder reports only file presence. Once work is stopped, use **Recover an interrupted batch** with the original folder, separately retained plan digest and a new destination outside the original directory. Use **Verify a recovered view** with both folders to recheck it. Use the corresponding CLI commands below.

```powershell
uv run --locked relaymap batch status $stopped
$copy = uv run --locked relaymap batch recover $stopped --plan-sha256 $plan.plan_sha256 --out runs/batch-recovered | ConvertFrom-Json
uv run --locked relaymap batch verify runs/batch-recovered --source $stopped --expected $copy.sha256 --plan-sha256 $plan.plan_sha256
```

Here `$stopped` is the original unsealed batch directory and `$plan` is its original approved plan. Save the recovered result digest reported as `$copy.sha256` separately from both folders before later verification. Recovery does not infer source order, duration or success from folder names. Only sealed, replayable snapshots with matching job receipts are included. Unfinished records can still be inspected with the [individual recovery tools](recovery.md). Do not insert a separately recovered snapshot into the earlier batch. To retry an interrupted recovery, use the original stopped batch and a new recovery folder. Verify a recovered view with its original source and the independently retained plan and result digests. A status check on the recovered folder alone does not verify it.

## Files and interpretation

- `batch-plan.json` contains reviewed operations, target details and input hashes. `batch-launch.json` identifies this execution.
- `runs/1`, `runs/2` and subsequent numbered folders hold the original snapshots. A matching entry under `returns` binds each accepted return to this launch, plan, position and snapshot digest.
- `report.html` and `jobs.csv` summarize the sources. `inventory/report.html` opens the combined review when at least one source qualified. Each link is a regenerated local report for that source.
- `batch-result.json` records the source decisions, dispatch history if available, and report hashes. Save the digest in `batch.sha256` separately. Replaying all files checks consistency. Without an independently trusted digest the folder cannot prove its own origin.

The combined review inherits the [site report limits](sites.md). Keep the directory private. It can contain operational addresses, account labels and complete device output. The example and [loopback tests](../tests/test_batch_wire.py) do not establish field behavior, production capacity or equivalence to a licensed appliance.
