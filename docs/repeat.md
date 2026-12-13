# Repeat selected sources

Use this when several collectors ran together and you only need fresh results from some of them. For example, a controller export was complete but a switch collection missed a table. You can run the switch job again without selecting the controller or providing its credentials.

Each selection creates a separate batch. The new inventory contains just the verified returns from this run. A skipped source is outside the comparison. A previously accepted table is never counted as a new response.

[IP Fabric describes refreshing selected devices](https://docs.ipfabric.io/main/overview/snapshots/). For individual devices in a RelayMap inventory, use [selective refresh](refresh.md). For specific device and table pairs, see [Missing tables](gaps.md). The workflow here selects entire jobs in a [mixed collection](batch.md). The batch documents, commands for the local application and result fields are specific to RelayMap.

## Inspect the example first

In Windows, choose **Mixed collection → Selected-source example → Run example**. The example writes its own editable batch JSON, public sample files and two separate reports to a new local folder. It uses no credentials or network access.

![Selected-source report showing a recovered Junos topology input and a recovered Nexus forwarding table. A third input is still incomplete.](repeated-sources.png)

| Position in the first batch | Source | First capture | Repeated capture |
| --- | --- | --- | --- |
| 1 | Chassis | Three of four tables. The topology file is missing. | Four of four. The [port disagreement](junos-chassis.md) remains. |
| 2 | Fabric | Sixteen accepted tables from a single [APIC export](apic.md). | Left out. The controller contributes no current records. |
| 3 | Forwarding | Five of seven tables. One forwarding file is missing and one detailed response is incomplete. | Six of seven. The [incomplete output](forwarding.md) is still withheld. |

Open `selected/report.html`. Select **Forwarding** and choose **Open source report**. Check device 3. Its response advertises four prefixes and contains only three. The report for the two selected jobs shows 10 of 11 accepted tables across five device records. The preceding total for those same two jobs was 8 of 11. The complete earlier batch also included the controller, so its overall total was 24 of 27.

The first batch is in `before`. The example adds the two missing files to the input folders after that capture. Replaying the **saved results** keeps the original gaps. Collecting again from the updated input folders can accept additional tables. This is a simulated input correction. It says nothing about a repair on a physical device.

## Repeat your own jobs

1. Use a saved batch JSON from **Build batch** or your original file for [batch run](batch.md#start-with-the-offline-example). Keep the entire earlier batch folder. Save its result SHA-256 separately when that run finishes. The four-source shortcut runs directly from packaged assets. To create your own repeatable four-source run, use [the saved example](../examples/batch/demo.batch.json) with **Review a saved plan**.
2. Choose **Mixed collection → Repeat selected sources**. Supply the original JSON, previous batch folder, independently retained result SHA-256 and a destination outside the earlier batch. If the previous report was recovered, select the original interrupted folder when prompted.
3. Choose **Choose sources**. No row starts selected. Use Ctrl or Shift to select multiple rows. **Select jobs needing review** includes every job whose previous state was other than complete. Check the **Access** column for live sources before proceeding.
4. Select **Review selected**. Check the source list, operations, conditional branches, trust references and parallel limits. **Open command sources** saves an offline [reference report](command-sources.md) for this selection and ends the review. To proceed with collection after inspecting the sources, select the jobs again and compare the reviewed plan digest.
5. Choose **Run offline**, or explicitly authorize the displayed live sources before **Continue to credentials**. Only selected live jobs request credentials. The launcher checks the selected inputs and parent before the prompts, then again before dispatch. An offline selection from a previously live batch makes no connections.
6. Keep the new result digest. To verify the relationship later, choose **Check against previous batch**, select both folders and provide the **new** result digest. The launcher requests the original interrupted folder for each recovered view. Ordinary **Verify a batch** checks the current artifacts alone. It cannot independently authenticate the earlier numbers.

The **Previous and current inputs** panel lists the selected jobs in their prior order. Each row has an original, previous and current position. The original position identifies the entry in the initial batch JSON. Each repeat can select only jobs present in its immediate parent. To bring back another job, start from the earlier batch that included it.

## Use the CLI

The following PowerShell example starts in a checkout. It runs offline. For a portable Windows package replace `uv run --locked relaymap` with `.\RelayMap-CLI.exe` from the extracted application folder. Use fresh output directories.

```powershell
$demo = uv run --locked relaymap batch repeat-demo --out runs/repeat | ConvertFrom-Json
$demo.summary
$prior = $demo.repeat.result_sha256
$inputFile = "runs/repeat/example.batch.json"
$before = "runs/repeat/before"
$plan = uv run --locked relaymap batch repeat-plan $inputFile $before --expected $prior --job Forwarding --sources-out runs/selected-sources | ConvertFrom-Json
$plan.jobs | Select-Object name, type, live, controls
$plan.source_report.plan_sha256 -eq $plan.plan_sha256
Invoke-Item -LiteralPath .\runs\selected-sources\report.html
```

Inspect the planned operations. This example selects only the original third job. Add another `--job` with the exact earlier source name to select another job. Use the identical selection when collecting.

```powershell
$run = uv run --locked relaymap batch repeat $inputFile $before --expected $prior --job Forwarding --plan-sha256 $plan.plan_sha256 --out runs/just-forwarding | ConvertFrom-Json
uv run --locked relaymap batch verify runs/just-forwarding --expected $run.sha256 --parent $before
uv run --locked relaymap sources verify runs/selected-sources --plan runs/just-forwarding/batch-plan.json --expected $plan.source_report.sha256
Invoke-Item -LiteralPath .\runs\just-forwarding\report.html
```

The demo, the forwarding repeat and its verification return 2 because the input requires review. The plan and source verification return 0. A wrong digest or verification error returns 1. Retain the digests independently. `--expected` on a repeat identifies the **previous result**. `--plan-sha256` identifies the **new selection** and is mandatory even offline. On verification, `--expected` identifies the **current result** and `parent_checked` reports whether both folders were rechecked.

For live jobs, give `batch repeat` the additional `--live` option after reviewing the selection. It is rejected for an all-file selection. Use the [account and trust controls](batch.md#live-authorization) from normal collection. A prior successful login grants no permission and supplies no credential for another run.

### Interrupted collection

First use [batch recovery](batch.md#monitor-and-recover) to make a verified view of the available returns. For `repeat-plan` and `repeat`, use that recovered view as the previous folder and add `--source` followed by its original interrupted folder. A missing or unsealed position can be selected for a new run. Its previous totals remain unknown.

When verifying a repeated batch, use `--source` for the current recovered view, `--parent` for the previous report and `--parent-source` for its interrupted input if that previous report was recovered. Verification compares the immediate pair. For a longer history, check each pair separately.

## What can change

- The original JSON must describe the same ordered jobs and parallel limit. Whitespace and object-key order can change. The selected inventories, reviewed controls, command projections, site assignments, scope files, input location references and trust digests must agree. A new target, changed pin or changed scope needs a new standalone review.
- The earlier folder and all of its qualifying snapshots must still verify. Unselected jobs do not reopen their external input directories, inventories or trust files. A sealed `batch-plan.json` is a record for replay and source inspection. It cannot launch a collection.
- Local response folders may gain or lose files. A single Manager or APIC export can change at its reviewed path. The new review displays the changed export and binds its digest. Changes after review can prevent dispatch or exclude the return. Keep original input copies if you need to reconstruct them.
- A job that fails to return a verified snapshot contributes no current device records. Fresh launches and snapshot identities are required. Repeating a file import confirms what the files contain and cannot establish when a device originally produced those bytes.

## Interpret a table change

A direct job compares the entire ordered selection, including each device position, device name, endpoint, transport, declared and effective platform, dataset and recorded command. The plan retains a digest of that sequence and an acceptance bit per result. If the sequence matches, the report counts tables now accepted, new gaps and tables still unavailable separately. A total of three accepted tables before and after can hide a new failure and a new success.

The report shows up to six examples per category and job. Device numbers start at one within each source. Open the current source report to inspect the underlying input. A newly accepted table may still be empty or contain conflicting rows. The comparison tracks collection coverage. Use [snapshot comparison](../README.md#work-with-a-snapshot) to investigate row changes.

Controller inventories, changed effective selections, unavailable returns and direct jobs above 131,072 table records use counts only. `jobs.csv` leaves unavailable comparisons empty. Neither matching counts nor matching names establish physical identity. Historical numbers come from the checked parent at review time. The reports and source records can contain sensitive details. Keep them private.
