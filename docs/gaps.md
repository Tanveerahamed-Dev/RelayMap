# Collect missing tables

Use **Missing tables** when a completed direct collection has gaps and a full device refresh would repeat work that already succeeded. RelayMap prepares a smaller [device assignment](sites.md). You review it and run it separately. The follow-up output contains just this new capture.

## Try the three-request example

Choose **Missing tables → Three-request example → Run example** on Windows. The example is entirely local. It starts with the six-device [change lab](../examples/lab/README.md). The later lab input has two deliberately absent files among 51 selected tables.

![The follow-up accepted both missing tables after checking the same listed source again. Three of 51 original tables were selected.](gap-followup.png)

| Device | Role | Reason |
| --- | --- | --- |
| core-01 | Prerequisite | Its earlier LLDP rows 5 and 3 point to the two conditional devices. The new job needs this table once. |
| lab-01 | Selected gap | The original LLDP input was missing. |
| floor-03 | Selected gap | The original ARP input was missing. |

Select **floor-03** in the discovery diagram. Inspect the reviewed command, access limits and current observation, then select **Inspect prerequisite**. Compare `compared/report.html` with `withheld/report.html` in the same example folder.

The demonstration supplies the two missing inputs from the lab’s earlier simulation and the core's LLDP file from the later simulation. Under `updated`, both conditional devices are observed again and both tables parse. Under `no-neighbor`, only the core input is absent. The two target files are identical. Neither is read because the conditional devices are no longer observed. The second run has two unresolved gaps and a failed prerequisite. Processing a file does not establish the current state of a device.

## Use the Windows launcher

1. Open **Missing tables → Prepare a follow-up job**. Choose the original inventory or saved scope, the original device snapshot, its separately retained SHA-256 and a private destination. If the original came from a site job, supply its original `.site.json` and matching job digest.
2. Select **Choose tables**. No row starts selected. Choose exact device and table pairs with Ctrl or Shift. **Select all gaps** includes positions that may be held out of collection. Choose **Save review**.
3. Open **Review assignment** in the report. Check targets, required earlier observations, fixed commands, session setup, route limits and the assignment SHA-256. Save the digest from `followup.sha256` separately as well. A held row has no request. If every position is held, the review contains no job file.
4. To inspect the source references, open **Command sources** and choose `followup.site.json`. To use the job, return to **Missing tables → Load a verified job**. Use the reviewed plan folder, earlier snapshot and plan receipt digest. The launcher opens the corresponding collector with the input or trust path cleared. Loading the job does not start it.
5. Choose the response folder, indexed [toolkit input](toolkit.md) or authorized live trust files as appropriate. For a live job, review the entire plan and compare the job digest to your independent copy. Provide only the required [read-only account bindings](accounts.md). The original run supplies no credentials, SSH trust or certificate authority. Choose a destination without a previous folder of the same site name.
6. Choose **Missing tables → Compare the returned tables**. Select the plan, original snapshot, fresh snapshot and destination. Confirm the plan receipt digest and the new snapshot digest. **Verify a comparison** replays both snapshots and reconstructs the saved comparison using its own receipt digest.

The plan retains the job's worker setting and projects account and site limits onto just the participating devices. The ordinary collector's exchange deadlines, SSH timing and response-size options still apply separately. Review them before collection. The desktop uses a 4 MiB response limit.

## Reproduce from a checkout

Run in PowerShell with fresh output directories. For the portable package, use `.\RelayMap-CLI.exe` in place of `uv run --locked relaymap`. The commands, options, filenames and table selectors in this guide belong to RelayMap.

```powershell
$lab = uv run --locked relaymap gaps demo --out runs/gaps | ConvertFrom-Json
$lab.compared.summary
$lab.withheld.summary
Invoke-Item -LiteralPath .\runs\gaps\compared\report.html
Invoke-Item -LiteralPath .\runs\gaps\withheld\report.html
```

Now select only the ARP gap on floor-03. This requires two requests. The LLDP gap on lab-01 remains outside this comparison.

```powershell
$inventory = "runs/gaps/inventory.json"
$prior = "runs/gaps/baseline"
$hash = $lab.plan.prior_sha256
$review = uv run --locked relaymap gaps plan $inventory $prior --expected $hash --table floor-03/arp | ConvertFrom-Json
$review.targets | Select-Object name, platform, seed, commands
$plan = uv run --locked relaymap gaps build $inventory $prior --expected $hash --table floor-03/arp --out runs/job | ConvertFrom-Json
$review.selection_sha256 -eq $plan.selection_sha256
uv run --locked relaymap gaps verify runs/job $prior --expected $plan.sha256
$job = "runs/job/followup.site.json"
uv run --locked relaymap sources build --plan $job --out runs/job-commands
Invoke-Item -LiteralPath .\runs\job-commands\report.html
```

After reviewing the assignment, run the local import. The smaller output has one current LLDP table and one current ARP table. It contains none of the other 49 earlier tables.

```powershell
$new = uv run --locked relaymap import $job runs/gaps/updated --job-sha256 $plan.job_sha256 --out runs/returned | ConvertFrom-Json
$paired = uv run --locked relaymap gaps compare runs/job $prior runs/returned --expected $plan.sha256 --current-sha256 $new.sha256 --out runs/paired | ConvertFrom-Json
uv run --locked relaymap gaps verify runs/paired $prior --expected $paired.sha256 --current runs/returned
Invoke-Item -LiteralPath .\runs\paired\report.html
```

The demonstration returns 2 because one scenario deliberately leaves both gaps unresolved. The selected two-request exercise returns 0. An invalid digest or unrelated return is rejected with 1. Check the JSON summary and any error output. A successful comparison covers the selected gaps only.

## What the selection means

- With no filter, include every previous result whose status was other than `ok`. A parsed empty table is outside that definition. Repeat `--table DEVICE/DATASET` to select specific pairs. Alternatively use `--device` and `--dataset` to filter the original gaps by name and table. Do not mix the two selection methods.
- A conditional target retains its original discovery rules. The planner traces one documented chain of earlier accepted rows to a listed seed. Shared prerequisites are requested once. The actual collection evaluates fresh observations from the reduced inventory. An older address, a retained transaction or an earlier historical seed never authorizes a device to start.
- The collector keeps version confirmation, route summaries and ceilings, VRF checks, per-VLAN prerequisites, session setup and the applicable SSH or HTTPS adapter. Selecting a guarded summary alone cannot release a route download. The related route table must be selected. A local `require_vlan_layout` flag preserves the stricter VLAN and Nexus switchport display checks when the reduced job no longer requests a spanning-tree instance. This flag adds no command.
- An automatic platform selection repeats identification. It can request the selected follow-ups only for the previously resolved profile. If another profile responds, only the original common version request is available. A login that was never confirmed, an unobserved device or a retained result is held for separate review.
- Reuse the original input method. The planner requires the same validated inventory, original scope or site assignment. A new job fixes its device list and method. If a job was originally delegated, confirm authorization for the new assignment separately. There is no automatic login retry or controller access.
- Use [recovery and continuation](recovery.md) for interrupted direct collections. Use [selected sources](repeat.md) for whole jobs, including controller jobs. [Selected-device refresh](refresh.md) is useful when you need the entire earlier inventory with retained records identified.

## Evidence and limits

The plan folder contains `selection.json`, `tables.csv`, `report.html`, `followup.json` and its `followup.sha256`. Only a plan with runnable work contains `followup.site.json`. A comparison adds `results.json` and cannot serve as the job file. Keep these folders private and intact.

The original snapshot digest identifies the baseline. The plan receipt digest binds the saved report and assignment. The separate job digest binds the collector inputs. The new snapshot digest identifies the returned evidence. A comparison requires the exact job receipt, a new snapshot identity and a fresh capture without retained or continued records. Replaying files against a separately trusted digest can establish consistency. Adjacent checksums alone cannot establish custody.

**Now accepted** means the requested parser accepted a fresh result for the selected position. It does not establish a repair or verify a live device. **Prerequisite accepted** means that particular response parsed. The discovery panel shows whether it actually qualified another device. The CSV records the role, status and delivery separately. A held position has no delivery status.

## Run the offline checks

The [example checker](../tests/verify_gap_example.py) creates both outcomes, a one-gap subset, an unobserved switch, scoped routing and VLAN cases, and a local 160-row paging exercise. The [browser checker](../tests/check_gaps_browser.py) also verifies table selection, downloaded files and command references. The browser check requires Playwright and an installed Chromium browser.

```powershell
uv run --locked python -m tests.verify_gap_example runs/gap-check
uv run --with playwright python tests/check_gaps_browser.py runs/gap-check --chromium $browser
```

Here `$browser` is the path to your installed Chromium executable. [Transport tests](../tests/test_gap_wire.py) exercise only ephemeral loopback listeners. Actual hardware behavior and production authorization remain unverified.
