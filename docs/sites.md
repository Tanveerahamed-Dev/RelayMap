# Collect and review separate sites

A [missing-table follow-up](gaps.md) can issue a smaller assignment for an earlier site return. Keep the earlier job and its digest. The reduced assignment has a new digest and must be authorized separately.

For several collectors running on the same machine, [mixed collection](batch.md) can use local inventories, issued jobs and controller scopes. The combined inventory keeps each job's label as its scope.

Use site jobs to coordinate direct collectors in separate management networks. Sites can reuse an address or device name. The normal per-inventory duplicate checks still apply. A site here is an operator label. No topology, shared credentials or connectivity between sites is inferred.

IP Fabric describes [site separation](https://docs.ipfabric.io/main/IP_Fabric_Settings/Discovery_and_Snapshots/Discovery_Settings/site_separation/) and [duplicate-address discovery](https://docs.ipfabric.io/latest/IP_Fabric_Settings/Discovery_and_Snapshots/Discovery_Settings/discovery/duplicate_ips_discovery/). RelayMap uses its own explicit assignments, local receipts and file exchange. It runs no remote job service.

## Try the example

In Windows choose **Compare snapshots → Site collection example**, then **Run example**. In **Overlaps**, choose `192.0.2.1` and compare the Market switch with the Quay router. Open each local report and inspect its assignment details.

```powershell
uv run --locked relaymap sites demo --out runs/sites
uv run --locked relaymap sites verify runs/sites
Invoke-Item -LiteralPath .\runs\sites\report.html
```

![Three independent site assignments with two returns and one shared login address](sites.png)

| Site | Result in the simulation |
| --- | --- |
| Market | All 51 selected tables parsed for six listed devices. This job also uses the [campus session limits](../examples/lab/session-limits.json). |
| Quay | Four listed devices, three with parsed responses. One device was never eligible. The [RouterOS simulation](../examples/routeros/README.md) has 25 accepted selections out of 26. |
| Depot | Four devices were planned but no snapshot was returned. No request counts, device records or links were fabricated. |

Two site reports cover ten of fourteen planned devices. Nine devices supplied parsed records in the current transactions. The 76 of 77 parsed total concerns returned selections only. A missing site contributes to the planned-device denominator.

## 1. Issue a batch

In **Compare snapshots → Prepare site jobs**, choose **Choose sites**. Add a short site label, method and direct-device inventory. Optionally select an existing [session limits file](session-limits.md). A [filtered inventory](collection-scope.md) retains the original entries, including exclusions. Prepare a separate original inventory per site when those entries must stay private.

```powershell
$batch = uv run --locked relaymap sites prepare --site Market files examples/lab/inventory.json --site Quay files examples/routeros/inventory.json --site-limits Market examples/lab/session-limits.json --workers 3 --out runs/jobs | ConvertFrom-Json
$batch.jobs | Format-Table site, method, devices, workers, sha256
uv run --locked relaymap sites review runs/jobs --expected $batch.manifest_sha256
```

The new directory contains `manifest.json`, `manifest.sha256` and one `jobs/NAME.site.json` per site. Job files contain inventory data and account labels. The schema rejects credentials, arbitrary command text and unrecognized fields. Keep the plan and all captures private. Distribute only the applicable site file to each collector. Provide its SHA-256 separately through a trusted channel. A checksum saved beside a file cannot prove who issued it.

| Source method | Execution |
| --- | --- |
| `files` | Read individual response files. The CLI uses `import`. |
| `toolkit` | Read [indexed Cisco toolkit captures](toolkit.md) for supported fixed IOS and NX-OS selections. Use `import --toolkit`. |
| `live` | Use the reviewed inventory transports with `preflight` and `collect`. No fallback or credential is provided by the job. |

## 2. Run each job separately

In **Response files**, **Cisco toolkit** or **Live collection**, select the `.site.json` job as the inventory. Choose a new parent for the returns. The launcher creates a subfolder with the exact site label. It does not overwrite an existing site folder. Live collection requires the separately reviewed job digest before the normal trust and credential dialog. The CLI requires `--job-sha256` for live site collection.

For a file-only practice run, execute both imports on the same machine.

```powershell
$market = ($batch.jobs | Where-Object site -eq "Market").sha256
$quay = ($batch.jobs | Where-Object site -eq "Quay").sha256
uv run --locked relaymap plan runs/jobs/jobs/Market.site.json --job-sha256 $market
uv run --locked relaymap import runs/jobs/jobs/Market.site.json examples/lab/before --job-sha256 $market --out runs/returns/Market
uv run --locked relaymap import runs/jobs/jobs/Quay.site.json examples/routeros/responses --job-sha256 $quay --out runs/returns/Quay
```

The independent job binds the batch, label, source method, inventory, command catalog selections, initial seeds, worker count and applicable session limits. File and live jobs are not interchangeable. A later change in a command literal requires a new plan. A history selection that would alter the starting list is not part of a fixed job. Use the same original job for recovery continuation or refresh. A new plan is required to change its selection. Limits apply within one collector. Independent collectors do not share a scheduler or account budget.

## 3. Gather returns and verify

Keep every original run intact. Place the site folders under one returns directory using the labels in the plan. In **Compare snapshots → Review site returns**, choose the original plan folder, returns folder and a new output location. Review does not open device sessions.

```powershell
$review = uv run --locked relaymap sites build --plan runs/jobs --plan-sha256 $batch.manifest_sha256 --returns runs/returns --out runs/review | ConvertFrom-Json
uv run --locked relaymap sites verify runs/review --plan runs/jobs --plan-sha256 $batch.manifest_sha256 --returns runs/returns --expected $review.sha256
Invoke-Item -LiteralPath .\runs\review\report.html
```

An optional `--pin NAME SNAPSHOT_SHA256` checks a site's separately retained snapshot digest. Repeat for each pinned site. If a pinned snapshot is missing or differs, no final receipt is issued. Unpinned missing or invalid returns are recorded with their reason and excluded from device totals. Swapped assignments, a job from another batch and repeated snapshot IDs cannot create an additional accepted report. A correctly assigned recovery remains marked as recovery. Retained or continued entries carry their original transaction basis.

Each accepted snapshot is fully replayed, including its original HTML, before a report is regenerated under `reports/`. Each filename is a local numeric position. The summary links only to these regenerated reports. No original source paths or raw CLI bodies are copied into the summary. Do not share the result publicly. It still contains device evidence.

## Combine existing snapshots

**Compare snapshots → Combine named snapshots** also accepts direct-device, Dashboard, SD-WAN Manager and [Catalyst Center](catalyst-center.md) runs. Choose a label per existing snapshot. A preassigned job must keep its site label. Reuse the original ordering during verification.

```powershell
uv run --locked relaymap sites build --run Market runs/returns/Market --run Quay runs/returns/Quay --out runs/named
uv run --locked relaymap sites verify runs/named --run Market runs/returns/Market --run Quay runs/returns/Quay
```

Named groups have no inferred manifest, planned count or prior authority. The overlap view distinguishes repeated login IPs, inventory labels and reported serials. A controller's LAN or system address cannot establish a direct login address. An overlap is a review cue, never an identity merge.

## History and comparison

[Discovery history](history.md#site-assignments) keeps the complete job receipt with each assigned snapshot. Rebuild any history that includes assigned jobs and was made with 0.21. Keep the original returns. Direct comparisons between different jobs are held out, even when the inventories are identical. Use the overlap view to inspect shared identifiers.

## Integrity and limits

- Keep `report.html`, `reports/`, `sites.json`, the three CSVs, `sites-receipt.json` and `sites.sha256` together. The demo also includes the original plan and returns. Verification reconstructs every included file and checks the set of per-site HTML files. A late return calls for a fresh build.
- A successful verification returns 0 even when a valid report has review items. A build returns 2 for missing, rejected, partial or mixed-time results or repeated values. Invalid input and failed verification return 1. Review items do not establish service failures.
- A batch allows 1–128 sites, up to 32,768 devices and 64 MiB of job documents. Each site uses the [direct collector limits](collection.md). A combined review accepts up to 512 MiB of regenerated site reports. The dashboard is intended for offline inspection. Capacity on deployed hardware is unverified.
- Review the [job checks](../tests/test_site_jobs.py), [report checks](../tests/test_sites.py), [SSH and TLS simulations](../tests/test_site_wire.py), [launcher checks](../tests/test_site_window.py) and [browser workflow](../tests/check_sites_browser.py).
