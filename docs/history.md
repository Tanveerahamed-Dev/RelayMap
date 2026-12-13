# Review discovery history

**Discovery history** compares local RelayMap snapshots without initiating collection. It separates a failed or missing observation from an omitted device and from evidence copied by a [selective refresh](refresh.md). The report shows outcomes, dates, identifiers, row counts and hashes. Original rows and response bodies stay in the snapshot folders.

![Five local runs showing selected devices, prior observations, missing seed evidence and restoration](history.png)

## Start with the five-run example

Open **Discovery history** in the Windows launcher. Keep **Use five simulated snapshots** selected, choose a private output directory and run the example. Or run the same exercise from a checkout.

```powershell
uv run --locked relaymap history demo --out runs/history
uv run --locked relaymap history trace runs/history floor-01
uv run --locked relaymap history verify runs/history --source runs/history/snapshots
Invoke-Item -LiteralPath .\runs\history\report.html
```

The exercise deliberately includes a failure to collect a seed's neighbor report. The dependent devices are **not observed** on that pass. This cannot establish that any of them went offline.

| Snapshot | Newly processed datasets | What to inspect |
| --- | ---: | --- |
| Baseline | 51 of 51 | Six device records |
| Selective | 19 of 19 | Two selected transactions and four retained ones |
| Follow-up | 49 of 51 | Two current gaps |
| Missing seed report | 10 of 51 | Five conditional devices remain unobserved |
| Restored | 51 of 51 | Compare with the baseline and open a device's earlier evidence |

In **Compare**, choose Baseline and Follow-up. Seven datasets differ, including a timer-only difference. Forty-two match and two lose coverage. The full [change comparison](analysis.md) can separate known timer changes. Choosing Baseline and Selective shows four devices with earlier evidence, excluded from row comparisons.

## Use your own snapshots

Clear **Use five simulated snapshots**. Choose a folder containing related device runs or paired lab directories. The launcher verifies the inputs and creates a separate local report. For the command line, use a new destination.

```powershell
uv run --locked relaymap history build ..\snapshots --out ..\private-reports\history
uv run --locked relaymap history verify ..\private-reports\history --source ..\snapshots
```

Select a collection source and a focus snapshot on **Timeline**. Each colored cell opens the observed outcome and dataset evidence for that run. Use **Snapshots** to check a digest or relative folder. **Review** lists excluded inputs, missing parents, controller issues and identity cautions. CSV export contains the active view's filtered rows and visible snapshot window. Spreadsheet-sensitive prefixes are escaped.

Use **Use snapshots** in the Windows launcher to open a verified original. Select two compatible runs with Ctrl-click to create a separate full comparison. The picker checks the source files again and requires distinct finish times. If reopening a saved history without its original source selection, point the picker to the original snapshot directory for a full recheck.

### Source boundaries

- Choose one related environment per folder. The reader looks at one snapshot, immediate child snapshots and the before and after folders of a paired workspace. It does not recursively search the computer or read credential stores.
- Only the snapshots supply evidence. An unsealed or damaged folder contributes an input finding. Duplicate copies count once. Conflicting snapshot IDs are excluded along with affected refresh descendants.
- When a refresh parent is present, the history checks its identity, digest, inventory and retained records. A parent outside the collection is marked unavailable. A standalone refresh can still verify its local evidence. The original parent is needed for an independent comparison.
- The reader supports up to 128 candidate snapshots, 65,536 device observations and 350,000 dataset observations, with a 96 MiB encoded history limit. It rejects larger sets instead of reporting a complete catalog from a subset. For larger collections, partition by environment or time window.
- A history contains relative source labels, network identifiers and account labels. Treat it as sensitive even though it omits raw replies and credential values. Do not publish operational history.

### Site assignments

Rebuild histories made with 0.21 from the original snapshot folders if they include assigned [site collections](sites.md). In 0.21 two sites with the same device name, address, port, protocol and profile could appear as a single series. A saved history by itself cannot recover the missing distinction. The original site job receipts remain in the snapshots. Keep those folders and create a new history with `history build`, then recheck with `history verify` and `--source`.

The timeline and CSV identify the site. Open the device to check the exact job digest. Only runs with the same complete assignment can contribute observations to one series. The same site label in a different batch starts another series. A comparison across distinct assignments or between an assigned run and an ordinary inventory returns no row changes. It cannot establish that the rows were identical. An assigned snapshot cannot select starting devices for an independent inventory.

A label supplied only when combining existing snapshots is local to that review. It does not add a site job to an older snapshot. Keep unrelated, unassigned networks in separate history folders.

### Identity and time

The [IP Fabric discovery history](https://docs.ipfabric.io/latest/IP_Fabric_GUI/management/discovery_history/) and [inventory reference](https://docs.ipfabric.io/main/IP_Fabric_GUI/inventory/) describe a different product's logical device model. RelayMap defines its own identity rules and never derives permission to connect from history.

- Direct mode groups by input family, exact inventory name, literal management address, port, protocol and declared profile. It flags reused labels, shared addresses, changed or missing serial evidence and account differences. A group is a history of that selection. It cannot establish an unchanged physical chassis.
- Meraki mode groups by input family, organization, network and assigned serial. Shared LAN addresses do not merge devices. The controller's reported availability stays separate from collection coverage.
- [Cisco APIC](apic.md) separates HTTPS, saved class files and local exports. Class jobs identify a node by controller IP, port and recorded node ID. An export without a known controller uses its input digest to avoid merging unrelated fabrics. The history follows node tables. Policy and endpoint changes require separate review.
- [Catalyst Center](catalyst-center.md) groups by file or HTTPS family, literal controller address, port and native device ID. An address change on a managed device can be reviewed within that series. Two controller origins never form one series. A digest covering multiple pages is labeled as a projection.
- SD-WAN Manager groups by source family, controller origin, system IP and Manager identity evidence. Export files, saved responses and HTTPS are separate families. Only the HTTPS family counts requests to the controller. System IPs are reported identifiers and supply no authority to contact devices.
- Live device collection, response files, indexed toolkit imports, Dashboard files and Dashboard HTTPS have separate histories. A recovery or retained observation does not count as another successful login. For file imports, times describe processing on the local computer. Equal finish times do not establish ordering.
- **Latest in history** refers to the latest recorded response across the selected source. It may be later than the currently focused run. A stored timestamp alone is not proof that an observation remains valid.

## Evidence and verification

Use `history trace FOLDER QUERY` for an exact inventory label, reported name, IP or serial. Matching is case-insensitive, and equivalent literal IPv6 representations are accepted. Multiple matching device series remain separate. A query cannot start a new network session.

The response digest belongs to the captured CLI body or retained controller projection. To compare the parsed rows, RelayMap hashes each canonical row, sorts the binary hashes and hashes the complete sequence. This preserves duplicate counts while ignoring row order. A different digest can reflect a volatile value. A missing table cannot prove removal. A conflicting serial or account, changed profile, earlier transaction or unavailable inventory row prevents a direct row comparison.

Keep the history SHA-256 separately. `history verify FOLDER --expected DIGEST` checks catalog structure, integrity and rendered HTML. Add `--source ORIGINAL_DIRECTORY` to perform fresh snapshot verification and reconstruct the history. The source recheck can fail if the folder has changed since the history was produced. Without `--source`, a consistent report does not attest to the current original files. A nearby digest cannot prove authorship.

A successful history index can contain partial collection runs. There are separate counts for verified inputs and partial or mixed runs. Exit code 2 flags input issues or an unmatched trace. Code 1 covers invalid requests or verification failures. The [history tests](../tests/test_history.py), [native picker tests](../tests/test_history_desktop.py) and [browser checks](../tests/check_history_browser.py) exercise these boundaries. The [assignment checks](../tests/test_history_isolation.py) cover all three Manager sources. The [browser exercise](../tests/check_history_sources_browser.py) also checks CSV labels for two networks sharing six addresses.
