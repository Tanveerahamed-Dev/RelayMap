# Follow a running collection

Use **Activity** in the desktop launcher during collection. After a fast local example, choose **Last activity**. The display receives updates from the collector. It opens no device session, consumes no credentials and sends no requests. Closing the activity window or choosing **Pause view** leaves collection running. **Stop** on the main window still controls cancellation.

![A simulated routing collection with eleven parsed steps and five withheld steps. The selected position is the fifth request for device one.](activity.png)

## Try it offline

In **Route limits demo** run the example. In **Last activity**, choose **Review events**, type `withheld` and look for device 1, selection 5. In the [plan](../examples/route-limits/inventory.json), that is the RED table after the automatically inserted summaries. The summary exceeded its BGP ceiling. Verify the count and the stored summary using **Route limits** in the original report. Collection order across devices can vary.

Use **Save HTML** to keep the displayed state, including a paused or unfinished view. Select a new file in an existing private local directory. The export includes the recent history and the current positions even if a filter is applied. It cannot replace an existing file. The launcher keeps this activity in memory until the next collection or exit.

From a checkout, the following commands run three local examples. Use a new directory. RelayMap writes the activity reports separately from the underlying snapshot folders.

```powershell
New-Item -ItemType Directory -Path runs/activity
uv run --locked relaymap --activity --activity-report runs/activity/limits.html route-limits demo --out runs/activity/limit-data
uv run --locked relaymap --activity-report runs/activity/center.html catalyst demo --out runs/activity/center-data
uv run --locked relaymap --activity-report runs/activity/refresh.html lab --refresh --site-limits --out runs/activity/refresh-data
Invoke-Item -LiteralPath .\runs\activity\limits.html
```

Expect exit code 2 from the first two collections and 3 from the paired example. Each includes a deliberate gap or review finding. For the portable build, replace `uv run --locked relaymap` with `.\RelayMap-CLI.exe` in the extracted directory.

| Report | What to check |
| --- | --- |
| Route limits | Eleven accepted results and five skipped selections. There are four withheld full routes. The absent routing instance also blocks its summary. |
| Cisco APIC | The [synthetic export](apic.md) creates one file receipt. Five nodes are visible, but three endpoints lack path observations. No session is opened. |
| Catalyst Center | Ten clean request receipts. The [verified controller report](catalyst-center.md) has four review findings. Successful receipt does not resolve topology conflicts. |
| Selective refresh | Choose **Run 2** and search for `retained`. Four earlier devices had no new session. The two refreshed devices supplied 19 accepted tables. |

## Read the stages

Use **Current positions** for the latest state of each position and **Active now** for work in progress. Enter a number to find an effective inventory row, starting with 1. An API collection has a single controller position and ordered request numbers. In the browser, use **Latest positions** to inspect the latest run. **Event history** supports filtering across runs. The chart follows update order. Distances on that chart carry no duration information. Use the event times to inspect elapsed time.

- An eligible position can wait for a [session slot](session-limits.md). A conditional device waits for [discovery evidence](discovery.md). Neither is a confirmed connection.
- A pending command or controller request identifies the next operation the collector is attempting. It provides no proof of delivery. An interrupted exchange may be uncertain. A local send cannot establish remote processing.
- **Processing response** means material is available. A parse failure can leave a stored response. **Withheld** means a prerequisite blocked the selection before the request or file read.
- Final records include completed device journals with gaps, positions without eligible evidence and earlier transactions copied into the current snapshot. Interrupted and unstarted positions lack a final record. Previous transactions are excluded from the counts of current steps. A profile decision can change the number of planned selections.
- The controller counts are receipts for individual requests or an export. A failed receipt can have no stored reply. Review overall coverage and the interpreted records separately.
- **Snapshot sealed** means the snapshot seal was written. Use [verification and recovery](recovery.md) for saved evidence. An interrupted activity report cannot resume a collection.

## CLI and privacy

Place `--activity` before a collection subcommand for a stream of lines starting with `activity ` followed by a RelayMap JSON object on standard error. Normal JSON results stay on standard output. Standard error may also contain prompts or diagnostics. Never publish the entire terminal log. For a standalone local page, use `--activity-report FILE.html` before a direct import or collection, controller collection, or one of the examples above. The activity file is separate from the output directory. Keep the SHA-256 printed after writing in a trusted place. If export fails after collection, inspect the snapshot separately.

The display retains up to 2,048 recent updates and the last state of every position in the latest run. The page counts omitted updates. A slow stream consumer may receive an omission notice. The stream is best effort and a sudden process termination can prevent export. The collector writes its own [durable records](collection.md) independently.

Operation names are drawn from reviewed dataset keys and controller selections. Named argument values, addresses, device names, account labels, URLs, raw bytes and credentials are omitted. Activity still discloses platform mix, operation choices, ordering, relative time and failures. Treat it as operational data.

All activity fields are RelayMap diagnostics. The [IP Fabric snapshot guide](https://docs.ipfabric.io/latest/IP_Fabric_GUI/discovery_snapshot/) describes device connection logs. Its [log retrieval example](https://docs.ipfabric.io/main/IP_Fabric_API/retrieving_device_log_file/) establishes a retrieval mechanism. A compatible event grammar for those logs has not been verified. RelayMap does not parse them here.
