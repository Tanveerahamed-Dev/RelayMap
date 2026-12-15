# Replay a saved IP Fabric export

Use **IP Fabric archives** in the Windows application or `relaymap archive` in a terminal. This local reader can compare two downloaded TAR files without a connection to an appliance or device. It does not run any program from an export.

[Try the example](#try-the-example) · [Review your files](#review-your-files) · [Read the results](#read-the-results) · [Inspect a table](#inspect-a-table) · [Restore or collect again](#restore-or-collect-again) · [Source boundaries](#source-boundaries)

## Try the example

Choose **IP Fabric archives → Offline archive example → Run example**. The four devices, addresses and responses are simulations based on the [packaged campus](../examples/demo/README.md). The [example generator](../relaymap/archive_demo.py) writes a minimal test layout. Never import those files into a real appliance.

![Simulated comparison with three shared devices, one later device and a withheld response](archive-example.png)

1. Switch between **Earlier** and **Later**. There are two shared links and a third link involving the device observed only later. The same paired devices stay in place.
2. Select **Withheld**. The later port request on **floor-01** has no usable text. A blank reply cannot confirm whether any ports exist.
3. Under **Changes**, choose **Multiple attempts**. The later VLAN request on **floor-02** occurred twice. Both entries are available. RelayMap never decides between them using file order.
4. Open **Devices → floor-01 → View matched requests** and search for **arp**. Two IPv4 and MAC pairs agree with the processed record. A matching pair alone does not establish interface or VRF identity.
5. In the later inventory, **floor-03** lacks an ARP request. That is a gap in the inventory comparison. It cannot appear as an observed event.

From a source checkout with [uv](https://docs.astral.sh/uv/), use a new destination. In an unpacked Windows build replace `uv run --locked relaymap` with `.\RelayMap-CLI.exe`.

```powershell
uv run --locked relaymap archive demo --out runs/lab
Invoke-Item -LiteralPath .\runs\lab\comparison\report.html
```

The example intentionally returns 2. The later snapshot contains 20 matched events and 19 parses. Only 17 of 20 inventory positions can be restored. One table has two accepted occurrences, one is blank and one is absent. Use the `restore` folder with **Response files** for the 17 unique observations. The separate `plan` folder contains the other three positions. Never run the simulated job against a real network.

## Review your files

Keep the original exports in a private, local folder outside any public checkout. The [vendor's snapshot guide](https://github.com/ipfabric/docs/blob/bdd2ae42c40d105a6ca1e128dd46de6142673ee2/docs/IP_Fabric_GUI/discovery_snapshot.md#L218-L242) describes downloading an existing snapshot. Retain its SHA-256 through a trusted channel. A new hash by itself does not identify the publisher.

In Windows, use **Review one export** or **Compare two exports**. Order matters. The **Current TAR** is the later input. Keep **Include device labels** off for numbered aliases. Turn it on only for a private review that needs recorded hostnames, IP addresses and interface labels. The archive digest and derived hashes still make masked reports sensitive.

The following examples use RelayMap commands. Replace the example paths with your own. Both review modes use a fresh output folder.

```powershell
uv run --locked relaymap archive review later.tar --out runs/single
uv run --locked relaymap archive review later.tar --before earlier.tar --out runs/pair
Invoke-Item -LiteralPath .\runs\pair\report.html
```

To check the original digests before analysis, supply `--source-sha256` and, for a pair, `--before-sha256`. Use `--identify` to enable the optional local labels. Reports and CSV files are unencrypted. The normal report excludes raw responses, user names, credentials and unknown request text. A selected table export or a restored response can contain operational data. Keep these outputs private.

Run **Verify a saved review** to reconstruct every generated file. Use the original pair in the same order and the report receipt digest you retained at creation. Here `$receipt` is the separately saved SHA-256 of `archive-receipt.json`, not a digest read back from an untrusted folder.

```powershell
$receipt = Read-Host 'Retained review SHA-256'
uv run --locked relaymap archive verify runs/pair later.tar --before earlier.tar --expected $receipt
```

For a single input omit `--before` throughout. A different export, changed file, extra file or incompatible report version stops verification. Use the same release to reconstruct an old review. Build a new review in a new destination when updating readers.

## Read the results

| View | What to check |
| --- | --- |
| Overview | The numerator counts accepted response events. The denominator below it counts matched events. **Reader coverage** also shows all considered events, including those without a reader. No claim about unlogged work follows from either count. |
| Devices | Each record has a one-based device number in this input, task status, record member number, optional linked log, processed tables and a count of repeated attempts. A number can identify a different device in another input. |
| Requests | Each matched event has a line or span, request fingerprint, frame decision, status and row count. Filter by reader or choose **Verified zero**, **Explicit absence**, **Archive recovery** or **Corrected projection**. The report masks saved-table registry requests, peer addresses and private routing scopes. End times are relative to command start when both saved times are plausible. |
| Topology | Both device records must report opposite ends of the exact port pair using a common CDP or LLDP protocol. Remote IP ownership must be unique among included login and interface observations. Select a node or edge for the supporting record positions. The graph has a display limit of 180 devices and 700 links. The table and CSV retain all accepted links. |
| Changes | The comparison pairs unique recorded identifiers with the same hardware value, vendor/family identity and connection type. A missing task reference, incompatible source or conflict withholds the corresponding comparisons. A linked record from an unsupported CLI family can still contribute verified processed link evidence. |
| Coverage | **Results by reader** separates populated replies, printed zeros, explicit absence and holds. Select a count to inspect its original positions. The unbound breakdown distinguishes delivery, framing, session activity and display markers. Public references are ordered by remaining nonempty replies, then devices and attempts. |

**Exact** matches the complete stored request against a fixed choice for its profile. **Recorded form**, **Saved abbreviation** and **Saved variant** require separately reviewed, complete spellings. **Named VRF** requires an exact grammar, a private name and independent evidence of scope. **BGP advertisement** requires [earlier peer evidence](recorded-advertised.md). **Offline only** uses the [saved-table registry](../relaymap/archive_cisco.py). None of the stored text is passed to a live session.

**Archive recovery** records the earlier refusal and the evidence that made the display readable. **Corrected projection** means the original selection produced rows but a comparison to the same display found missing or misassigned cells. Both row digests are available for [VRF corrections](recorded-vrf-detail.md). Neither class can become a restored response file. [See the rules and limitations](archive-outcomes.md).

**Published only** matches the entire request to a row of the [8.2.0 public family matrix](family-coverage.md). **Filtered base** matches the exact prefix and a known suffix. No reader was selected for either category. The remaining unbound attempts are counted without their request text. A spelling match alone does not establish support in the exported release.

Use **Readers CSV** for one record per input, family and dataset. Each position counts once, including retries. The four exclusive outcomes are `populated`, `empty` (printed numerical zero), `absent` (explicit statement) and `withheld`. Their sum equals `matched`. The first three sum to accepted replies. Recovery and correction counts describe subsets of accepted replies.

**Requests CSV** gives the log locations, prior events, separate absence and zero indicators, recovery reasons, original row digests for corrections and source fingerprints. **Devices CSV** includes the linked CEF, LDP and MPLS event numbers where all three qualify. **Coverage CSV** lists public spelling and filter relationships without copying any reply text.

**Earlier only** and **Later only** describe observations in the supplied files. A newly readable response can result from a different collection scope or a parser change. A change in parsed row contents can also come from a timer. Multiple attempts are never promoted to one result. A port pair is compared only when both endpoints are paired. Dashed lines involve endpoints outside that comparison.

The saved-table comparison uses distinct keys on one device. It checks IPv4 and MAC for ARP, VLAN ID and MAC for MAC tables, ID and name for VLANs, and IPv4 network and mask for routes. These keys do not establish full row, port, VRF, path or forwarding equivalence. Missing, invalid and empty lists remain separate. Unusable keys are counted. If either saved list has skipped rows, the comparison can report shared keys but suppresses one-sided counts. A single command can cover less than the device's processed table.

For interpretation of specific displays see [Cisco IP interfaces](ip-interfaces.md), [OSPF details](ios-ospf.md), [gateway-only displays](ios-gateway.md), [Arista inventory](catalog.md) and [neighbor and route eligibility](discovery.md).

You can bookmark a specific matched event or device. Use **Open this event in a new tab** or **Open this device in a new tab** in the evidence panel. A link contains the report role, position and input digest. The report opens that position only when they agree. A bookmark cannot verify the report itself. Keep local paths and digests private.

## Inspect a table

Open a parsed request to see the exact numbers for this input. In Windows choose **Export one parsed table** and enter the role, device number and event number shown in the report. The following terminal example uses the synthetic campus. It should produce two ARP rows. Never use these example numbers to select a different network's data.

```powershell
$lab = 'runs/lab'
$demoPin = (Get-Content "$lab/comparison/archive.sha256" -Raw).Trim()
uv run --locked relaymap archive table "$lab/comparison" "$lab/later.tar" --before "$lab/earlier.tar" --expected $demoPin --role current --device 2 --event 5 --out runs/arp
```

Inspect `table.json`. Where applicable, the table includes separate address-role annotations and a crosswalk for up to 100 distinct keys with up to eight one-based positions per side. The row lists themselves are complete for the accepted parser result. Append `--verify-output` to check an existing export against the same input, event, role and receipt. An API-only, unmatched, failed or ambiguous event cannot manufacture a table.

## Restore or collect again

Prepare a separate **RelayMap inventory** with the exact devices and datasets you approve. For an existing scoped inventory use its saved scope document. Never derive authority from a logged command or device address. In Windows select **Restore accepted responses** or **Plan missing requests**, supply the original files, choose the review folder, enter its retained digest if needed and select the inventory when prompted.

| Operation | What is eligible |
| --- | --- |
| `restore` | A single standard-reader response for a fixed, exact inventory request and a uniquely linked structured session. Archive-only recoveries, corrections and saved-only readers are excluded. The files contain the bytes submitted to the reader after terminal framing. Keep the original archive for the raw record. |
| `plan` | An already selected inventory operation with no request, a different saved spelling, multiple occurrences or a withheld result. The resulting site job uses the current reviewed catalog. The reader cannot execute that job. |
| Neither | Unknown or ambiguous device ownership, conflicting inventory names, untrusted sessions, API records, legacy logs, unconfirmed platforms, auto branches, conditional devices or special scoped requests. |

Both modes require a unique address match to an existing explicit seed and the same fixed device profile. A saved hostname that identifies a different inventory owner blocks selection even if that owner was filtered out. Different aliases are possible. **Matching IP and profile alone do not prove hardware identity.** Verify the actual site, device, transport, port, credentials and scope before any live use. The selected jobs keep operator settings, existing version or count prerequisites and explicit session limits. A non-seed does not become a seed. Review conditional work separately through [discovery](discovery.md).

The demo already prepared both jobs. To regenerate them in different destinations, use these offline commands.

```powershell
uv run --locked relaymap archive restore "$lab/comparison" "$lab/later.tar" --before "$lab/earlier.tar" --expected $demoPin --inventory "$lab/campus.json" --out runs/restored
uv run --locked relaymap archive plan "$lab/comparison" "$lab/later.tar" --before "$lab/earlier.tar" --expected $demoPin --inventory "$lab/campus.json" --out runs/plan
```

Read `assignment.json` for every inventory position. If the selection is empty there is no executable job. For a nonempty selection, compare the job SHA-256 with a trusted copy. Supply `--assignment-sha256` with the same parameters to verify the folder instead of creating a new one. Use `--limits` and `--workers` to specify [session limits](session-limits.md). For the simulated restore, import and verify the 17 selected tables in the ordinary collector.

```powershell
$job = (Get-Content runs/restored/assignment.json -Raw | ConvertFrom-Json).job_sha256
uv run --locked relaymap import runs/restored/archive.site.json runs/restored/responses --job-sha256 $job --out runs/native
uv run --locked relaymap replay runs/native
```

Keep both the archive review and the assignment with the restored snapshot. A standalone files snapshot proves replay of those files. It does not authenticate the original device or the archive. For fresh work, use the separate [site job workflow](sites.md) with an independent job digest, fresh trust material and an authorized read-only account. A plan is never an automatic retry, authorization to expand a network or proof a previously failed command will succeed.

### Exit codes

- **0** for successful verification, accepted table export, a nonempty assignment or a single review without flagged gaps.
- **2** for a valid comparison, a review requiring attention, an empty selection or the deliberately incomplete example.
- **1** for input, integrity, output or other local validation errors. Use a fresh output path if a previous operation stopped before writing its receipt.

## Source boundaries

The [8.2 logging guide](https://github.com/ipfabric/docs/blob/bdd2ae42c40d105a6ca1e128dd46de6142673ee2/docs/System_Administration/Command_Line_Interface/Logging.md#L48-L66) distinguishes structured session events, UI text and internal diagnostics. The [device JSON example](https://github.com/ipfabric/docs/blob/bdd2ae42c40d105a6ca1e128dd46de6142673ee2/docs/IP_Fabric_API/retrieving_device_json_file.md#L10-L55) illustrates a software family and an associated log file. The [8.2 release notes](https://github.com/ipfabric/docs/blob/bdd2ae42c40d105a6ca1e128dd46de6142673ee2/docs/releases/release_notes_low-level/8.x/8.2.md#L127-L134) record changes to CLI redaction. Treat the saved material as log evidence. Its fidelity to live wire bytes remains unknown.

The following file shapes were observed in specific saved exports. They are **not a published stable vendor schema**. RelayMap does not call an IP Fabric API to process them.

- The reader expects an ordinary TAR containing `data.tgz`, `meta/vCollect.json` and `meta/vTask.json`. It reads regular files in memory. A single collection binds its own task list. A device record must agree with the linked task, collection, log path, address, login state and status. Stored absolute paths are never opened. The exact archive-relative suffix locates the log.
- The structured layouts tested identify releases 7.0.11 and 7.1.0. The archive-supplied version is displayed when recognized. A CLI session must agree with its task, protocol and device address. Duplicate command identifiers, conflicting ownership or ambiguous JSON prevent that log from qualifying. Only recorded, complete matching echoes and prompt boundaries reach a reader. A non-null command error is not parsed. Unknown messages, user-interface text and diagnostic records are never substitutes.
- A separate version-unreported layout used text logs with terminal bell markers. Only supported Cisco forms between matching adjacent markers are candidates. An unclosed final response stays withheld. No reliable delivery status can be recovered from those markers. A marker count may include terminal setup and other activity.
- The [public parser source index](command-sources.md) provides the fixed requests, field names and sample evidence. A family name or a matching spelling alone does not imply that a parser has a complete result. Compare actual layouts and preserve rejected evidence. The [offline tests](../tests/test_archives.py) and [assignment tests](../tests/test_archive_jobs.py) use locally generated data. No appliance package or customer export is needed.

The [container reader](../relaymap/archive_reader.py) caps the outer file at 128 MiB, expanded inner TAR at 256 MiB, each TAR at 32,768 members, device records at 4,096 and tasks at 65,536. It allows at most 32 MiB per expanded log, 512 MiB of considered logs, 1,000,000 lines and 250,000 command events. A line or candidate response is capped at 4 MiB. A limit, malformed member, missing file or unsupported layout can stop analysis. Large production archives and other versions are unqualified. Do not remove evidence or rewrite an input to get around a refusal.
