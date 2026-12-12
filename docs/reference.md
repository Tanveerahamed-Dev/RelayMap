# Compare with IP Fabric

Use a local Device Inventory Search export and a verified RelayMap run from the same administrative and time scope. Optional device JSON files supply individual ARP observations. RelayMap reads files only. It never creates a collection target, chooses a login or calls an API from these inputs.

## Try it first

In Windows, select **Compare snapshots → IP Fabric comparison example → Run example**. In **Matches**, select **Conflict** and open `floor-01`. The address points to one switch and the serial points to another. Both candidates have drill-down links. Next, choose **Fields** to see a different hostname and an unavailable software version. Under **ARP entries**, inspect the MAC difference on `192.0.2.12`. Follow **Inspect local row** to see the response evidence.

```powershell
uv run --locked relaymap reference demo --out runs/reference
uv run --locked relaymap reference verify runs/reference
Invoke-Item -LiteralPath .\runs\reference\report.html
```

The example combines a fresh import of the [six simulated devices](../examples/lab/README.md) with a [fictional inventory CSV](../examples/lab/reference/devices.csv) and [device JSON excerpt](../examples/lab/reference/core.json). Login addresses and serials corroborate three pairs. Seven of nine compared values agree. One is different and one unknown. The seven ARP comparison rows include two literal agreements, one MAC difference, one interface difference and three one-sided observations. No device connection is attempted.

![Simulated inventory comparison](reference.png)

## Use your own files

Choose **Compare snapshots → IP Fabric export**, select an existing RelayMap snapshot folder, then choose the inventory export. To compare ARP, select one or more device JSON files together. **Clear files** clears the selection. Choose a private destination and click **Create report**. Only the bundled example includes local copies of its source files. Keep the originals for a real comparison.

The RelayMap CLI accepts the same inputs. Use a fresh output directory. The following commands demonstrate the external-file workflow with the simulation files.

```powershell
$run = "runs/reference/run"
$inventory = "examples/lab/reference/devices.csv"
$device = "examples/lab/reference/core.json"
$review = uv run --locked relaymap reference compare $run $inventory --device-json $device --out runs/review | ConvertFrom-Json
$review.summary
uv run --locked relaymap reference verify runs/review $run $inventory --device-json $device --expected $review.receipt_sha256
```

Repeat `--device-json` in the original order for additional files. Use `--inventory-sha256` and `--snapshot-sha256` with independently retained hashes to check provenance against those bytes. Store the printed receipt SHA-256 separately. **Check sources** in the report checks a selected file's bytes locally. Use `reference verify` for full reconstruction. Verification recomputes the local snapshot, inputs, comparison, two CSVs, report, receipt and digest. It never follows paths in a report.

- `comparison.json` contains decisions, selected source fields, row coordinates, source hashes and the comparison summary.
- `comparison.csv` contains one decision for each inventory row. `arp.csv` lists the device file position, source and observed rows, both MACs and interface labels. Potential spreadsheet formulas have a leading apostrophe.
- `report.html` embeds parsed evidence, including sensitive device names, addresses and serials. `receipt.json` records the input and artifact digests. `receipt.sha256` is written last. An adjacent digest alone cannot authenticate the source.
- `compare` and `demo` return 2 when there is uncertainty, a difference or incomplete coverage to review. A valid comparison without those issues returns 0. `verify` returns 0 for successful reconstruction even when there are review items. A failed integrity or input check returns 1.

## Exact input boundary

The [Device Inventory Search examples](https://docs.ipfabric.io/main/integrations/python/CLI_Tools/ipf_device_search/) show an array of objects and a ten-column CSV. RelayMap also accepts CSV with the published field names. The [8.2.0 Python SDK](https://pypi.org/project/ipfabric/8.2.0/) includes `loginIpv6` in the default search columns. The [inventory definitions](https://github.com/ipfabric/docs/blob/07dce7d0f6f30f18a5de46acf31633aaf26549ac/docs/IP_Fabric_GUI/inventory/index.md) distinguish the IP Fabric identifier `sn` from the hardware serial `snHw`. RelayMap never substitutes the former.

| Inventory keys | Use |
| --- | --- |
| `loginIpv4`, `loginIpv6` | Canonical unicast addresses. The search example's **Login IP** is treated as IPv4 only. Separate **Login IPv4** and **Login IPv6** labels follow the inventory guide. |
| `snHw` | Exact hardware serial after trimming surrounding whitespace. Known placeholders do not provide a match. |
| `hostname`, `model`, `version` | Values compared only for corroborated pairs. Hostname comparison ignores case. A short name is never manufactured from a domain suffix. |
| `vendor`, `family` | Context from the software-family matrix below. |
| `platform`, `devType`, `siteName` | Hardware and grouping context. Never used as proof of a device or software family. |

The [published device file](https://github.com/ipfabric/docs/blob/07dce7d0f6f30f18a5de46acf31633aaf26549ac/docs/IP_Fabric_API/retrieving_device_json_file.md#L16-L56) is an incomplete example. The reader checks `ip` and `isLoggedIn`, reads `sn.snHw`, preserves an optional integer `timestamp` as supplied and checks overlapping `versionDetail` values for vendor, family, platform, model and version. Each `arp` record projects only `ip`, `mac` and `intL3Name`. It does not open log files or retain login IDs. A compressed archive, raw command log or arbitrary table envelope is outside these readers.

Input is UTF-8, optionally with a BOM. Limits are 16 MiB per source, 64 MiB combined, 8,192 inventory rows, 128 device files and 100,000 ARP records on each side. Reject duplicate JSON keys, mixed or duplicate CSV heading styles, control characters in projected values and incompatible types. Additional source fields are ignored. Their bytes still contribute to the digest. Keep all files and reports outside version control.

## What the decisions mean

Pairing requires one unique address candidate and one unique serial candidate pointing to the same observed device. Duplicate keys on either side withhold a pairing. A single supporting key is tentative. Missing, contradictory and excluded evidence are distinguished. Earlier transactions, recovery records and controller-managed systems cannot establish a current direct login. For imports, the RelayMap address is the inventory assignment. No live login was proved by reading a file.

Only paired devices contribute to field counts. Unknowns are included in the denominator. A selected profile is context. Agreement with a matrix label cannot prove that the system is running that family.

A device file additionally requires a recorded login, matching address and hardware serial, consistent overlapping inventory fields and two nonempty ARP tables. Repeated IPs remain separate ambiguous rows. Explicit VRF or VPN scope on the local side prevents an unscoped agreement. MAC separators are normalized. Interface names compare literally. Counts cover comparison rows, including one-sided records. A differing label can be an abbreviation, and the two observations may be from different times. No network change, identity continuity or complete product equivalence follows from this comparison.

## Family sources

The links point to IP Fabric 8.2.0 matrix titles. They support the profile context only. See the [command catalog](catalog.md) and [extension list](profiles.md) for selection-specific evidence.

| RelayMap profile | IP Fabric matrix |
| --- | --- |
| `cisco_ios` | [cisco@ios](https://matrix.ipfabric.io/8.2.0/family/200121752) · [cisco@ios-xe](https://matrix.ipfabric.io/8.2.0/family/200121755) |
| `cisco_nxos` | [cisco@nx-os](https://matrix.ipfabric.io/8.2.0/family/200121758) |
| `arista_eos` | [arista@eos](https://matrix.ipfabric.io/8.2.0/family/200121914) |
| `juniper_junos` | [juniper@junos](https://matrix.ipfabric.io/8.2.0/family/200121881) |
| `cisco_xr` | [cisco@ios-xr](https://matrix.ipfabric.io/8.2.0/family/200121761) |
| `cisco_asa` | [cisco@asa](https://matrix.ipfabric.io/8.2.0/family/200121764) |
| `huawei_vrp` | [huawei@vrp](https://matrix.ipfabric.io/8.2.0/family/200121932) |
| `fortinet` | [fortinet@fortigate](https://matrix.ipfabric.io/8.2.0/family/200121857) |
| `paloalto_panos` | [paloalto@pan-os](https://matrix.ipfabric.io/8.2.0/family/200121872) |
| `aruba_aoscx` | [hpe@arubacx](https://matrix.ipfabric.io/8.2.0/family/200121839) |
| `cisco_wlc_ssh` | [cisco@wlc-air](https://matrix.ipfabric.io/8.2.0/family/200121767) |
| `hp_comware` | [hpe@comware](https://matrix.ipfabric.io/8.2.0/family/200121830) |
| `hp_procurve` | [hpe@arubasw](https://matrix.ipfabric.io/8.2.0/family/200121836) |
| `aruba_os` | [hpe@aruba](https://matrix.ipfabric.io/8.2.0/family/200121833) |
| `checkpoint_gaia` | [checkpoint@gaia](https://matrix.ipfabric.io/8.2.0/family/200121890) |
| `extreme_exos` | [extreme@exos](https://matrix.ipfabric.io/8.2.0/family/200121908) |
| `cisco_s300` | [cisco@sg](https://matrix.ipfabric.io/8.2.0/family/200121770) |
| `alcatel_sros` | [nokia@timos](https://matrix.ipfabric.io/8.2.0/family/200122004) |
| `alcatel_aos` | [alcatel@aos](https://matrix.ipfabric.io/8.2.0/family/200121728) |
| `brocade_fastiron` | [brocade@fastiron](https://matrix.ipfabric.io/8.2.0/family/200121746) |
| `cisco_viptela` | [cisco@viptela](https://matrix.ipfabric.io/8.2.0/family/200121782) |
| `mikrotik_routeros` | [mikrotik@routeros](https://matrix.ipfabric.io/8.2.0/family/200121938) |

## Check the sources offline

[The source audit](../tests/verify_ipfabric_reference.py) checks five SHA-256 pins. Place the unmodified `ipfabric-8.2.0-py3-none-any.whl` wheel, the linked inventory definitions as `inventory.md`, and the device page as `retrieving_device_json_file.md` in one folder. Use the linked Git revisions, preserving LF endings. Save the search page's single-row JSON and CSV blocks as `ipf_device_search.json` and `ipf_device_search.csv`, without prompt lines, using two-space JSON indentation, UTF-8 without BOM and one final LF each.

```powershell
uv run --locked python -m tests.verify_ipfabric_reference PATH_TO_LOCAL_SOURCES
uv run --locked python -m tests.verify_catalog_docs
uv run --locked python -m unittest tests.test_reference
```

The audit parses SDK syntax without importing it and checks the CSV and JSON examples against one another. It closes the documented partial object after its first complete ARP item. This evidence does not cover a full native device export. Live or version-specific export compatibility remains unverified.
