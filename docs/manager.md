# Cisco SD-WAN Manager

Open **SD-WAN Manager** in the Windows launcher. Start with **Simulated export**. The [four-device example](../examples/manager/README.md) includes a missing reverse observation and two different views of one transport. Choose **Manager tables** to inspect the BFD matrix.

The Manager adapter has its own input contract. The [direct Cisco Viptela profile](vedge.md) reads text over SSH or from files. The two sources can be opened together for review. A shared address alone cannot identify the same device across them.

## Work offline

```powershell
uv run --locked relaymap manager demo --out runs/manager
uv run --locked relaymap manager evidence runs/manager --table bfd_sessions
uv run --locked relaymap manager import-export examples/manager/export.json --out runs/manager-copy
uv run --locked relaymap manager plan examples/manager/scope.json
Invoke-Item -LiteralPath .\runs\manager\report.html
```

The example produces 37 records across four devices. Two exported groups are empty. The demo, export import and overall evidence review deliberately return exit code 2. A table filter restricts the displayed rows while preserving the review counts. An invalid input path, scope or verification failure returns 1. Code 0 for collection means the selected tables were accepted. A subsequent evidence review can still return 2 for differences or missing corroboration.

### DevNet export

Use **Import DevNet export** or the local `manager import-export` command to open a single file in the shape of the [pinned Cisco DevNet example](https://github.com/CiscoDevNet/network-sketcher-cisco-extension/blob/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/sdwan_converter/Input_data/sample_sdwan_export.json). RelayMap retains one original file and records its digest. It never contacts an address in an export. The [public converter](https://github.com/CiscoDevNet/network-sketcher-cisco-extension/blob/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/sdwan_converter/src/fetch_from_vmanage.py#L287-L358) stores the device list and groups per-device responses by system IP. An empty array can represent a call that failed. RelayMap reports that uncertainty.

Current control records in an export can come from either a cached or a live query. The export does not establish which path supplied them. The adapter keeps history in its own table. The public example has no populated LLDP or CDP groups. RelayMap does not project either neighbor layout or VPN name metadata. Do not infer physical connections from this data.

### Saved Manager responses

Choose **Saved Manager responses** and provide a scope file and a directory. The [plan](../examples/manager/scope.json) uses documentation addresses. Each response file is the original JSON document. The collector reads the `data` array. When `header.fields` is present, field names must agree with the declared properties. Ambiguous property aliases, duplicate keys and unknown top-level envelope members are rejected. See the [DevNet model reader](https://github.com/CiscoDevNet/sastre/blob/7171bb7c8d570281ea33288487bc0023246cd4c0/cisco_sdwan/base/models_base.py#L234-L295).

```powershell
uv run --locked relaymap manager plan manager-scope.json
uv run --locked relaymap manager files manager-scope.json saved-responses --out runs/saved
```

The first file is `devices.json`. Put each approved system's table files under its exact IPv4 address, such as `192.0.2.11/interfaces.json`. The plan prints every conditional path and corresponding filename. No file is opened for an unconfirmed target. The single-file export is a separate format.

## Review an HTTPS plan

**Use an authorized read-only account and a private destination.** The first GET requests the Manager inventory. The saved response can contain all visible systems, including entries outside the follow-up selection. A raw response may contain fields outside the projection. Protect the scope, source JSON, snapshot, report and CSV files.

1. Choose **Build Manager plan**. Enter one literal Manager IP and its HTTPS port. The TLS certificate must be trusted for that IP. The optional CA file is checked again after the plan is reviewed.
2. Enter distinct system IPv4 IDs and select tables. With no additional tables, only the inventory GET is issued. An empty system list with no follow-ups selects all visible inventory for offline review. Live follow-up requests require explicit IDs. Addresses from responses never become login targets.
3. Save a new local JSON file. Choose **Live HTTPS** and then **Review Manager plan**. Check the origin, selected paths, maximum request count, destination and CA digest. No connection occurs during plan creation or review.
4. Use an existing bearer access token for a compatible Manager. [Cisco documents JWT authentication from 20.18.1](https://developer.cisco.com/docs/sdwan/authentication/). Its guide requires the additional XSRF token for POST. This adapter issues bodyless GET requests only. It provides no login, refresh, configuration or logout operation. The token is entered at the hidden prompt and is not a scope field or command-line option.

For CLI collection, use your own reviewed scope. The bundled simulation's reserved Manager address is blocked from live use.

```powershell
$review = uv run --locked relaymap manager plan manager-scope.json | ConvertFrom-Json
$review.conditional
uv run --locked relaymap manager collect manager-scope.json --plan-sha256 $review.plan_sha256 --out runs/managed
```

The optional `--plan-sha256` compares the proposed plan against a digest you retained. Use the digest from the reviewed plan, especially when another process could change the file. The optional `--ca-file` accepts a PEM CA bundle. The default timeout is 20 seconds per exchange. Direct HTTPS uses a single reviewed origin, certificate and IP matching, and no redirects or automatic retries. The transport independently validates the inventory bytes and consumes the allowed request sequence once. Denials, rate limits, credential reflection, timeouts, disconnections and mismatched ownership stop further requests. Check **Receipts** for the reported outcome. A refused payload has no retained JSON and cannot establish its own failure cause on replay.

## Network bindings and field evidence

All five network operations use GET. The selected device query argument is the exact operator-approved `deviceId` value, confirmed against the inventory's `system-ip` and `deviceId`. A duplicate system IP or UUID, inconsistent identity or contradictory response ownership fails validation. A device must be reported reachable to receive a follow-up. BFD additionally requires the observed device type `vedge`. This is a literal gate on the reported type. It does not identify the operating system of a router.

| Table in RelayMap | Path before the device query | Selected fields | Source |
| --- | --- | ---: | --- |
| `devices` | `/dataservice/device` | 15 | [Cisco inventory example](https://developer.cisco.com/docs/sdwan/basic-management-examples/) |
| `interfaces` | `/dataservice/device/interface` | 16 | [Cisco converter](https://github.com/CiscoDevNet/network-sketcher-cisco-extension/blob/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/sdwan_converter/src/fetch_from_vmanage.py#L287-L299) |
| `wan_interfaces` | `/dataservice/device/control/waninterface` | 13 | [Cisco converter](https://github.com/CiscoDevNet/network-sketcher-cisco-extension/blob/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/sdwan_converter/src/fetch_from_vmanage.py#L295-L299) |
| `bfd_sessions` | `/dataservice/device/bfd/sessions` | 15 | [Cisco converter](https://github.com/CiscoDevNet/network-sketcher-cisco-extension/blob/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/sdwan_converter/src/fetch_from_vmanage.py#L317-L327) |
| `control_connections` | `/dataservice/device/control/synced/connections` | 15 | [Cisco converter](https://github.com/CiscoDevNet/network-sketcher-cisco-extension/blob/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/sdwan_converter/src/fetch_from_vmanage.py#L329-L344) |
| `control_connections_history` | Export only | 18 | [Cisco converter](https://github.com/CiscoDevNet/network-sketcher-cisco-extension/blob/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/sdwan_converter/src/fetch_from_vmanage.py#L346-L355) |

The [operational monitoring reference](https://developer.cisco.com/docs/sdwan/20-15/device-realtime-monitoring/) documents the per-device GET shapes. Its history example uses a different path from the pinned exporter. RelayMap does not issue either history request. The release of the target hardware, the available API revision and the token's privileges still determine actual behavior. No live Manager was used for qualification.

The [contract](../relaymap/manager_contract.py) lists exact native field names. `relaymap fields cisco_sdwan_manager bfd_sessions` displays one list. All 92 table-specific bindings have values in the pinned public export. A missing optional value stays absent. A missing required field or mismatch with response metadata withholds the table. The [Cisco client model](https://github.com/CiscoDevNet/sastre/blob/7171bb7c8d570281ea33288487bc0023246cd4c0/cisco_sdwan/base/models_vmanage.py#L290-L294) and [base reader](https://github.com/CiscoDevNet/sastre/blob/7171bb7c8d570281ea33288487bc0023246cd4c0/cisco_sdwan/base/models_base.py#L210-L335) distinguish attribute names from raw properties. Local analysis fields, UI labels and filenames are specific to RelayMap.

## Interpret the matrix

Each matrix cell counts directional BFD records from a row system to a column system. A reciprocal pair requires exactly one reverse observation with exchanged system IPs and colors and the same protocol. A second check compares both IP and port endpoints in reverse. A pair can be reciprocal while the endpoints differ. A mismatch alone cannot establish NAT, service failure or the physical path. A single direction cannot establish that the other device is down.

An associated transport must have the same local system and color. A WAN interface can have both IPv4 and IPv6 rows in VPN 0. Other multiple matches remain ambiguous. Site and peer type differences are retained for review. The history table never supplies a current connection. Select **Inspect** to open the original row, reverse observation and related transport. Click a receipt to verify `responses/N.json` locally. A changed file cannot match the recorded SHA-256.

The matrix covers up to 16 represented systems. The tables remain accessible above that limit. Beyond 15,000 projected rows, the HTML omits detailed correlation tables and offers inventory, receipts and coverage. Use **Technology tables** or `manager evidence` for the full accepted records. Inputs are bounded at 512 selected system IDs, 4,096 inventory rows, 75,000 total projected source rows, 16 MiB per response, 64 MiB per single export and 128 MiB across the run. Unsupported pagination is refused.

## Replay and recovery

The `requests` directory holds a sequence of local receipts, linked to the plan and preceding receipt. An export has one receipt. A Manager response file or HTTPS exchange has its own receipt. Only a complete response with the required structure and owner is retained. Verification rebuilds each decision and checks the original bytes and HTML. The supported interrupted-run workflow is **Recover collection** or `relaymap recover` into a new local folder. It accepts a contiguous prefix of committed receipts. There is no automatic network retry. The remainder stays incomplete. A digest is useful only relative to a copy you trust.

## Reproduce the public-source checks

The [verifier](../tests/verify_manager_sources.py) reads four pinned public files. Put [sample_sdwan_export.json](https://github.com/CiscoDevNet/network-sketcher-cisco-extension/blob/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/sdwan_converter/Input_data/sample_sdwan_export.json), [fetch_from_vmanage.py](https://github.com/CiscoDevNet/network-sketcher-cisco-extension/blob/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/sdwan_converter/src/fetch_from_vmanage.py), [models_vmanage.py](https://github.com/CiscoDevNet/sastre/blob/7171bb7c8d570281ea33288487bc0023246cd4c0/cisco_sdwan/base/models_vmanage.py) and [models_base.py](https://github.com/CiscoDevNet/sastre/blob/7171bb7c8d570281ea33288487bc0023246cd4c0/cisco_sdwan/base/models_base.py) into a single directory with original filenames and line endings. It checks their Git object IDs, parses only the data, matches every field of every projected row, and independently counts BFD pairs. It does not execute downloaded Python code.

```powershell
python -m tests.verify_manager_sources PATH_TO_FOUR_FILES
python -m unittest tests.test_manager_capture tests.test_manager_wire -v
```

The public sample has 424 rows in the six supported tables, 50 reciprocal pairs, 44 mirrored endpoint pairs and 26 review items. Loopback HTTPS tests cover a separately simulated set of 13 approved requests, original identity checks, certificate refusal, changed trust, response ownership and access failures. The public export itself cannot prove a live Manager endpoint or a field's presence on every release.
