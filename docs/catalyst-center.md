# Collect from Cisco Catalyst Center

Use **Catalyst Center** to import recorded responses or collect from one reviewed HTTPS origin. This collector targets version **2.3.7.9**. RelayMap requests the visible inventory. You can also include interface pages and the controller's physical topology.

**Qualification** — The five operations and 64 selected row fields were checked against a pinned Cisco SDK and its schema tests. The examples here are simulations. There has been no run against a deployed controller. Role permissions, compatibility with other versions, the meaning of missing fields, and the extent to which device and port IDs agree across real deployments remain unverified.

![Two reports for the same simulated local port, with conflicting evidence kept for review](catalyst-center.png)

## Try it without a network

In the Windows launcher choose **Catalyst Center → Simulated controller → Run example**. Open **Catalyst Center** in the report. In **Topology**, focus on `library-02` and open the amber link.

- The controller lists three devices and five interfaces. Four interfaces have owners in the inventory. Open **Interfaces** on the left to see those four, or **Catalyst Center → Interfaces** to see all five.
- Two links have matching device IDs, port IDs, interface owners and labels. In link 3 the device named by the end node differs from the owner of the reported port. Open request 8, row 1 and check the original file against the stored digest.
- **Review** also identifies an unbound topology node, an unbound interface and a discrepancy between a reported interface count and the associated rows.
- Select `lab-port-13`. Its owner has rows in two pages. The response digest refers to one retained file. A **projection** digest covers values, coordinates and source hashes across several pages. Filter the rows to see the relevant request references.

The following are RelayMap commands. In a source checkout use the locked Python environment. In the Windows application folder replace `uv run --locked relaymap` with `.\RelayMap-CLI.exe`.

```powershell
$demo = uv run --locked relaymap catalyst demo --out runs/center | ConvertFrom-Json
uv run --locked relaymap catalyst evidence runs/center --expected $demo.sha256
uv run --locked relaymap catalyst evidence runs/center --request 8 --expected $demo.sha256
uv run --locked relaymap inventory runs/center --table interfaces
uv run --locked relaymap fields cisco_catalyst_center interfaces
Invoke-Item -LiteralPath .\runs\center\report.html
```

The four findings are deliberate. The example and evidence commands return **2**. The fields command returns **0**.

## Use archived files

**Build Catalyst plan** creates a local JSON selection. The `scope.json` keys, input filenames, statuses, digest algorithm and report fields are RelayMap's own format. They are never submitted as a controller payload. See the [worked folder](../examples/catalyst/README.md) for ten input files.

```powershell
$plan = uv run --locked relaymap catalyst plan examples/catalyst/scope.json | ConvertFrom-Json
$plan.groups | Format-List
$plan.topology
$plan.plan_sha256
$files = uv run --locked relaymap catalyst files examples/catalyst/scope.json examples/catalyst --plan-sha256 $plan.plan_sha256 --out runs/center-files | ConvertFrom-Json
uv run --locked relaymap replay runs/center-files --expected $files.sha256
```

| RelayMap selection | Accepted values | Effect |
| --- | --- | --- |
| `controller` | Required literal unicast IPv4 or IPv6 address | Identifies the source even for saved responses. Example documentation ranges are refused for live use. |
| `port` | 1–65,535, default 443 | HTTPS port |
| `page_size` | 1–500, default 100 | Maximum rows per page |
| `max_devices` | 1–4,096, default 500 | Stop if the initial device count exceeds this limit |
| `max_interfaces` | 0–32,768, default 0 | Zero skips interface collection |
| `topology` | Boolean, default false | Include the topology request after all selected page groups pass |

The count checks cannot limit what the controller exposes. The first response can already reveal the total inventory size. The topology operation can include unrelated devices. A zero interface limit leaves topology claims without interface-owner corroboration.

## Review before HTTPS

Use the launcher to choose **Live HTTPS**. Provide the controller plan, optional issuing CA file and a private local output folder. Review the address, selected groups, page bounds, request limit and trust digest. Use an existing token with only the needed read access. No token is required to prepare or inspect a plan.

For the CLI, choose a private directory with the plan you prepared as `scope.json` and use a fresh destination. Save the reviewed digest separately. The following live command is for an authorized origin only. The command asks for a token with echo disabled.

```powershell
$review = uv run --locked relaymap catalyst plan scope.json | ConvertFrom-Json
$review | ConvertTo-Json -Depth 8
```

After checking the plan, run collection with its digest.

```powershell
uv run --locked relaymap catalyst collect scope.json --plan-sha256 $review.plan_sha256 --out center-live
```

The token goes only in Cisco's `X-Auth-Token` header. The [Devices guide](https://developer.cisco.com/docs/catalyst-center/2-3-7-9/devices/) documents that header and the response envelope. The [pinned session implementation](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/catalystcentersdk/restsession.py#L216-L217) provides an independent header check. RelayMap makes bodyless GET requests. It does not acquire credentials, contact returned device addresses, run remote commands, follow redirects, switch authentication types or retry rate limits.

- TLS requires a trusted certificate covering the literal IP. The CLI accepts `--ca-file` for an issuing CA and `--timeout` for 1–180 seconds per request, default 20. These two local transport settings are recorded separately from the selection digest. The desktop checks whether a chosen trust file changed between review and collection.
- The request budget is 512. Each body is limited to 8 MiB, with a 64 MiB total. The snapshot has a separate 128 MiB encoded size bound. A transfer or encoding failure can leave unsealed evidence.
- Successful original responses are sensitive. They can include native fields beyond the displayed projection. The reader rejects recognized credential-bearing keys and exact token reflections, including escaped strings. This check cannot guarantee removal of all private values. Keep the whole output private.

## How a run is checked

For devices and then optional interfaces, the collector obtains a count, requests consecutive pages starting at offset 1, and rechecks the count. The limit on the last page equals the remaining count. See Cisco's [device list](https://developer.cisco.com/docs/catalyst-center/2-3-7-9/get-device-list/) and [all interfaces](https://developer.cisco.com/docs/catalyst-center/2-3-7-9/get-all-interfaces/) documentation. The latter identifies the total-count operation. The similarly named [per-device count](https://developer.cisco.com/docs/catalyst-center/2-3-7-9/get-device-interface-count/) is a different operation outside this plan.

A changed count, duplicate ID, short or oversized page, unexpected envelope, missing file or failed request stops later requests. Only groups with matching counts and complete, distinct rows become device tables. An inventory with zero records cannot establish that no devices exist. Counts and unique IDs cannot exclude all changes during a scan. File timestamps describe local processing.

Cisco's [Topology guide](https://developer.cisco.com/docs/catalyst-center/2-3-7-9/topology/) maps link endpoints to node IDs and describes a single record per connection. RelayMap adds the following **local checks**.

1. Match a topology node to an inventory ID exactly. Withhold the link if available node and management addresses are invalid or conflict. A missing address adds no corroboration.
2. Match each listed port ID to a verified interface, require its owner to agree with the endpoint and require exact port names. Reject contradictory port IPs when both are supplied.
3. Withhold same-device loops and competing, otherwise supported peer assignments on one port. Keep all native link rows and reasons in the report.
4. Use matched controller observations only when a path query explicitly allows one-sided evidence. Two reverse rows from one controller cannot establish reciprocal device reports. Current forwarding and physical delivery remain unknown.

These are conservative joins. No fallback to hostname, serial, label, IP or an alternate UUID is attempted. Delimited serial values stay in the native table. A projected management address is never a login target. [Discovery history](history.md) keeps collector family, controller address, port and device ID together. File and HTTPS runs have different identity boundaries. [Site review](sites.md) can combine named reports without changing those boundaries.

### Replay and recovery

One numbered request receipt records the expected operation, path, input filename, timing, size, outcome, prior digest and response digest. The first receipt binds the entire stored plan. During verification the collector reconstructs the expected GET sequence, checks the exact saved files and regenerates all rows and HTML. A matching digest cannot prove authorship. Pin the trusted snapshot digest independently.

For an interrupted capture, inspect **Recover collection** or use the RelayMap CLI. An unsealed directory cannot establish successful collection. The recovery destination must be new.

```powershell
uv run --locked relaymap status center-interrupted
uv run --locked relaymap recover center-interrupted --out center-recovered
uv run --locked relaymap catalyst evidence center-recovered
```

Recovery copies a contiguous verified prefix and makes no network requests. An uncommitted next response stays out. An unfinished inventory or interface group remains unavailable. The evidence command can inspect one retained page even when the group could not be completed. Return code 0 denotes clean evidence within scope, 2 denotes a review item, recovery or incomplete data, and 1 denotes invalid input or failed verification.

## Operation and column sources

Cisco SDK revision [d6ac865d9e](https://github.com/cisco-en-programmability/catalystcentersdk/tree/d6ac865d9e7c5cc9a7751a396369cf040f820f7f) supplies the paths, response schemas, tests and static examples below. Each row is a GET. Only the device and interface lists use query parameters, `offset` and `limit`. No example request bodies are assumed.

| Selection | Path | SDK method | Response proof |
| --- | --- | --- | --- |
| Count devices | `/dna/intent/api/v1/network-device/count` | [get_device_count](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/catalystcentersdk/api/v2_3_7_9/devices.py#L8751-L8821) | [test](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/api/v2_3_7_9/test_devices.py#L5358) · [schema](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/models/validators/v2_3_7_9/jsd_bbfe7340fe6752e5bc273a303d165654.py) · [example](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/mock/server/v2_3_7_9.py#L17492) |
| Device page | `/dna/intent/api/v1/network-device` | [get_device_list](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/catalystcentersdk/api/v2_3_7_9/devices.py#L7807-L8007) | [test](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/api/v2_3_7_9/test_devices.py#L4808) · [schema](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/models/validators/v2_3_7_9/jsd_fe602e8165035b5cbc304fada4ee2f26.py) · [example](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/mock/server/v2_3_7_9.py#L17268) |
| Count all interfaces | `/dna/intent/api/v1/interface/count` | [get_device_interface_count](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/catalystcentersdk/api/v2_3_7_9/devices.py#L7060-L7108) | [test](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/api/v2_3_7_9/test_devices.py#L4323) · [schema](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/models/validators/v2_3_7_9/jsd_da44fbc3e415a99aac0bdd291e9a87a.py) · [example](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/mock/server/v2_3_7_9.py#L16672) |
| Interface page | `/dna/intent/api/v1/interface` | [get_all_interfaces](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/catalystcentersdk/api/v2_3_7_9/devices.py#L6985-L7058) | [test](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/api/v2_3_7_9/test_devices.py#L4283) · [schema](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/models/validators/v2_3_7_9/jsd_d3d71136d95562afc211b40004d109.py) · [example](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/mock/server/v2_3_7_9.py#L16604) |
| Physical topology | `/dna/intent/api/v1/topology/physical-topology` | [get_physical_topology](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/catalystcentersdk/api/v2_3_7_9/topology.py#L232-L282) | [test](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/api/v2_3_7_9/test_topology.py#L144) · [schema](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/models/validators/v2_3_7_9/jsd_eb4ab5a978fe8785516c8af42.py) · [example](https://github.com/cisco-en-programmability/catalystcentersdk/blob/d6ac865d9e7c5cc9a7751a396369cf040f820f7f/tests/mock/server/v2_3_7_9.py#L38940) |

The response envelope uses `response` and an optional string `version`. Count responses require nonnegative integers. A topology response contains `nodes` and `links`, with optional `id`. RelayMap requires a nonempty string `id` per projected row. Missing or null optional fields stay unknown. All listed field types in the pinned schema are strings except numeric `devices.lastUpdateTime`. A name in the schema does not guarantee a value will be returned.

| Row group | Selected native fields |
| --- | --- |
| devices | `id`, `instanceUuid`, `hostname`, `managementIpAddress`, `serialNumber`, `macAddress`, `family`, `series`, `type`, `platformId`, `softwareType`, `softwareVersion`, `role`, `interfaceCount`, `reachabilityStatus`, `collectionStatus`, `managementState`, `locationName`, `lastUpdateTime`, `lastUpdated` |
| interfaces | `id`, `deviceId`, `ifIndex`, `instanceUuid`, `portName`, `name`, `adminStatus`, `status`, `macAddress`, `interfaceType`, `ipv4Address`, `ipv4Mask`, `mtu`, `speed`, `duplex`, `portMode`, `vlanId`, `nativeVlanId`, `voiceVlan`, `lastUpdated` |
| nodes | `id`, `ip`, `label`, `family`, `deviceType`, `platformId`, `nodeType`, `deviceSeries`, `softwareVersion`, `role`, `connectedDeviceId` |
| links | `id`, `source`, `target`, `startPortID`, `endPortID`, `startPortName`, `endPortName`, `startPortIpv4Address`, `endPortIpv4Address`, `startPortSpeed`, `endPortSpeed`, `linkStatus`, `tag` |

Run the [source audit](../tests/verify_catalyst_sources.py) against a local checkout containing the pinned Git object. An optional wheel check uses [the published package](https://pypi.org/project/catalystcentersdk/3.2.3.0.4/) with SHA-256 `ea9844164b7044370f7a525106b44c49fc74dbc7a57109fe72bc655d4ae576b2`. The audit reads source as data and never executes SDK code.

```powershell
uv run --locked python -m tests.verify_catalyst_sources ..\catalystcentersdk --wheel ..\catalystcentersdk-3.2.3.0.4-py3-none-any.whl
```

Validation includes [contracts](../tests/test_catalyst_contract.py), [simulated TLS](../tests/test_catalyst_wire.py), [input replay](../tests/test_catalyst_capture.py), [link decisions](../tests/test_catalyst_links.py), [recovery](../tests/test_catalyst_recovery.py), [combined sources](../tests/test_catalyst_interop.py), [Windows controls](../tests/test_catalyst_desktop.py) and [offline browser workflows](../tests/check_catalyst_browser.py). The SDK examples use placeholders. They cannot establish how a particular deployment populates these fields.
