# Meraki network and stack evidence

[RelayMap's Dashboard collector](meraki.md) supports nine additional read-only operations. The original seven-operation example remains available. Newly created scopes start with just assigned devices. Operators explicitly select each additional GET. No request body is sent.

## Try the offline workflow

In **Meraki demo**, enable **Explore routing, wireless and stack evidence**. Open **Network evidence** in the report, choose **Static routes**, then select request 6. This record belongs to the stack. Request 5 contains the interface evidence. Request 4 identifies the switches that permitted the stack request. The [Harbor exercise](../examples/dashboard/README.md) describes the other observations.

```powershell
uv run --locked relaymap meraki demo --network --out runs/harbor
uv run --locked relaymap meraki evidence runs/harbor --table network_coverage
uv run --locked relaymap meraki evidence runs/harbor --table static_routes
uv run --locked relaymap meraki evidence runs/harbor --table wireless
Invoke-Item -LiteralPath .\runs\harbor\report.html
```

![Configured routes from a switch, switch stack and appliance network](dashboard-network.png)

## Source contracts

The table links directly to the GET definitions in Cisco's pinned Dashboard 1.77.0 specification. RelayMap requests the required path parameters only. It leaves optional interface query parameters unset. The count includes nested properties and counts a shared field separately for each operation. All results retain native names inside their selected records. CLI presentation fields, associations and request ordinals are local to RelayMap.

| Cisco operation | Eligible scope | Declared read permission | Bindings |
| --- | --- | --- | ---: |
| [getDeviceWirelessStatus](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L27041-L27148) | A uniquely assigned wireless AP | `wireless:telemetry:read` | 11 |
| [getDeviceSwitchRoutingInterfaces](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L22518-L22813) | An assigned switch | `switch:config:read` | 15 |
| [getDeviceSwitchRoutingStaticRoutes](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L24649-L24758) | An assigned switch | `switch:config:read` | 10 |
| [getNetworkSwitchStackRoutingInterfaces](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L92612-L92917) | A verified stack | `switch:config:read` | 15 |
| [getNetworkSwitchStackRoutingStaticRoutes](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L94808-L94927) | A verified stack | `switch:config:read` | 10 |
| [getNetworkApplianceStaticRoutes](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L38306-L38466) | A network containing an appliance | `sdwan:config:read` | 11 |
| [getNetworkApplianceVlans](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L42987-L43350) | A network containing an appliance | `sdwan:config:read` | 8 |
| [getNetworkSwitchLinkAggregations](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L87546-L87623) | A network containing a switch | `switch:config:read` | 4 |
| [getNetworkSwitchStp](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L95650-L95753) | A network containing a switch | `switch:config:read` | 6 |

The [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121779) lists related technology coverage. Its wireless status entry includes a network segment. The [Cisco API index](https://developer.cisco.com/meraki/api-v1/api-index/) and pinned [wireless definition](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L27041-L27148) identify `GET /devices/{serial}/wireless/status`. RelayMap uses that single confirmed path for SSID status. It issues no alternative request. This does not establish the private server's current wire behavior.

## Scope and coverage

- The collector first resolves the operator's selected networks and assigned serials. An ambiguous serial cannot drive a per-device GET. No discovery outside the reviewed organization and network list is performed. Network and stack operations are conditional on the appropriate product type.
- Stack routing requires explicit selection of `getNetworkSwitchStacks`. A stack is eligible only if its ID is unambiguous in the network, the available member lists agree, the members are uniquely assigned switches and no member belongs to another reported stack. Missing, duplicate or contradictory members withhold the follow-up. A stack request is issued once per eligible stack and selected operation.
- Switch and stack operations are independent selections. Selecting both can return related or duplicate configuration from different scopes. The engine never creates a synthetic stack serial, transfers a route to every member, or retries using another endpoint when one fails.
- A reported serial outside the selected device or stack, or an appliance route tagged with another network, stops the remaining collection. The rejected payload is excluded. The scope editor and CLI use the same validator. The [existing transport restrictions](meraki.md) apply.
- A successful response with an empty array is distinct from a missing, withheld or failed request. A selected operation with no confirmed applicable target is shown in **Coverage**. The **API requests** view covers all operations, including the earlier seven.
- Only selected properties survive. Client records, fixed assignments, DHCP options, boot filenames, credentials, contact data and arbitrary extra properties are outside these new projections. SSID names, addresses and other selected observations can still be sensitive. Restrict access to both the original inputs and saved output.

## Read observations

`relaymap meraki evidence RUN --table TABLE` verifies the snapshot before presenting data. An optional `--expected DIGEST` checks an independently retained SHA-256. The following table selectors are **local**, never sent to Cisco.

| Table | Interpretation |
| --- | --- |
| `network_coverage` | Operation, owner, network, receipt or withholding reason. For a stack, the inventory request, source row and verified member serials. |
| `interfaces` | Device or stack L3 interfaces and network appliance VLANs. The same interface ID on two owners remains two records. |
| `static_routes` | Configured routes only. A candidate requires one covering interface subnet within the same network, owner, address family and explicit VRF. All reported VRF identifiers must match exactly. An appliance gateway VLAN further constrains the match. |
| `wireless` | One observation per returned basic service set. A disabled SSID, a hidden SSID and one that is not broadcasting are separate facts. |
| `aggregations` | Member serial and port ID with scoped switch-port references. Missing or ambiguous port evidence is identified separately. |
| `spanning_tree` | Network RSTP configuration and supplied priorities. No current root, role or forwarding decision is inferred. |

![BSSID status rows in the offline wireless example](dashboard-wireless.png)

A static route cannot establish the active routing table, preference against dynamic protocols, adjacency, forwarding or delivery. Disabled appliance routes receive no subnet association. Missing VRFs, contradictory gateway VLANs, self-referential IPs, duplicate identifiers and multiple matches remain explicit. No management next hop is substituted for a missing data-plane next hop.

Evidence links identify a one-based request ordinal, row or object, optional nested item and projection SHA-256. Each new derived table shows up to 10,000 entries. The CLI exposes the total, flags truncation and returns 2 for a truncated result or incomplete controller evidence. The original selected JSON is stored per request. Review **API requests** and the corresponding `responses/N.json` for the original projection. The original body hash requires an independent copy of the input to check it.

## Import and compare

Use the original [file import command](meraki.md#import-and-replay-offline). In a response folder, the supported local paths for these operations use a single JSON page.

- Serial-bound files use `NETWORK/SERIAL/OPERATION/1.json`.
- Stack files use `NETWORK/stacks/STACK_ID/OPERATION/1.json`.
- Network files use `NETWORK/OPERATION/1.json`.

These are RelayMap directories, separate from Cisco request paths. See the [sample tree](../examples/dashboard/responses). Both the exact comparison and **Changes** keep shared rows separate by organization, network, owner and operation. A membership change withholds the affected stack's row comparison. Lost coverage cannot establish removal. Search includes shared records and points back to the matching request. Device checks stay tied to devices.

## Reproduce

The [contract audit](meraki.md#reproduce-the-contract-check) checks all 16 operations. The public specification's examples are independent. The Harbor data is a deliberately coordinated simulation with changed identifiers and addresses.

```powershell
uv run --locked python -m unittest tests.test_meraki_network tests.test_meraki_contract tests.test_meraki_https
uv run --locked python -m tests.verify_dashboard_recovery
uv run --locked --with playwright python tests/check_dashboard_browser.py runs/harbor --chromium PATH_TO_CHROMIUM
```

The wire test serves 28 requests on loopback with an ephemeral certificate. The interruption test covers all 28 request boundaries. No production Dashboard tenant, regional endpoint or physical hardware was tested.
