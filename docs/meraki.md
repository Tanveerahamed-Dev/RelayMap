# Cisco Meraki Dashboard collection

RelayMap supports 16 read-only operations from the [Cisco Meraki Dashboard API v1.77.0 contract](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json). The source document is pinned to commit `fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6`. The [original simulation](../examples/controller/README.md) exercises seven. The [network example](dashboard-network.md) adds nine optional operations covering routing, SSID status, link aggregation, VLANs and spanning tree.

**Verification boundary** — The public specification, its example shapes, original simulations, file import and HTTPS loopback exchanges have been checked. No live Dashboard tenant or physical switch has been qualified. A deployment that needs another region or a redirect is unsupported. Switch stacks, addresses and neighbor reports have different scopes. Observations may be historical.

![Two simulated networks with separate device assignments and controller review counts](meraki.png)

## Select the scope

Choose **Dashboard files** or **Live Dashboard**, then **Build scope**. Enter an approved organization ID and 1–20 explicit network IDs. By default, only assigned devices are selected. Save a new private JSON file. The example [scope file](../examples/controller/scope.json) uses RelayMap's own configuration format. It is never posted to Cisco.

- `organizationId` is the organization ID selected by the operator.
- `networkIds` lists the only networks in scope. RelayMap sends a single exact network filter per organization query.
- `operations` contains only the operation IDs below. The assigned-device operation is mandatory. No custom path, query string, credential or command is accepted in the file.

For safety, RelayMap limits IDs used in paths to 127 ASCII letters, digits, underscores or hyphens, with a leading letter or digit. It rejects reserved file names and case-insensitive duplicates. These local limits may exclude valid vendor identifiers. It does not enumerate organizations, search for credentials, follow discovered addresses or open device sessions.

## Review before collection

```powershell
uv run --locked relaymap meraki plan ..\scope.json
```

The plan prints the host, exact organization queries, selected operations, conditional path patterns, declared OAuth scopes and collection limits without a connection. The CLI below begins a live collection. Use it only with authorization for that scope, on a trusted system, and with a read-only credential entered at the hidden prompt. The desktop equivalent is **Live Dashboard** → **Review scope** → **Connect and collect**.

```powershell
uv run --locked relaymap meraki collect ..\scope.json --out ..\private-runs\dashboard
```

RelayMap uses the [global API base URL](https://developer.cisco.com/meraki/api-v1/getting-started/), `https://api.meraki.com/api/v1`, with system certificate and hostname checks. The client accepts a [bearer credential](https://developer.cisco.com/meraki/api-v1/authorization/) in memory using [RFC 6750 §2.1](https://www.rfc-editor.org/rfc/rfc6750#section-2.1) syntax. It neither provisions nor refreshes tokens. The collector cannot verify the account's actual permissions offline. The CLI and desktop never put the token into the plan. Use a private output directory since inventory, names, addresses and tags may be sensitive.

## Wire evidence

These are Cisco operation IDs. The dataset column names the RelayMap view. Click the operation to see its exact GET path, parameters, response properties and permissions. There are no request bodies.

| Cisco operation | RelayMap dataset | When requested |
| --- | --- | --- |
| [getOrganizationDevices](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L183154-L183545) | `assigned` | For each listed network, before any per-device query |
| [getOrganizationDevicesAvailabilities](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L183546-L183769) | `availability` | For networks with uniquely assigned serials |
| [getOrganizationDevicesUplinksAddressesByDevice](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L192419) | `uplinks` | Same restriction, using the full addresses-by-device path |
| [getNetworkSwitchStacks](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L91743) | `stacks` | Network-level evidence when an assigned switch is observed |
| [getDeviceSwitchPorts](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L20424-L20816) | `port_config` | Selected, uniquely assigned switches |
| [getDeviceSwitchPortsStatuses](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L20908-L21324) | `port_status` | Selected, uniquely assigned switches |
| [getDeviceLldpCdp](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L18847-L19045) | `neighbors` | Selected switches, wireless devices and appliances |

See [the nine additional GET definitions](dashboard-network.md#source-contracts) for their required owner, permissions and source references. Only selected operations can run. The platform and model combinations eligible for actual service may be narrower. The initial inventory phase checks duplicate serials across all selected networks before processing unique assignments. An incomplete inventory page chain cannot authorize supplemental requests for that network.

- The [published Python SDK](https://github.com/meraki/dashboard-api-python/blob/6124a23860831f739a9a47bfdac430acc2ad482f/meraki/api/organizations.py#L2646-L2800) supplies the array encoding for `networkIds[]`. RelayMap URL-encodes brackets, sends `perPage=1000` and extracts `startingAfter` only from a validated [server pagination link](https://developer.cisco.com/meraki/api-v1/pagination/). The link must retain the exact origin, path, page size and one original network ID. The URL is rebuilt locally. Invalid, cyclic and incomplete pagination is reported.
- The [IP Fabric 8.2 support matrix](https://matrix.ipfabric.io/8.2.0/family/200121779) identifies technologies. The canonical uplink path comes from Cisco's full operation. No extra timing parameter is added to the neighbor GET because Cisco's pinned operation defines only a serial. Port statuses also use their default interval.
- The collector spaces request starts by at least 250 ms per run. Other clients share the [vendor rate budget](https://developer.cisco.com/meraki/api-v1/rate-limit/). HTTP 429 stops the job and records an integer `Retry-After` in seconds if supplied. Access denial, redirects, TLS failures, off-scope network data and certain transport or size failures also stop further work. There is no automatic retry. Review individual outcomes under **API requests**.
- Local limits are 20 pages per query, 1,024 assigned records, 4,096 requests, 8 MiB per input body, 16 MiB per stored projection and 128 MiB aggregate received response bodies. The final snapshot manifest must fit 128 MiB. Large or exceptionally nested responses may need a smaller selection. A socket timeout of 20 seconds applies. A 30-second exchange timer starts before connecting and is enforced after the initial TLS connection. DNS and OS connection behavior can extend elapsed time.

## Import and replay offline

```powershell
uv run --locked relaymap meraki import ..\scope.json ..\received --out ..\private-runs\imported
uv run --locked relaymap meraki evidence ..\private-runs\imported --table requests
uv run --locked relaymap meraki evidence ..\private-runs\imported --table ports
uv run --locked relaymap meraki evidence ..\private-runs\imported --table stacks
uv run --locked relaymap meraki evidence ..\private-runs\imported --table issues
uv run --locked relaymap replay ..\private-runs\imported
```

Under the input folder, use `NETWORK/OPERATION/1.json` for organization and network operations, and `NETWORK/SERIAL/OPERATION/1.json` for device operations. Keep the operation ID and native response JSON exactly as returned. For paginated inputs, store the original HTTP Link value of page 1 in `1.link` beside it, followed by `2.json` and any subsequent pages. Never include authentication headers. Missing Link metadata cannot be reconstructed from a JSON body. Only supply a single page without a Link file when it is known to be the last page.

The run's `requests/N.json` is a local receipt. `responses/N.json` is a projection of verified, selected fields. Its SHA-256 is separate from the original body digest. The API request digest covers the relative URL including its query. Neither full unselected bodies, raw headers nor page cursors are stored by the live adapter. Original input files remain untouched. Only successful projections have response hashes. Replay verifies the retained projection and the page chain of request digests. Independently verifying an original body digest requires the corresponding original bytes. In the report, **API requests** → a request number → **Check a local JSON file** compares either digest and previews only a matching projection. Keep the snapshot SHA-256 separately to detect wholesale replacement.

A stopped run may have an unsealed prefix of committed request records. Run `relaymap status RUN` for the unverified receipt count, then `relaymap recover RUN --out NEW` after the original writer has stopped. Recovery checks contiguous receipts and projection digests, ignores a single uncommitted tail and writes a separate incomplete snapshot. It makes no requests. Resume from a pagination token is unsupported. To collect again, review the original scope and choose a new directory.

## Interpret evidence conservatively

1. Device identity is scoped by organization, network and serial. Private addresses can overlap. A public uplink address can be shared. Neither a login nor uniqueness is inferred from either address. A serial assigned to multiple records cannot select a device. Product or MAC disagreements prevent accepting the related data.
2. Assigned devices use `networkId`, while availability and uplink records use `network.id`. Availability is reported separately and refreshed at five-minute intervals according to the [published operation](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L183546-L183769). A missing availability record remains unknown. The newer `conversion.status` field describes conversion. It cannot establish online status. [An earlier published document](https://github.com/meraki/openapi/blob/666b3fa9231c31930d6eda59598267024ea92fac/openapi/spec3.json#L159704-L160066) lacked this property. Its absence triggers review here.
3. Switch ports join on the exact string `portId` for the same serial. A missing or duplicate key stays unresolved. Administrative enablement and reported connectivity are displayed separately. Stack IDs and member serials are retained without adding an inferred port prefix.
4. The neighbor response's port map key, individual protocol's `sourcePort` and remote `portId` are distinct. Conflicting source-port values are shown and cannot create a resolved edge. Name and address matching only use assignments in the same network. The [documented limitations](https://docs.ipfabric.io/latest/support/known_issues/Vendors/meraki/) warn that older neighbor reports can persist. Even two matching observations cannot establish a current forwarding path.
5. Per-device comparisons cover selected device rows. The new network and stack operations have [scope-aware comparisons](dashboard-network.md#import-and-compare). Inspect the original stack roster and request history separately. Rules use top-level device fields and the RelayMap profile `meraki_dashboard`. Nested object checks and inferred forwarding are unsupported. The original demo includes [local example conditions](../examples/controller/checks.json).

## Reproduce the contract check

Use the unmodified bytes of [the public specification](https://raw.githubusercontent.com/meraki/openapi/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json) with SHA-256 `527eca6c8e9de5a1c0d99107ef83f69d0187e257b0bbfb9da434f4a4c8c09004`. Keep it outside the checkout.

```powershell
uv run --locked python -m tests.test_meraki_contract ..\meraki-openapi.json
uv run --locked python -m unittest tests.test_meraki_capture tests.test_meraki_contract tests.test_meraki_https tests.test_meraki_desktop
```

The optional contract audit checks 16 GET operations, paths, selected parameter types, declared OAuth scopes, 178 property bindings and the projected public examples. Cisco's examples are independent illustrations. The same serial appears with conflicting product types in different examples. The separate [Harbor simulation](../examples/dashboard/README.md) uses fictional identities and observations.
