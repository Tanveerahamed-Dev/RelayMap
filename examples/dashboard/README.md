# Harbor Dashboard simulation

Use `uv run --locked relaymap meraki demo --network --out runs/harbor` from a source checkout. Alternatively, enable the network evidence option in **Meraki demo**. The built-in organization is excluded from live collection.

These local files use 16 GET response shapes from [Cisco's Dashboard v1.77.0 OpenAPI specification](https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json). Identifiers, names, membership, addressing, enabled states and associations are fictional. The example uses only selected response properties. It sends no API request or payload. [Contract and evidence notes](../../docs/dashboard-network.md) explain the difference between each returned record and its local interpretation.

## What to inspect

- **Network evidence → Static routes** has four records. The same prefix appears on a standalone switch, a stack and the appliance network. The first two also reuse the same route ID. Open request 6 and follow the stack membership source to request 4. A disabled appliance route has no inferred interface.
- **Wireless** has three observations. Harbor Study reports broadcasting enabled while visibility is false. Harbor Events is disabled. An SSID number of zero remains visible.
- **Link aggregation** has two groups and four members with individual configuration and status links. **Spanning tree** shows configured priorities. No observed root is inferred.
- **Coverage** shows successful empty lists on the two member switches. Stack measurements are separate. **API requests** lists all 28 synthetic responses across the five devices.
- The expected result is 33 device-level datasets and six shared datasets with no declared request failures. This simulation cannot establish live reachability or vendor behavior.

The roster and assigned operation IDs are defined in [scope.json](scope.json) and [the synthetic inventory response](responses/DEMO-HARBOR/getOrganizationDevices/1.json). The stack response folders use the verified stack ID. No real tenant identifier, credential or customer capture is needed.
