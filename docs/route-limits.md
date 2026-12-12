# Check route counts before reading a full table

Route limits are optional. A limit applies to one selected IPv4 route table on one device. RelayMap reads the summary first. It reads the full table only when every selected count is usable and within its ceiling. A number equal to the ceiling qualifies. A zero limit is different from leaving the field blank.

![Six routing decisions across three simulated routers. The RED summary reports 80,001 BGP entries above a configured ceiling of 40,000.](route-limits.png)

## Try the decisions offline

Choose **Route limits demo** and select **Run example**. Open **Route limits** in the report. Select a table to inspect its counters, units and exact requests. **Open evidence** shows whether the summary was available, whether the full request was made and the digests for any stored responses.

From a checkout the same [simulation](../examples/route-limits/README.md) works without a network connection.

```powershell
$demo = uv run --locked relaymap route-limits demo --out runs/limits | ConvertFrom-Json
uv run --locked relaymap route-limits evidence runs/limits --expected $demo.sha256
uv run --locked relaymap inspect runs/limits edge-01 route_summary.RED
uv run --locked relaymap inspect runs/limits edge-01 routes.RED
Invoke-Item -LiteralPath .\runs\limits\report.html
```

The example contains 16 planned datasets. Eleven are accepted, leaving five gaps. Four full route requests are withheld and one VRF summary is skipped. The demo and evidence commands return 2 for this deliberate outcome.

| Device and table | Observed evidence | Result |
| --- | --- | --- |
| edge-01, BLUE | Two BGP units and two total units. Both limits are two. | Read |
| edge-01, RED | 80,001 BGP units. Limit 40,000. | Withhold full table |
| edge-01, AMBER | No matching VRF in the inventory | Skip both requests |
| spine-01, unqualified | Eight paths. No BGP count is shown. | Withhold because a BGP limit was requested |
| spine-01, BLUE | One path. Total limit one. | Read |
| transit-01, unqualified | Fifteen routes and one backup. Total limit twelve. | Withhold full table |

Both devices with a later interface request still produce that table. The example is fictional. The counts are for decision testing and make no prediction about response bytes or elapsed time.

## Build your plan

In **Build inventory**, select an explicit profile and the desired datasets. Use **Route VRFs** to select exact named instances. Open **Route limits** and select a table. Enter a maximum total, maximum BGP value or both. Review each table separately. **Clear selected** removes both values for the highlighted table. Save the inventory as a new file.

The following is a RelayMap-local selection using an example address. All field names in the selection are application inputs. It supplies no vendor CLI text or API body.

```json
{
  "devices": [
    {
      "name": "edge-01",
      "host": "192.0.2.1",
      "platform": "cisco_ios",
      "datasets": [
        "vrfs",
        "routes.BLUE",
        "routes.RED",
        "routes.AMBER"
      ],
      "route_limits": {
        "routes.BLUE": {
          "total": 2,
          "bgp": 2
        },
        "routes.RED": {
          "bgp": 40000
        },
        "routes.AMBER": {
          "total": 2000
        }
      }
    }
  ]
}
```

- The `route_limits` map uses the exact selected route keys. `total` and `bgp` must be integers from zero through 9,007,199,254,740,991. The same JSON object is supported in a quoted CSV `route_limits` cell. Keys are case sensitive.
- The plan inserts `route_summary` for a limited ordinary table and `route_summary.NAME` for a limited named table. A preselected summary must precede its full request. An existing unguarded IOS summary remains available without a limit. These conditional requests do not expand the default command list.
- The [named VRF check](routing-scopes.md) must authorize the exact VRF before either the summary or the full request. Both the collector and the sessions check prerequisites. A missing or damaged summary cannot release a guarded route. The same policy applies before opening individual response files.
- Limits require an explicit supported profile. An automatic identification branch or indexed toolkit archive cannot enable them. A [collection filter](collection-scope.md) removing a protected summary also removes the full table. Removing the table removes the associated summary.
- Review the compiled plan before supplying credentials. A changed policy is flagged in comparisons. A newly withheld table is lost coverage. It cannot establish a route removal. Recovery and selective refresh identify earlier transactions.

To inspect the example plan and replay its input files locally, use these commands.

```powershell
uv run --locked relaymap plan examples/route-limits/inventory.json
$files = uv run --locked relaymap import examples/route-limits/inventory.json examples/route-limits/responses --out runs/limit-files | ConvertFrom-Json
uv run --locked relaymap replay runs/limit-files --expected $files.sha256
```

## Supported summary contracts

The two readings are **workload estimates**. Their units depend on the platform. Both are checked against the selected limits when present. A missing BGP counter is unknown. The absence of a BGP line only withholds the request if a BGP limit is set. Contradictory totals or an unverified scope block every guarded read.

| Profile | Summary form | Evidence and local interpretation |
| --- | --- | --- |
| IOS and IOS XE (`cisco_ios`) | `show ip route summary` or `show ip route vrf NAME summary` | [Cisco definition](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_routing.py#L2437-L2444) and [Cisco reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_pi/command/Cisco_IOS_IP_Routing_Protocol-Independent_Command_Reference.pdf#page=241). Add the networks and subnets counters. The total must reconcile with the protocol and internal lines. BGP uses its own rows. |
| NX-OS (`cisco_nxos`) | `show ip route summary` or `show ip route summary vrf NAME` | [Cisco definition](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/nxos/show_routing.py#L358-L367) and [text examples](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/nxos/tests/ShowIpRouteSummary/cli/equal). Use best plus backup path counts. The total is checked against the path total. If prefix lengths are printed, their counts must also agree with the route total. |
| IOS XR (`cisco_xr`) | `show route summary` | [Cisco definition](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxr/show_routing.py#L1865-L1874) and [field reference](https://www.cisco.com/c/en/us/td/docs/routers/xr12000/software/xr12k_r4-0/routing/command/reference/rr40xr12kbook_chapter6.pdf#page=82). Use routes plus backups. Require a single unqualified response, reconciled counters and zero displayed deletions. Named XR limits are unsupported. |

`NAME` denotes only the exact identifier in the approved inventory. The [full route spellings and scope checks](routing-scopes.md) are separate from these summary operations. On supported NX-OS devices the existing [NX-API ASCII adapter](vendor-api.md) can carry the same selected requests. No new endpoint or HTTP body format was introduced.

IP Fabric describes a [BGP threshold](https://docs.ipfabric.io/latest/IP_Fabric_Settings/Discovery_and_Snapshots/Discovery_Settings/discovery/limit_download_of_bgp_routes/) that can leave other route protocols available. RelayMap stops the affected **whole table**. It does not construct alternative protocol filters, issue community queries or try another command. It can continue other independently selected datasets.

These checks cannot guarantee a small transfer. Multiple paths, concurrent network changes and platform differences can change the result after the summary. Keep separate [response deadlines](ssh-responses.md), [session limits](session-limits.md) and [size limits](large-tables.md). Physical device behavior and exact release coverage remain unverified.

## Field sources and test coverage

[NTC Templates 9.1.0](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_route_summary.textfsm) supplies the IOS fields. The [paired IOS inputs](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_route_summary) include one response without a verified table label. That file can be inspected but cannot authorize a guarded read.

RelayMap's separate small readers retain the field names and nesting in the published [NX-OS expected output](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/nxos/tests/ShowIpRouteSummary/cli/equal/golden_output_2_expected.py) and [XR expected output](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxr/tests/ShowRouteSummary/cli/equal/golden_outpu_1_expected.py). Those inputs have different units and shapes. A numeric total on one platform is not interchangeable with a counter from another.

The [reproducible audit](../tests/verify_limit_sources.py) reads the pinned Cisco and NTC Git objects, checks five command forms and compares counts with reference outputs. The [Cisco source tree](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f) includes repeated IOS and IOS XE inputs. Eight of eleven fixture positions supported a decision. The three held inputs include the following cases.

- An [older IOS layout](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/tests/ShowIpRouteSummary/cli/equal/golden_output_3_output.txt) was not accepted by the selected template.
- An [IOS XE transcript](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpRouteSummary/cli/equal/golden_output_3_output.txt) names a VRF in the command echo but reports the default table.
- A [multi-scope NX-OS transcript](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/nxos/tests/ShowIpRouteSummary/cli/equal/golden_output_1_output.txt) cannot represent a single selected table. On a separate section check, three individual sections reconciled. The remaining one reports 20 paths while its best-path figures add up to 1,026. It remains ineligible.

The second NX-OS example has a named heading without an argument sidecar. The audit verifies its layout, not the originating wire exchange. The Cisco XR input supports only the unqualified display used here.

With both referenced revisions available locally and PyYAML installed in the test environment, reproduce the source check and run the application tests.

```powershell
python -m tests.verify_limit_sources PATH_TO_GENIE_CLONE PATH_TO_NTC_CLONE
uv run --locked python -m unittest tests.test_route_limits tests.test_route_limits_desktop tests.test_route_limits_wire
```

The [file and replay tests](../tests/test_route_limits.py), [launcher tests](../tests/test_route_limits_desktop.py), [loopback SSH and TLS tests](../tests/test_route_limits_wire.py) and [browser checks](../tests/check_route_limits_browser.py) cover separate parts of that behavior. An accepted summary establishes evidence for one planned operation. It cannot certify a command on a real device.
