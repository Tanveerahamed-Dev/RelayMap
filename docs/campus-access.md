# Compare Cisco AP and switch observations

Choose **Cisco access demo** in the Windows launcher. Open **Cisco access** in the report and choose **AP-Studio**. Select **Review 7 source rows** to inspect the controller summary, AP neighbor record, switch name, port status, disabled-port entry, DHCP binding and learned address.

![The simulated AP-Studio is reported on a port that is both connected and listed as disabled.](campus-access.png)

## What the example shows

| AP | Result | Evidence |
| --- | --- | --- |
| AP-Lobby | Aligned | Six positive rows agree on identity, address, VLAN 20 and the same port. The switch also returned a disabled-port table. |
| AP-Studio | Conflict | Its controller and switch records agree on the port. The port is both reported connected and on the disabled list. |
| AP-Annex | Conflict | The reported Nexus port is on the disabled list and also connected. No Nexus snooping binding is assumed. |
| AP-Courtyard | Review | The neighbor IP is present in the inventory. The conditional device never had qualifying discovery evidence and received no session. |
| AP-Lab | Review | A controller summary is present with no matching AP neighbor row. |

Ten of twelve selections have usable responses. All five new access selections returned data. Five comparison rows lack supporting context. The **Review** count includes any source row with a finding, plus unavailable primary selections. Multiple rows can refer to a single conflict. A connection reported at one point in time cannot establish current forwarding or prove the cause of a conflicting status.

## Reproduce offline

The [inventory](../examples/campus-access/inventory.json) uses documentation addresses. Run these commands from a checkout with fresh output directories.

```powershell
$run = uv run --locked relaymap access demo --out runs/access | ConvertFrom-Json
uv run --locked relaymap access evidence runs/access --table aps --expected $run.sha256
uv run --locked relaymap access evidence runs/access --table disabled --expected $run.sha256
uv run --locked relaymap inspect runs/access floor-01 snooping
uv run --locked relaymap sources build --plan examples/campus-access/inventory.json --out runs/access-sources
Invoke-Item -LiteralPath .\runs\access\report.html
```

The demonstration and both evidence queries return code 2 because review is required. The full evidence query also accepts `neighbors`, `bindings` and `coverage`. For the portable Windows app replace `uv run --locked relaymap` with `.\RelayMap-CLI.exe`. See the [activity](activity.md) and [source](command-sources.md) guides for command and delivery evidence.

## Choose the platform and operations

All five selections are optional. Default inventory behavior stays the same. The strings below are literal requests. The dataset keys on the left are RelayMap choices. Select the AP pair only for a compatible Catalyst 9800 controller in the IOS XE profile. AireOS uses its [own tables](../examples/wireless/README.md). Platform identification alone cannot establish an installed feature.

| Profile and selection | Literal command | Command evidence | Field and sample evidence |
| --- | --- | --- | --- |
| `cisco_ios` · `ap_summary` | `show ap summary` | [Catalyst 9800 reference](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/command-reference/b_wireless_cr/show-commands.html) and [IOS XE matrix](https://matrix.ipfabric.io/8.2.0/family/200121755) | [Two AP summary displays](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ap_summary) |
| `cisco_ios` · `ap_cdp` | `show ap cdp neighbors` | [IOS XE matrix](https://matrix.ipfabric.io/8.2.0/family/200121755) and [Cisco collected display](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/command-reference/b_wireless_cr/show-commands.html) | [AP-reported neighbors](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ap_cdp_neighbors) |
| `cisco_ios` · `snooping` | `show ip dhcp snooping binding` | [Catalyst 9000 DHCP snooping](https://www.cisco.com/c/en/us/support/docs/ip/dynamic-host-configuration-protocol-dhcp-dhcpv6/217055-operate-and-troubleshoot-dhcp-snooping.html) | [DHCP bindings](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_dhcp_snooping_binding) |
| `cisco_ios` · `disabled_ports` | `show interfaces status err-disabled` | [Catalyst 9600 IOS XE 17.15](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9600/software/release/17-15/command_reference/b_1715_9600_cr/interface_and_hardware_commands.html) | [Catalyst ports](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_interfaces_status_err-disabled) |
| `cisco_nxos` · `disabled_ports` | `show interface status err-disabled` | [Nexus 9000 NX-OS 7.x](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/7-x/interfaces/configuration/guide/b_Cisco_Nexus_9000_Series_NX-OS_Interfaces_Configuration_Guide_7x/configuring_basic_interface_parameters.html) | [Nexus ports](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_interface_status_err-disabled) |

Cisco documents different disabled-port spellings on the two families. The Catalyst spelling has no identical entry in the corresponding 8.2.0 family pages. There is no fallback to the Nexus form. The other four choices have an exact CLI match on at least one associated page. This establishes spelling alone.

On a Catalyst access switch, include the existing `version`, `ports` and `mac` selections along with `snooping` and `disabled_ports` for the fullest comparison. Never assume the server-side `dhcp_bindings` table substitutes for a snooping binding. On Nexus, the new disabled-port evidence can be compared with port status. There is no snooping selection for Nexus in this release.

## How an agreement is evaluated

1. Require a unique AP name within the same controller, one usable IP address and one usable Ethernet MAC. The AP neighbor must report that same AP name and address. Repeated identities remain review items. Radio MACs do not participate.
2. Match the reported neighbor IP to a listed switch. Compare the reported name against observed switch names ignoring case, preserving DNS suffixes. An inventory label does not supply an observed hostname.
3. Require a matching switch-local snooping binding with the same MAC and IP and a positive reported lease value. Require one dynamic MAC entry with the same VLAN and port. The status row must show a connected port and that VLAN. Port spellings use the narrowly scoped [interface normalization](../relaymap/switching.py). A trunk without an explicit matching VLAN stays unresolved.
4. Keep a disabled-port listing visible even if another row reports the port connected. Missing status or an unavailable disabled-port table withholds agreement. The check never concludes that other ports are healthy.
5. Earlier refresh or continuation evidence and recovered observations remain visible. They do not qualify for a current agreement. No listed AP, neighbor, binding or disabled port can independently activate a new collection target.

The HTML view bounds this comparison to 15,000 input rows and the CLI to 120,000. The count includes supporting switch tables. Above the limit, coverage is shown and cross-table conclusions are withheld. Each ambiguous lookup can link up to four candidate rows. Inspect the underlying technology table for additional records.

## Parsing and limits

The [reader](../relaymap/access_tables.py) verifies the column sequence, prints no raw data on a parser error, and compares every emitted record with the corresponding display line. The AP and DHCP counts must reconcile. A header without rows, a zero-count AP neighbor line without a table or an unfamiliar layout stays unavailable. The disabled-port format does not have a verified total. A clean cut at a complete row may be undetectable.

Cisco’s shorter AP summary supplies exactly five keys shared with the more detailed displays. No missing address or slot is inferred. Account banners in the compact response stay out of the parsed rows. Original raw files may contain user names, network details and other sensitive information. Keep all real snapshots private.

The [source checker](../tests/verify_access_sources.py) verifies selected Cisco guide examples. Save the four linked Cisco HTML documents as `9800.html`, `dhcp.html`, `err.html` and `nx.html` respectively in a separate local directory. It checks the four example rows, the command spelled out in the Nexus document and a refused zero-count section. Changes in published text require review.

```powershell
uv run --locked python -m tests.verify_access_sources ..\cisco-guides
```

[Collection tests](../tests/test_access_wire.py) use loopback SSH and HTTPS only. Real controller hardware, account permissions, software releases, collection timing and physical attachment remain unverified.
