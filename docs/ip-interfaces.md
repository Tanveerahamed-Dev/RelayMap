# Cisco IPv4 interface evidence

Choose **IP interface demo → Run example** in Windows. In the report, open **IPv4 interfaces**. Select **gateway · Vlan21** and inspect both source rows. The two simulated displays give different routing instances, IPv4 addresses and protocol states for the same label. Their disagreement needs review even though every selected response parsed.

![A Cisco interface comparison with mismatched addresses, protocol state and VRF on Vlan21](ip-interfaces.png)

## Inspect the other cases

| Selection | What the report establishes |
| --- | --- |
| gateway · Vlan20 | The primary address, protocol state and BLUE VRF agree. The secondary prefix keeps its own mask. The helper addresses and two access list labels are separate observations. |
| gateway · Tunnel5001 | BLUE appears on a tunnel-specific line. The parsed column retains its text. The normalized interface VRF stays unknown. |
| gateway · Tunnel0 | An unnumbered interface refers to a borrowed address. The address is not assigned to that interface in the report. |
| gateway · GigabitEthernet0/0/0 | The display reports disabled IP processing. There is no address to infer. |
| gateway · Vl22 | A membership row has no matching IP display row. RelayMap never joins abbreviated names by guessing. |
| blue-gw | Two Nexus IP rows report BLUE. The simulation supplies no independent membership table for that device. |

The [input folder](../examples/ip-interfaces/README.md) contains synthetic records. The three selections yield ten native rows covering eight distinct device and interface pairs. One pair agrees, one conflicts and six remain unconfirmed. The six address observations come from the IP displays. Reading the same address twice does not establish that it belongs to the same physical endpoint.

## Review before collection

The following names in the first column are RelayMap selectors. The two new IOS selections are optional. No existing default includes them.

| Local platform and dataset | Exact request | Independent evidence |
| --- | --- | --- |
| `cisco_ios` · `ip_interfaces` | `show ip interface` | [Cisco IOS IP Addressing Services](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipaddr/command/ipaddr-cr-book/ipaddr-r1.html) and [pinned NTC fields and samples](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_interface). The literal occurs in both the [IOS](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE](https://matrix.ipfabric.io/8.2.0/family/200121755) pages. |
| `cisco_ios` · `vrf_interfaces` | `show ip vrf interfaces` | [Cisco’s VRF interface example](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/qos/command/qos-cr-book/qos-s3.html) and [the pinned NTC sample](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_vrf_interfaces). The documented plural form does not match the singular text in the two family pages. |
| `cisco_nxos` · `ip_interfaces` | `show ip interface vrf all` | Existing [Nexus command grammar](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/101x/command-reference/show/b_n9k_show_commands_101x/m_i_showcmds.html) and [pinned all-VRF parser samples](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_ip_interface_vrf_all). The reader reports the scopes actually present in the response. |

The Nexus membership reader is the existing [NX-OS selection](profiles.md#cisco_nxos). An interface comparison uses only an exact name on the same device. If either side contains multiple matching rows, the report withholds that comparison. It never promotes a helper address, access list name or tunnel label to a discovery target.

**File scope remains uncertain.** Three of five [alternate Nexus examples](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_ip_interface) also fit the all-VRF reader. The shorter request is not enabled for Nexus. Preserve independent evidence of the command actually used. A plain text file cannot certify its own origin, effective privileges, capture date or complete VRF coverage.

## Run the offline checks

From a checkout, use the following in PowerShell. Use a new output directory. Replace `uv run --locked relaymap` with `.\RelayMap-CLI.exe` when using the portable Windows package. These are local application commands.

```powershell
uv run --locked relaymap plan examples/ip-interfaces/inventory.json
$sample = uv run --locked relaymap ipv4 demo --out runs/interfaces | ConvertFrom-Json
uv run --locked relaymap ipv4 evidence runs/interfaces --expected $sample.sha256
uv run --locked relaymap inspect runs/interfaces gateway ip_interfaces --offset 2 --limit 1
Invoke-Item -LiteralPath .\runs\interfaces\report.html
```

Collection and inspection return 0 for the example. The evidence command returns 2 for the known conflict and unconfirmed pairs. Inspection uses a zero-based offset. The report links to one-based rows. Open **Source tables** for per-selection status, evidence time and SHA-256. Use [Missing tables](gaps.md) to prepare a new assignment for failed or skipped results.

## Interpret the result

- The NTC parser’s ten lowercased IP interface columns and four membership columns retain their published names. The context next to a parsed row is specific to RelayMap. The context distinguishes a regular VRF label, a tunnel label and an unreported value. It distinguishes an explicit absence of an ACL from an unreported label. The labels cannot establish ACL contents or packet treatment.
- The IOS general interface reader and IP display can share their opening line. In 0.35 the general reader checks the hardware, MTU and encapsulation markers of every section. A previously accepted ambiguous file can now fail replay. Preserve the original folder and review its acquisition record. Repeated physical interface names keep their original separate rows.
- A missing or contradictory address mode, repeated primary values, conflicting layout cells, unknown mappings and unsupported display forms can withhold the entire response. A header alone cannot prove an empty VRF list. A complete final row cannot rule out truncation.
- The special handling for two Cisco reference layouts recognizes only four fixed spans when the corresponding pair is present. Those lines stay in the raw capture. The template view excludes these spans from the parser columns. The local record includes the span’s position within the interface section and SHA-256. Check the original for additional platform notes. A changed span can invalidate the response.
- A changed label type matters even when the text in the native VRF column is unchanged. It affects the comparison and history. Retained or recovered evidence never produces a current agreement. The combined comparison is withheld above 12,000 source rows. Original tables remain available.

## Review short port sections and downstream VRFs

**Port ACLs.** A short Ethernet section may report an inbound ACL without describing any IPv4 address. RelayMap accepts the [single unset marker in the NTC sample](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_interface/cisco_ios_show_ip_interface2.raw#L1-L3) and the ordered inbound and outgoing lines in [Cisco’s port ACL example](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst6500/ios/15-4SY/config_guide/sup6T/15_3_sy_swcg_6T/port_acls.html). These sections require a separately validated numbered interface in the same reply. A port channel requires both ACL lines. Bare headings still withhold the whole input, including the full linked NTC file.

The address mode stays **unreported**. Only an explicit unset ACL marker is labelled absent. A missing direction remains unknown. Do not infer that the port has no address or that a displayed ACL is active. The [offline tests](../tests/test_ios_ip_sections.py) exercise physical and port-channel layouts using simulated data.

**Downstream labels.** [Cisco’s reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipaddr/command/ipaddr-cr-book/ipaddr-r1.html) distinguishes a downstream VRF from the interface VRF. The pinned [two-space](https://github.com/radek-cerny-soukr/netops/blob/2256bfc364efd32a8e99df1ed6422cb18dcf36a0/components/netops-admin/tests/fixtures/ios_ios_access_control/iosv/ro-show-ip-interface-GigabitEthernet0-2__baseline.txt#L25-L27) and [ten-space](https://github.com/radek-cerny-soukr/netops/blob/2256bfc364efd32a8e99df1ed6422cb18dcf36a0/components/netops-admin/tests/fixtures/ios_ios_dhcp/ios-relay-before.txt#L22-L24) examples show an explicitly empty downstream label between a regular VRF and a multicast switching status. RelayMap checks that sequence, keeps the original VRF column and records the position and hash of the empty label. The comparison stays unconfirmed even when the membership table repeats the VRF. A populated downstream value, a competing tunnel label or an incomplete group withholds the display.

These are checks on saved text. They cannot prove the original request, a complete device session or support on a particular platform. If an older snapshot recorded a refusal for one of these layouts, re-parsing it can give a different result. Keep the original snapshot and its reader together. Import the original inputs into a separate folder to compare interpretations.

## Verify the source evidence independently

The [source verifier](../tests/verify_ip_interface_sources.py) accepts local, unmodified copies of the Cisco pages named `ios.html`, `vrf.html` and `nxos.html` in the same order as the table above. It also needs the [pinned NTC Git tree](https://github.com/networktocode/ntc-templates/commit/e60dae39a28d148253e751176bd3ff15e35bfd56). Here `$pages` and `$ntc` are those local directories.

```powershell
uv run --with PyYAML python -m tests.verify_ip_interface_sources $pages $ntc --wire
```

Four Cisco examples returned eight rows over independent loopback SSH sessions. All 104 general IOS rows from seven files remained available. Five full IP files supplied 91 matching rows and a membership file supplied six. Three IP files with insufficient section evidence and one header-only membership file were withheld. The separate Nexus study compares the table adapter and direct TextFSM representations of two missing secondary values. Neither representation is treated as an observed routing preference. No real device or production login was used.
