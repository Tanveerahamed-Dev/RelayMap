# Find an IPv4 or MAC observation

Run `relaymap locate SNAPSHOT QUERY` to search a local snapshot. The CLI verifies the snapshot and replays the captures before searching. It opens no device sessions.

## Try the offline demo

Run these commands from the RelayMap project directory. Choose an unused output directory for the import.

```powershell
py -3.12 -m relaymap import examples/demo/inventory.json examples/demo/responses --out demo-location
py -3.12 -m relaymap locate demo-location 192.0.2.13
py -3.12 -m relaymap locate demo-location 0200.0000.0013
```

The [campus simulation](../examples/demo/README.md) deliberately leaves gaps. The import and both searches return exit code 2. Look for one ARP observation from `core-01` on `Vlan10`. It associates `192.0.2.13` with `02:00:00:00:00:13`. All four devices omitted the MAC table from the plan and the ARP file for `floor-03` is missing. The snapshot cannot tell you which switch port leads to that address.

For a richer search, select `arp` and `mac` in the [device profiles](catalog.md). Select `ports` where supported to see separate port-status observations.

## Read the result

An IPv4 search returns every exact ARP match, then uses the reported MAC addresses to find candidate MAC table rows. A MAC search compares the exact 48 bits in both tables. Dotted groups, colon-separated bytes, hyphen-separated bytes and twelve hexadecimal digits are accepted. Input is case-insensitive.

| RelayMap field | Interpretation |
| --- | --- |
| `snapshot`, `kind`, `query` | Source snapshot ID and normalized search value. The kind is `ipv4` or `mac`. |
| `arp` | Each row retains its IP, MAC, interface and VRF when reported. A null VRF means unknown. |
| `mac` | Each row reports its own device, VLAN or bridge domain, destination labels in `ports`, and available type or flags. The relation is `exact_mac` for a MAC search or `arp_mac_candidate` for an IPv4 search. |
| `port_context` | Optional status rows with an exact device and port-label match. Their VLAN values come from the port table independently. No interface abbreviation expansion is attempted. |
| `coverage_gaps` | Each failed, skipped or unrequested ARP or MAC dataset, plus matching unresolved ARP entries and missing destination labels. Optional port status does not determine coverage. |

Every observation includes `device`, `platform`, `dataset`, `captured`, a one-based parsed `row_number` and the raw response `sha256`. For an import, the capture time records when RelayMap processed the file. Keep the original collection time separately when available.

Duplicate and conflicting rows remain visible. A shared MAC can appear in several VLANs, routing instances or tables on different devices. The search never assigns an ARP row's VRF to a MAC table row. A destination label can denote a logical interface, trunk, CPU or discard action. **No result proves physical attachment, uniqueness or packet forwarding.**

| Status | Exit | Meaning |
| --- | --- | --- |
| `matched` | 0 | At least one observation, with both datasets parsed on each listed device and no reported lookup gaps. One table alone may have the matching row. |
| `partial` | 2 | One or more observations with coverage gaps. |
| `unknown` | 2 | No observations matched and coverage gaps remain. |
| `no_captured_match` | 2 | No matching row in the parsed tables. Other routing instances or omitted lines may contain evidence. |
| Input or verification error | 1 | The query or snapshot could not be used. |

### Earlier observations in a completed continuation

Use `locate SNAPSHOT QUERY --expected SHA256` with the independently
kept snapshot digest to review copied evidence. A participating ARP
or MAC row from an earlier transaction stays visible with its own
`basis`, original digest and copied record reference. An earlier match
returns **Partial** (exit 2), not a new observation. An optional exact
port-status row can carry its own earlier label without changing the
coverage rule. Plain selective-refresh and exact device/VLAN/VRF
review keep their existing behavior.

If only earlier ARP evidence supports an IPv4 lookup's MAC candidate,
`association_basis: earlier_arp_only` describes that association.
A newly assigned MAC row stays an independent observation, not a
new IPv4 association. A literal MAC search does not derive an ARP
association. A separate current-only match stays inspectable and does
not imply complete coverage for the entire run. Current refers to
assignment in the selected saved run, not live state.

## Parser and fixture evidence

The output above is RelayMap's local format. The underlying [NTC 9.1.0 templates](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates) supply the following source fields, lowercased by the parser.

| Platform | ARP | MAC table |
| --- | --- | --- |
| Cisco IOS / IOS XE | `ip_address`, `mac_address`, `interface` | `destination_address`, `destination_port`, `vlan_id`, `type` |
| Cisco NX-OS | Same as IOS | `mac_address`, `ports`, `vlan_id`, `type` |
| Arista EOS | Same as IOS plus `vrf` | `mac_address`, `destination_port`, `vlan_id`, `type` |
| Juniper Junos | Same as IOS | `mac_address`, `logical_interface`, `vlan_id`, `bridge_domain_id`, `mac_flag` |

The optional port table supplies `port`, `status` and `vlan_id`. The [endpoint tests](../tests/test_endpoint.py) adapt these [upstream raw examples](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests). Paths start with `tests/PLATFORM/TEMPLATE/`. The transcripts are shortened with synthetic addresses, repeated rows, adjusted counts, and simulated conflicts. See the [notice](../third_party/ntc-templates/NOTICE) and [Apache 2.0 license](../third_party/ntc-templates/LICENSE).

| Profile | Raw example filenames |
| --- | --- |
| IOS | `cisco_ios_show_ip_arp.raw`, `cisco_ios_show_mac-address-table6.raw`, `cisco_ios_show_mac-address-table9.raw`, `cisco_ios_show_interfaces_status.raw` |
| NX-OS | `cisco_nxos_show_ip_arp.raw`, `cisco_nxos_show_mac_address-table.raw` |
| EOS | `arista_eos_show_ip_arp1.raw`, `arista_eos_show_mac_address-table.raw` |
| Junos | `juniper_junos_show_arp_no-resolve.raw`, `juniper_junos_show_ethernet-switching_table_14.1X53-D47.6.raw` |
