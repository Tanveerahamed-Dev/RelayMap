# Two switches and two parallel links

These responses are synthetic. The [inventory](inventory.json) uses documentation addresses. The first IOS switch is the seed. Its two LLDP observations identify a listed Nexus switch. Each device has eight selected datasets.

- IOS VLANs 10 and 20 are active. VLAN 1002 reports `act/unsup`.
- Nexus VLANs 10 and 20 are active. VLAN 30 does not appear in the list.
- The simulated Nexus tree reports forwarding on Ethernet1/1 for VLAN 10 and Ethernet1/2 for VLAN 20. The other port is blocked for each VLAN.

Run `relaymap switching-demo --per-vlan --out runs/per-vlan`. Four of six scoped queries are eligible. The full run reads 14 responses and returns 31 records, with two deliberate skips. The [operator guide](../../../docs/vlan-queries.md) explains the receipts and the public evidence for the selected layouts.
