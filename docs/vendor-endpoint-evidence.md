# Compare local endpoint observations across saved profiles

With **locate --scope-vrf**, RelayMap can compare two exact saved observations
for one selected NX-OS or EOS device: an ARP row in the exact printed context,
and a dynamic unicast FDB row on the same printed VLAN. Each table reconciles
all supported raw lines to its saved native rows. The report shows both
receipt digests and physical line positions.

In one run, use only an explicit selected name, IPv4 address, VLAN and literal
**ARP** context. The FDB shows VLAN and port, not a VRF. The matching values
are local to this device and the two saved displays. An identical IP, MAC
or VLAN on another device does not merge observations or establish shared
broadcast domain, one host identity, port aliases, physical attachment, trunk
state, current service or traffic delivery.

## Replay the fictional example

~~~powershell
relaymap import examples/lab/vendor-endpoints.json examples/lab/vendor-endpoints --out "runs/Local endpoint example"
$sha = (Get-FileHash -Algorithm SHA256 "runs/Local endpoint example/snapshot.json").Hash.ToLowerInvariant()
relaymap locate "runs/Local endpoint example" 198.51.100.82 --scope-device nexus-local --scope-vlan 381 --scope-vrf default --expected $sha
relaymap locate "runs/Local endpoint example" 198.51.100.82 --scope-device eos-local --scope-vlan 381 --scope-vrf Site.Blue --expected $sha
~~~

The two fictional headers have different scope labels. The learned port text
is Eth1/17 on one selected device and Et14/2 on the other. Do not join them.
Using another literal context for either device holds the result.

To keep the questions and receipts together, create a saved evidence review
with **examples/lab/vendor-endpoint-review.json**. The request asks both
profile-specific questions and one deliberately incorrect context. Expect
two recorded questions and one that needs review. The new kind is
**vendor_endpoint**; it requires **device**, **address**, **vlan** and
**vrf**. Earlier IOS-only requests remain unchanged.

**Optional EOS port-channel evidence.** If your reviewed ARP display also
prints a separate long Port-Channel label, the default result stays held.
Pass **--allow-eos-port-channel-labels** explicitly (or add
**"allow_port_channel_labels": true** to the saved question) to compare only
a same-number **Port-ChannelN** and **PoN** on a unique existing local
candidate. The [Arista ATD detailed example, step 8 on s1-leaf1](https://labguides.testdrive.arista.com/2026.3.0/data_center/l2_l3_evpn_symm_aa/)
shows this one spelling pair. Each literal remains visible. This does not
expand Ethernet aliases, identify physical members or approve a different
VLAN, MAC, context, device or saved origin.

## Interpret the evidence

- **NX-OS**: require one explicit context, its complete printed ARP count,
  and a supported raw FDB layout. Aggregate/unlabelled context, unknown
  count semantics, unresolved rows, unsupported markers or an extra
  port keep the result held. Static/gateway rows cannot qualify a local
  learned candidate. The matching ARP address cannot be selected from
  competing rows merely by discarding a different interface.
- **EOS**: a context-active ARP display can omit its VRF name. RelayMap
  keeps that context unknown. A candidate needs the exact printed label
  and the complete counted unicast FDB table. The supported ARP format
  does not print a row total, so whole-file parsing does not establish
  the completeness of the device's cache. If the ARP row includes a
  separate L2 interface label, the report retains both literal values
  rather than assuming its long label matches the FDB abbreviation.
- **Current** means this saved run, not the active network. Retained,
  recovered or continued data cannot qualify for a current scoped
  candidate. Missing or refused tables are not negative network findings.

Exit **0** means a unique recorded local candidate in this narrow envelope;
**2** means withheld; **1** means invalid query or failed local integrity.
The earlier IOS-only scoped query still uses **--scope-device** and
**--scope-vlan** without **--scope-vrf**. This feature does not change any
profile, collection command, parser normalization or prior sealed snapshot.

Source layout references: [Cisco Nexus 9000 example, p. 60](https://www.cisco.com/c/en/us/support/docs/switches/nexus-9000-series-switches/220269-configure-nexus-evpn-vxlan-multi-site-wi.pdf#page=60),
[NX-OS FDB legend](https://www.cisco.com/en/US/docs/switches/datacenter/nexus6000/sw/command/reference/layer2/7x/n6k-l2_cmds_show.html),
[Arista EOS IPv4 and active VRF scope](https://www.arista.com/en/um-eos/eos-ipv4),
and [Arista EOS MAC table](https://www.arista.com/en/um-eos/eos-data-transfer).
The tested supported subset is smaller than those platforms' CLI grammar.
