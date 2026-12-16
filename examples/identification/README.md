# Profile selection example

This is a synthetic input set for `relaymap identification-demo --out runs/profiles`. It contains documentation IP addresses and no credentials. For the same collection through the generic importer, run `relaymap import examples/identification/inventory.json examples/identification/responses --out runs/profile-files` from the project root.

Each of the nine inventory entries permits the same eight reviewed alternatives. Version is the first and only common request. The applicable list is resolved from the captured version. Check the [conditional plan guide](../../docs/profile-branches.md) and the [inventory](inventory.json) for exact details.

| Device | Expected outcome | Follow-ups |
| --- | --- | ---: |
| core-01 | NX-OS | 3 |
| border-01 | Arista EOS | 2 |
| lab-01 | Junos | 2 |
| floor-01 | IOS / XE | 2 |
| edge-west | Cisco S300 | 2 |
| metro-01 | IOS XR | 1 |
| firewall-01 | Cisco ASA | 1 |
| closet-01 | Brocade FastIron | 1 |
| mixed-01 | Withheld | 0 |

The run should return code 2. Of 23 selected responses, 22 are accepted with 36 parsed rows. The deliberate mixed transcript contains the core version followed by the border version. On this fixture the NX-OS parser can succeed even though a second vendor heading appears on line 11. The decision check prevents the follow-up list from running.

The first five inputs reuse selected records from the [change lab](../lab/README.md) and [wireless campus](../wireless/README.md). The remaining single-profile samples are shortened adaptations of [NTC Templates 9.1.0 fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests) for Cisco XR version and interfaces, ASA version and ARP, and Brocade FastIron version and ARP. Profiles and output layouts are observed. Addresses, switch names, serials and selected values have been changed for simulation. See the [license](../../third_party/ntc-templates/LICENSE) and [notice](../../third_party/ntc-templates/NOTICE). No live compatibility is implied.

The `edge-west` version display is the same fictional display used in the wireless campus simulation. It follows the pinned NTC Templates Cisco S300 layout (`cisco_s300_show_version.textfsm`). RelayMap authors supplied the software, boot and hardware versions, dates and times to exercise the parser. Those values do not describe a Cisco release.
