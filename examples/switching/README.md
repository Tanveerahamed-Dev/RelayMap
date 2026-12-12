# Five simulated switches

Run `relaymap switching-demo --out runs/switching` in a fresh directory. Open the report and choose **VLAN paths**. The [local input plan](inventory.json) and response files use documentation addresses and invented device identities. They illustrate selected fields in reviewed public formats. No device is contacted.

| Look at | Expected observation |
| --- | --- |
| VLAN 10 from core-01 to access-01 | The direct port is blocked. Both links through relay-01 have matching VLAN and spanning-tree observations. |
| VLAN 20, same endpoints | The direct link is supported. The trunk toward relay-01 on access-01 excludes VLAN 20. |
| relay-01 to nexus-01 | The two trunk records give different native VLAN IDs. No per-port NX-OS STP state is bound. |
| access-01 to closet-01 | The S300 record lists VLAN 10 as tagged. Its forwarding state remains unknown. |
| Coverage | 27 responses, 66 rows, 10 neighbor observations and five physical endpoint pairs. |

The first seed activates two listed devices. Those observations activate the last two. Select a link to inspect the exact saved records and their SHA-256 digests. The [guide](../../docs/switching.md) explains the command sources, proof conditions and limitations.
