# Compare exact saved VLAN fields on one reciprocal chain

**vlan-chain-evidence** chooses the existing selected reciprocal discovery
chain between two literal saved device names. It does not search for another
path to avoid an unresolved edge. Each side must keep its original neighbor
witness and have a current raw-reconciled switchport field for the requested
VLAN. The narrow positive result means that the selected saved fields agree
within this model, not that the VLAN forwards over the real network.

~~~powershell
relaymap switching-demo --out "runs/Switching evidence"
$sha = (Get-FileHash -Algorithm SHA256 "runs/Switching evidence/snapshot.json").Hash.ToLowerInvariant()
relaymap vlan-chain-evidence "runs/Switching evidence" core-01 access-01 20 --expected $sha
relaymap vlan-chain-evidence "runs/Switching evidence" core-01 nexus-01 20 --expected $sha
~~~

The first fictional selection has one reciprocal hop with both VLAN fields
listed and a compatible recorded role. The second has two observed hops.
Both switchports on the second hop list VLAN 20, but their printed native
fields differ: 1 and 20. The grouped answer stays held. This is not an
operational failure finding. Retained, one-sided, no field, unknown role,
unlisted VLAN, mixed unsupported modes or a chain above the reviewed
hop limit also stay held. The tool does not substitute another chain.

Use an explicit **--max-hops** of 1–16 if needed. An exceeded bound never
promotes the first part of the chain. A documented Nexus **EthN/M** spelling
can match an exact **EthernetN/M** saved switchport label on the same device;
the original and the paired label remain separate. IOS uses its exact
literal name. No bundle, chassis, peer-link or breakout alias is guessed.

The output contains current/older origin checks, neighbor receipts,
switchport native row and source line per side, and unresolved reasons.
It does not establish a complete graph, VLAN domain ownership, active
topology, a physical cable, STP, link state, traffic direction or delivery.

Exit **0** indicates that this selected record's fields qualify; **2** is
withheld; **1** is malformed input or local integrity failure. The saved
project also accepts the **vlan_chain** question kind. Use
**examples/lab/vlan-chain-review.json** to review one recorded question and
two intentional held cases against the same fictional snapshot.
