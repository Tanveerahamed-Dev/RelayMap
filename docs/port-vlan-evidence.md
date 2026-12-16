# Read three different saved fields on one local port

A saved **connected** port does not establish a live connection. A VLAN listed
in a saved switchport field does not establish forwarding. Use these local views
to inspect the printed port status, selected VLAN field, and spanning-tree role
and state separately. You must select one exact device, port, VLAN and stored
STP dataset. No combination runs a command or tests delivery.

~~~powershell
relaymap switching-demo --per-vlan --out "runs/Two VLANs"
$sha = (Get-FileHash -Algorithm SHA256 "runs/Two VLANs/snapshot.json").Hash.ToLowerInvariant()
relaymap stp-port-evidence "runs/Two VLANs" leaf-02 Eth1/2 10 --dataset stp.10 --expected $sha
relaymap port-vlan-evidence "runs/Two VLANs" leaf-02 Eth1/2 10 --switchport Ethernet1/2 --dataset stp.10 --expected $sha
relaymap port-vlan-evidence "runs/Two VLANs" leaf-02 Eth1/2 20 --switchport Ethernet1/2 --dataset stp.20 --expected $sha
~~~

In this fictional saved run, **leaf-02 Eth1/2** printed **connected / trunk**.
The exact same-device **Ethernet1/2** switchport field listed both VLANs.
The two distinct saved STP replies show **Altn / BLK** for VLAN 10 and
**Root / FWD** for VLAN 20. Both results are recorded fields, not positive
packet tests. The STP entries are native row 2, physical line 12, in two
different original replies. Their receipts have different raw digests.

A query for **stp.30** on the same port holds the combined answer. It does
not silently use another VLAN, another port, or a general STP table.
A contradiction in a saved root port or an unsupported section can also
withhold the selected evidence. Exact IOS port labels match literally;
Nexus permits only the separately declared, documented **EthN/M** and
**EthernetN/M** spelling for a supported local row. No breakout, bundle,
physical attachment or related device name is inferred.

- **0** means the requested printed STP row, or all three separate selected
  fields in the combined view, have their exact supported receipts.
  A bound **BLK** or unlisted field stays exactly as printed.
- **2** means one or more fields are absent, earlier, ambiguous, unsupported
  or not qualified. The other independent evidence can still be inspected.
- **1** means an invalid selector, crossed VLAN/dataset request, or local
  integrity failure.

For an offline comparison card use the included **port-vlan-review.json**
with the same saved sample above. It produces two recorded questions and
one held question. Its HTML links the raw row numbers and digests without
including original raw bodies.

The admitted shapes are bounded by [Cisco IOSvL2’s classic display](https://developer.cisco.com/docs/modeling-labs/iosvl2/)
and the [Cisco Nexus 3500 spanning-tree CLI example](https://developer.cisco.com/docs/nexus-3500-series-nx-api-cli-reference/latest/spanning-tree-commands/).
A printed **FWD** is not evidence of frame delivery. Unscoped Nexus,
MST, vPC and unsupported recorded layouts are not interpreted by this view.
