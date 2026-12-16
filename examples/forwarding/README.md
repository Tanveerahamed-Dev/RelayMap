# Cisco forwarding example

All inputs are simulated. The [forwarding guide](../../docs/forwarding.md) links to the Cisco command sources and published parser fixtures. The distribution switch has two matching paths, a more specific Drop entry and one marked prefix with a different reported next hop. The two slot observations for that last next hop disagree. The edge router has no printed egress on its static routing rows. The branch input was deliberately shortened.

RelayMap uses documentation addresses only. No device is queried and no forwarding outcome is verified by this example.

Run `relaymap forwarding path-demo --out NEW` for the separate two-device
Nexus fixture in **path/**. It exercises one saved directional RIB/FIB branch,
including distinct native row positions for each table. It uses no devices.
