# Inspect both detailed LLDP port IDs for one saved edge

Use **lldp-port-evidence** to open two exact local and remote port IDs from
the original detailed LLDP replies of one selected direct saved edge.
The command does not collect fresh observations and does not replace the
legacy adjacency view. It does not search for an alternate connection.

~~~powershell
relaymap import examples/demo/inventory.json examples/demo/responses --out "runs/LLDP detail"
$sha = (Get-FileHash -Algorithm SHA256 "runs/LLDP detail/snapshot.json").Hash.ToLowerInvariant()
relaymap lldp-port-evidence "runs/LLDP detail" floor-02 core-01 --expected $sha
~~~

The example is fictional. The import exits **2** because one input outside
this question is held. The exact one-edge question records **Gi1/0/24 ⇄
Eth1/2** from two different saved replies. In the floor-02 reply, the
local ID and actual remote **Port id** are on lines **2** and **4**.
In the core-01 reply, their physical lines are **19** and **18**.
The separate Nexus **Port Description** is not the port ID.

The raw reader checks the whole admitted detailed table and maps its
native rows to the original reply. It withholds repeated, ambiguous,
unknown or incomplete fields. It does not echo descriptions, names or
management addresses from the raw row. A CDP or LLDP summary sighting
cannot replace a missing detailed LLDP port ID in this view. In particular,
a two-hop selection is held instead of crediting only its first edge.
In a saved review use question kind **lldp_pair** with exact
**source** and **target** device names. The included
**examples/lab/lldp-pair-review.json** produces one recorded pair and one
held two-hop selection on this fictional snapshot.

Exit **0** means that the two selected detailed observations are recorded.
Exit **2** means the exact pair needs review. Exit **1** means a malformed
request or failed local integrity check.

See [Cisco’s LLDP Port ID and Port Description definitions](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/lyr2-fwd/cdp-lldp-mac-udld/cdp-lldp-mac-udld-configuration-guide/c-configure-lldp.html)
and [Nexus 9000 LLDP detail display](https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/lldp-commands/).
The supported syntax is narrower than the vendor command. Neither this view
nor a reciprocal report makes a wiring, device-authentication, current
link, forwarding or reachability claim.
