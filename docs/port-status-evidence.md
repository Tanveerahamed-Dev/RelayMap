# Read one printed port status row

Use **port-status-evidence** with one authorized, verified saved direct IOS or
NX-OS snapshot and a literal local port label. This checks the original raw
reply against all admitted parsed rows, including fixed columns. It does not
make a device connection, decide physical port state or identify a peer.

~~~powershell
relaymap import examples/demo/inventory.json examples/demo/responses --out "runs/Port fields"
$sha = (Get-FileHash -Algorithm SHA256 "runs/Port fields/snapshot.json").Hash.ToLowerInvariant()
relaymap port-status-evidence "runs/Port fields" floor-02 Gi1/0/2 --expected $sha
relaymap port-status-evidence "runs/Port fields" floor-02 Gi1/0/1 --expected $sha
relaymap port-status-evidence "runs/Port fields" core-01 Eth1/1 --expected $sha
~~~

The fictional import has 19 accepted replies out of 20 and exits **2**.
A gap in another table does not suppress an exact saved port status
question. **Gi1/0/2** printed **connected** with VLAN field **20** on
physical line 3. **Gi1/0/1** printed **notconnect** with VLAN field **1**
on line 2. **Eth1/1** printed VLAN field **trunk** on line 4. The output
includes the native ordinal, physical line, capture time and original raw
SHA-256. Free text in the Name column is checked but is not included.
These statuses describe saved fields, not current network state.

- **0** means the supported printed row is bound, even for a disconnected or
  disabled status.
- **2** means an unavailable, earlier, differently spelled, ambiguous or
  outside-layout observation. No match does not establish that a port is absent.
- **1** means the evidence pin or input is invalid.

Use the spelling from the saved **status** display. This reader does not
translate Ethernet1/1 into Eth1/1. An unrelated shifted or unknown row in
the same display can withhold the selected row. **trunk** here is only a field,
not evidence of the recorded allowed VLAN list. For that separate question
see [switchport evidence](switchport-evidence.md).

The fixed fields follow the explicitly supported examples in [Cisco Catalyst
Checking Port Status and Connectivity](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/16-11/configuration_guide/int_hw/b_1611_int_and_hw_9300_cg/b_1611_int_and_hw_9300_cg_chapter_01110.html)
and [Cisco Nexus 7000 interface status CLI](https://developer.cisco.com/docs/nx-api-cli-reference-for-the-cisco-nexus-7000-series-platform/interface-commands/).
A related API display need not be the same capture. No abbreviations are
expanded, and no other saved layout or hardware support is implied.
