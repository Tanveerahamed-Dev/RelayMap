# Read one saved switchport VLAN field

**switchport-evidence** reads one exact interface and one VLAN from a
previously saved Nexus or IOS snapshot. Use the exact literal **Name** field.
The review reconciles the raw supported sections to the original saved native
rows. It does not add a command or start a session.

~~~powershell
relaymap import examples/lab/switchport-endpoint.json examples/lab/switchport-endpoint --out "runs/Switchport evidence"
$pin = (Get-FileHash -Algorithm SHA256 "runs/Switchport evidence/snapshot.json").Hash.ToLowerInvariant()
relaymap switchport-evidence "runs/Switchport evidence" nexus-local Ethernet1/17 381 --expected $pin
relaymap switchport-evidence "runs/Switchport evidence" nexus-local Ethernet1/17 382 --expected $pin
relaymap switchport-evidence "runs/Switchport evidence" nexus-local Ethernet1/17 381 --expected $pin --endpoint 198.51.100.82 --arp-context default
~~~

The first result **lists** VLAN 381 in the archived allowed VLAN field of the
interface that reports operational trunk mode. The second reads VLAN 382 as
**unlisted** in the same complete supported field. Both readings are scoped
to the saved file, not active forwarding. The second is not a fault finding
until you compare it with a separate approved expectation.

For a saved IOS example, use **switching-demo** then inspect **core-01 /
Gi1/0/1 / VLAN 20**. The archived administrative and operational fields say
trunk on separate lines. No IOS alias is substituted, and the optional
explicit-ARP-context join is Nexus-only. A down or unsupported role can
hold the result.

The optional Nexus endpoint comparison proves only that the same saved device,
run, VLAN and printed ARP context yielded an eligible learned label
**Eth1/17**, and the explicit switchport name is the supported corresponding
two-component spelling **Ethernet1/17**. It does not infer bundle membership,
routed subinterfaces, trunk activity, live STP, physical access attachment,
remote identity, security policy, next hop or service reachability. An
ARP/FDB observation and the interface report remain separate receipts.

An accepted result returns **0** for listed or unlisted; a missing, earlier,
unsupported, truncated or contradictory input returns **2**; malformed
queries or a failed exact pin return **1**. If the optional endpoint join is
held, the independent switchport receipt can still show its own reading. An
agreeing interface spelling does not resolve a learned VLAN that is absent
from the supported saved switchport field; the combined comparison stays held.
Unknown role, duplicate column or extra private/voice/monitor information
cannot be ignored to announce a result. No guessed list or alias is used.
The original reply is not copied into the output.

See Cisco's [Nexus interface command examples](https://developer.cisco.com/docs/nx-api-cli-reference-for-the-cisco-nexus-7000-series-platform/interface-commands/)
for the narrow saved switchport fields and same-row Eth/Ethernet display
examples. The supported layout is smaller than the vendor command surface.
