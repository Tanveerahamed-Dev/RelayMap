# Inspect three VLAN lists in a saved IOS trunk display

Use **ios-trunk-evidence** with one existing local display from the
documented Catalyst IOS/IOS XE **show interfaces trunk** layout. Supply
one exact printed port label, one VLAN and the independently retained
SHA-256 of that file. This command never sends the CLI command to a
device. It reads the four saved sections for that literal port only
after checking the whole admitted display.

1. Read the summary: printed mode, encapsulation, status and native VLAN.
2. Check the selected VLAN in **Vlans allowed on trunk**.
3. Check it in **Vlans allowed and active in management domain**.
4. Check it in **Vlans in spanning tree forwarding state and not pruned**.
   The last heading expresses both of those qualifications together. A
   VLAN not listed does not establish which of them explains the omission.

Try four values on the fictional **Po12** label.

~~~powershell
$p = "examples/lab/ios-trunk-display.txt"
$pin = (Get-FileHash -Algorithm SHA256 $p).Hash.ToLowerInvariant()
relaymap ios-trunk-evidence $p Po12 10 --expected $pin
relaymap ios-trunk-evidence $p Po12 20 --expected $pin
relaymap ios-trunk-evidence $p Po12 40 --expected $pin
relaymap ios-trunk-evidence $p Po12 50 --expected $pin
~~~

| VLAN | Allowed, line 6 | Allowed and active, line 10 | STP forwarding and not pruned, line 14 |
|---|---|---|---|
| 10 | Listed | Listed | Listed |
| 20 | Listed | Listed | Unlisted |
| 40 | Listed | Unlisted | Unlisted |
| 50 | Unlisted | Unlisted | Unlisted |

Po12 is a printed bundle label. This is not evidence of a member, a
connected far end or a functioning physical link. Native VLAN 1 does not
imply that other VLANs are absent or that frames reached a device. The
source pin proves agreement with the exact selected bytes, not who
captured them or the completeness of a real network collection.

Exit **0** means the exact matched layout and selected fields were read.
A value can be unlisted even on exit 0. Exit **2** means an absent
port, unsupported display, conflicting section or missing physical
framing makes the result unqualified. Exit **1** means invalid
selection, digest failure or a refused local file. A clipped response
is not treated as an empty list. Alternate or wrapped layouts are not
silently repaired or counted as omitted VLANs.

The supported four-section basis is illustrated in the
[Catalyst 9300 diagnostic example](https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-switch/221717-troubleshoot-dhcp-on-catalyst-9000-switc.html).
The [Cisco Campus VSS design guide](https://www.cisco.com/c/en/us/td/docs/solutions/Enterprise/Campus/VSS30dg/campusVSS_DG/VSS-dg_ch3.html)
includes literal Po labels. These document examples, not fleet-wide
command support or identical behavior across versions.
