# Diagnose saved IPv4 evidence without claiming reachability

Use **reachability-diagnostic** with one verified local saved snapshot and an
explicit JSON question. Ask about the recorded forward and return routing
directions independently. You can also select a forward FIB dataset for
each named device in either direction with schema 2, one detailed LLDP edge, one exact local port/VLAN and
one separate reviewed ACL display. No command discovers a target, tests
a live connection or decides whether a packet arrives.

~~~powershell
relaymap import examples/lab/diagnostic-network.json examples/lab/diagnostic-network --out "runs/Diagnostic inputs"
$run = (Get-FileHash -Algorithm SHA256 "runs/Diagnostic inputs/snapshot.json").Hash.ToLowerInvariant()
$q = (Get-FileHash -Algorithm SHA256 "examples/lab/diagnostic-request.json").Hash.ToLowerInvariant()
$a = (Get-FileHash -Algorithm SHA256 "examples/lab/diagnostic-acl.txt").Hash.ToLowerInvariant()
relaymap reachability-diagnostic "runs/Diagnostic inputs" examples/lab/diagnostic-request.json --expected $run --expected-request $q --acl-display examples/lab/diagnostic-acl.txt --expected-acl $a --report "Diagnostic evidence.html"
~~~

The example is fictional. All 11 saved inputs parse. That does **not** mean
all questions are recorded:

| Layer | What the selected evidence shows |
| --- | --- |
| Forward RIB | One recorded direction from fabric-a to fabric-b for 198.51.100.44 in explicit default scope. |
| Return RIB | Held. A route to the declared source was not recorded on the selected return side. This is not a reachability result. |
| Forward FIB | Bound to the same exact ordered recorded RIB rows for this saved direction. Not a test of hardware. |
| Detailed LLDP | An independently recorded local pair, Eth1/2 to Eth1/4, has two saved replies. It does not replace the modeled outgoing Vlan10 label. |
| Local port and VLAN | The selected physical-label port prints connected and lists VLAN 10. Its separate saved STP row says Altn / BLK. The row does not describe the RIB egress Vlan10. |
| Separate ACL model | The pinned display models a first-match deny at sequence 10 for the declared TCP/443 tuple. No attachment, policy direction or deployment is established. |

The diagnostic links only exact same-run receipts and literal labels. A
logical VLAN interface is not a physical port, and a saved LLDP pair is not
a wire test. If a literal port relationship candidate has no qualified
raw Nexus RIB or one scoped next-hop owner, the relationship stays held
even when you did not select FIB. An individually recorded LLDP or VLAN
observation remains visible; it does not cure that hold. Missing, retained, ambiguous or unsupported source observations
remain separate holds. A route, ACL decision or STP token does not become
a packet verdict when read beside more evidence.

In the native RelayMap window, select **Reachability evidence…** for the
same read-only workflow. Supply the independent snapshot and question
digests and, if the question selects an ACL model, its display and digest.
The dialog does not open files until you choose its explicit read action.
It does not write a report or open a browser. For private HTML use the
CLI export above.

## Choose the required inputs

1. Use the exact saved snapshot folder and a separately kept snapshot SHA-256.
2. Use a bounded schema-1 or schema-2 JSON file with source and destination
   **device**, **ip** and **vrf** anchors plus protocol and both port fields.
   Use one exact saved routing label or **@unnamed**. Do not guess scope.
   Select **tcp**, **udp** or **icmp**; for ICMP both ports are null.
   Network readers do not use the protocol or ports to make a routing or
   forwarding decision.
3. Select only the optional layers you want to check. Keep each requested
   device/dataset/port literal exact. Bounded hop selection is 1 to 16.
   Set **acl** only when you also supply a separate ACL display and its
   independent SHA-256. For it, give a literal named list and the complete
   reviewed ordered sequence numbers. No ACL is linked to routing.
4. If you want HTML, choose a new local report file outside the source folder.
   The output can include saved device labels, query addresses and scope.
   File permissions on Windows come from the chosen folder. Keep it private
   when the selected data is private.

Exit **0** means the diagnostic was built. It does not assert a successful
connection. Exit **1** means an invalid input, integrity failure or failed
local report write. Inside the report, **recorded**, **held**,
**not selected**, and **modeled only** are distinct states. A held return
does not erase an independently recorded forward observation. Physical
attachment, packet delivery (including return delivery), effective
authorization, NAT, session state, live health and synchronized capture
are not evaluated.

## Check a different return path instead of reversing forward

Schema 1 retains the original six layers. In schema 2, set
`"return_fib": null` to leave the return FIB unselected. Otherwise supply
its own exact device-to-dataset selection (at most 16). Set the separate
`forward_fib` map or leave it unselected. The two maps need not name the
same devices. No extra forwarding table is selected automatically.

This fictional practice starts at **fabric-a** toward **198.51.100.74** in
explicit default scope. The forward route is **fabric-a → fabric-b**.
The reverse query starts independently at **fabric-b**, uses its declared
default scope and goes toward the original **203.0.113.42** via
**fabric-b → fabric-c → fabric-a**. Both RIB–FIB relationships qualify on
the exact model of the saved captures, not on the forwarding hardware.

~~~powershell
relaymap import examples/lab/diagnostic-return-network.json examples/lab/diagnostic-return-network --out "runs/Asymmetric"
$asym = (Get-FileHash -Algorithm SHA256 "runs/Asymmetric/snapshot.json").Hash.ToLowerInvariant()
$reverseQ = (Get-FileHash -Algorithm SHA256 "examples/lab/diagnostic-return-request.json").Hash.ToLowerInvariant()
relaymap reachability-diagnostic "runs/Asymmetric" examples/lab/diagnostic-return-request.json --expected $asym --expected-request $reverseQ --report "Asymmetric evidence.html"
~~~

Read **Forward FIB** and **Return FIB** separately. The original saved RIB
and FIB row pairs are **(2,1), (1,2)** forward and **(2,3), (2,1), (3,3)**
return. Native row ordinals and physical lines are not interchangeable.
For a separate held case, copy the whole *fictional capture folder*
into a new directory, replace only its local `fabric-c/fib.txt` with the
shipped `diagnostic-return-drop.txt` (a different saved display), and
import it into another new run with its own pin. The more-specific
printed /32 does not match the return RIB selection. It holds only the
return FIB and its own cross-check; both RIB directions and the original
forward FIB stay recorded. Do not read the saved Drop label as a packet
test. A local recorded terminal on the wrong declared destination cannot
qualify the return relationship.

The [saved conditions](diagnostic-expectations.md) keep both directional
questions visible and allow an explicit position to stay unresolved.
