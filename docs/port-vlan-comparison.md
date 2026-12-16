# Compare the same local port and VLAN in two saved runs

Use **port-vlan-compare** after you verify two separate saved snapshots.
Choose one exact device, status/STP port label, separate switchport label,
VLAN and explicit STP dataset. The result retains separate source receipts
for both sides. A difference in printed fields does not establish an
improvement, outage, root cause or physical move.

~~~powershell
relaymap import examples/lab/port-vlan-change.json examples/lab/port-vlan-change/before --out "runs/Port Before"
relaymap import examples/lab/port-vlan-change.json examples/lab/port-vlan-change/after --out "runs/Port After"
$before = (Get-FileHash -Algorithm SHA256 "runs/Port Before/snapshot.json").Hash.ToLowerInvariant()
$after = (Get-FileHash -Algorithm SHA256 "runs/Port After/snapshot.json").Hash.ToLowerInvariant()
relaymap port-vlan-compare "runs/Port Before" "runs/Port After" lab-leaf Eth1/2 10 --switchport Ethernet1/2 --dataset stp.10 --before-expected $before --after-expected $after
~~~

The fictional Port Before and Port After both print **connected / trunk**.
The VLAN 10 membership projection changes **listed → unlisted**.
The exact printed STP fields change **Altn / BLK → Root / FWD**.
Those findings remain separate. In particular, the later printed **FWD**
does not prove that VLAN 10 traffic passed, or that the two displays were
collected at the same time.

A recorded comparison needs two current qualified sets, matching nonempty
reported serial sets and compatible declared device/transport/site scope.
A replaced or unidentified device does not qualify by name alone. The
receipt does not show the reported serial values. It does not prove actual
collection order or physical device continuity.

Exit **0** means the saved fields were comparable, whether or not they
changed. Exit **2** means one side or its continuity did not qualify.
Exit **1** means an invalid choice or local integrity failure.

For a saved report, select both runs and use
**examples/lab/port-vlan-compare-review.json**. Its HTML shows the three
different values, with source references on both sides.
