# Check both literal IOS CDP port IDs and explicit management entries

Use **cdp-port-evidence** on a sealed local direct IOS snapshot. Select
one exact pair of device names. This is a narrow saved-detail view,
not a device scan and not a replacement for the existing adjacency view.

~~~powershell
relaymap import examples/lab/cdp-pair.json examples/lab/cdp-pair --out "runs/Two IOS details"
$sha = (Get-FileHash -Algorithm SHA256 "runs/Two IOS details/snapshot.json").Hash.ToLowerInvariant()
relaymap cdp-port-evidence "runs/Two IOS details" island-west island-east --expected $sha
~~~

The fictional pair prints **GigabitEthernet1/0/7** and
**GigabitEthernet0/4**. Each saved reply has the literal local and remote
port fields on physical line **5**, on native row **1**. The saved
west-side Entry and Management observations differ. Only the explicit
management address is used for the reviewed existing inventory match;
this does not prove address ownership or device identity. An entry-only
report, repeated Port ID, unresolved management match or differently
spelled port cannot supply the exact pair.

The view supports complete **IOS** details of the admitted display forms.
It supplies the original row, exact source digest and raw local/remote and
address-role line coordinates, not the raw address values, names or
descriptions. The same link's two observations can differ in collection
time. No wire, switching state, forwarding or delivery is inferred.
Cisco’s [IOS CDP Command Reference, Table 4 (PDF page 39)](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/cdp/command/cdp-cr-book.pdf#page=39)
describes separate local Interface and outgoing Port ID fields.

Use **examples/lab/cdp-pair-review.json** in Evidence Review to save the
same one recorded question with both source coordinates. Exit **0**
is a recorded detail pair, **2** is a hold, and **1** is invalid input
or local integrity failure.
