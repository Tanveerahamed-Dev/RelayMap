# Compare the same saved conditions Before and After

Use **diagnostic-expectations-compare** when you want to compare one
reviewed set of conditions in two saved runs. Select the two folders
and their independently retained SHA-256 digests. Use the same exact
diagnostic question and condition-file digests on both sides. If the
question selects an independent ACL model, supply the same one pinned
display for both runs. The command does not contact a device, change a
configuration or make a readiness decision.

The example below compares a saved VLAN 10 port. The files are fictional.
Choose new, unused local run folders and a new report name.

~~~powershell
relaymap import examples/lab/port-vlan-change.json examples/lab/port-vlan-change/before --out "runs/Port Before"
relaymap import examples/lab/port-vlan-change.json examples/lab/port-vlan-change/after --out "runs/Port After"
$b = (Get-FileHash -Algorithm SHA256 "runs/Port Before/snapshot.json").Hash.ToLowerInvariant()
$a = (Get-FileHash -Algorithm SHA256 "runs/Port After/snapshot.json").Hash.ToLowerInvariant()
$q = (Get-FileHash -Algorithm SHA256 "examples/lab/diagnostic-port-comparison-request.json").Hash.ToLowerInvariant()
$c = (Get-FileHash -Algorithm SHA256 "examples/lab/diagnostic-port-comparison-expectations.json").Hash.ToLowerInvariant()
relaymap diagnostic-expectations-compare "runs/Port Before" "runs/Port After" examples/lab/diagnostic-port-comparison-request.json examples/lab/diagnostic-port-comparison-expectations.json --before-expected $b --after-expected $a --expected-request $q --expected-conditions $c --report "Port review comparison.html"
~~~

Look at all four conditions in the same order on both sides:

| Reviewed condition | Before | After | Meaning |
| --- | --- | --- | --- |
| Local status connected | Connected, matches | Connected, matches | Same saved status token. |
| VLAN 10 listed | Listed, matches | Unlisted, differs | The selected VLAN projection differs. It does not show whether any frame passed. |
| STP token FWD | BLK, differs | FWD, matches | Two differing printed STP tokens, not observed recovery. |
| Forward RIB recorded | Unresolved | Unresolved | No qualifying captured forward route for this question. Neither side supplied one. Do not infer absence of routes. |

Use native row details and saved physical lines to inspect the selected
observation. Attribution also requires compatible saved source bindings
and corresponding reported device identity. Matching labels alone are
not enough. Missing, earlier or incompatible receipts leave separate
Before/After observations inspectable; they never become a diagnosed
change. The same independent model decision remains in its own category.

Exit **0** means the comparison was built for comparable saved runs;
some positions may still be unresolved or different. Exit **2** means a
run comparison boundary could not be established; the two independent
condition results remain visible. Exit **1** means input, integrity or
output failure. The result cannot establish synchronized capture,
physical change, deployed policy, NAT, live reachability or delivery.

The optional report must be a new local HTML file outside both inputs.
It shows report-local device aliases and exact evidence digests, not
raw inputs or automatically copied saved device names. Operator-authored
condition IDs remain visible; do not put private names or addresses in IDs.
Keep it local if the sources are private. POSIX requests owner-only creation;
on Windows the containing folder determines access.
