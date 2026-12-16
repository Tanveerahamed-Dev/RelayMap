# Review expected saved evidence without a rollout decision

Use **diagnostic-expectations** to check one fixed list against an exact
saved diagnostic question. It does not change the source capture or run a
packet test. Compare documented saved fields, not a guessed operational
state.

Start with the fictional input, question and separately kept pins from
[Reachability diagnostic](reachability-diagnostic.md). The condition file
also contains the diagnostic question's exact byte SHA-256. If you edit
or reformat the question, explicitly review the conditions against it and
save the new pins.

~~~powershell
$c = (Get-FileHash -Algorithm SHA256 "examples/lab/diagnostic-expectations.json").Hash.ToLowerInvariant()
relaymap diagnostic-expectations "runs/Diagnostic inputs" examples/lab/diagnostic-request.json examples/lab/diagnostic-expectations.json --expected $run --expected-request $q --expected-conditions $c --acl-display examples/lab/diagnostic-acl.txt --expected-acl $a --report "Reviewed conditions.html"
~~~

The seven fictional conditions produce **3 recorded matches, 2 recorded
differences and 2 unresolved**. For example, the selected VLAN is listed,
the captured STP token is **BLK** rather than **FWD**, and there is no
qualified return RIB direction. The separately modeled ACL says deny
rather than the selected expected permit. This is a model difference,
not a finding about deployed ACLs or blocked packets. A held egress
relationship does not count as either validation or an observed violation.

- **Recorded match:** the exact qualified saved value equals the declared one.
- **Recorded difference:** a qualified recorded value differs. See whether
  its basis is a raw saved field, a membership projection or an independent
  ACL calculation.
- **Needs evidence:** the required input is unselected, missing, earlier,
  ambiguous, unsupported or cannot be tied to the requested evidence.
  Do not read "unknown" as absence or approval.

Use a closed schema-1 file with the request digest and 1–24 exact
conditions. Only the documented recorded layer/link states, selected
port status, VLAN field, STP token and separate ACL action are supported.
Schema-2 diagnostics can also check exact `return_fib` (expected
`recorded`) and `return_rib_fib` (expected
`matched_recorded_observations`). Those new conditions are always
unresolved against a schema-1 diagnostic. No expressions, arbitrary
queries or live execution are accepted.
The raw condition file SHA-256 and canonical condition-set SHA-256 are
separate. Keep the original pins outside the report.

Exit **0** means all reviewed conditions have known matching values.
Exit **2** means some recorded values differ or some remain unresolved.
Exit **1** means invalid input, a failed local write or an integrity error.
None of these outcomes decides readiness, physical connectivity,
applied policy, NAT, live reachability or delivery.


## Six directional conditions

Run the separate [asymmetric example](reachability-diagnostic.md#check-a-different-return-path-instead-of-reversing-forward).
Use the original schema-2 question bytes with the separately pinned
`diagnostic-return-expectations.json`. It checks both RIB observations,
both FIB observations and both exact RIB–FIB relationships.

~~~powershell
$reverseC = (Get-FileHash -Algorithm SHA256 "examples/lab/diagnostic-return-expectations.json").Hash.ToLowerInvariant()
relaymap diagnostic-expectations "runs/Asymmetric" examples/lab/diagnostic-return-request.json examples/lab/diagnostic-return-expectations.json --expected $asym --expected-request $reverseQ --expected-conditions $reverseC --report "Asymmetric conditions.html"
~~~

The first fictional input has six recorded matches (exit 0). Repeat
against the separately sealed fictional /32 display: four recorded
matches and two unresolved return conditions (exit 2). A held
relationship is not a proved operational failure or a reason to erase
its independently recorded return RIB.

To compare the same exact question and denominator across two independently
pinned saved runs, use the [Before/After comparison](diagnostic-condition-comparison.md).
