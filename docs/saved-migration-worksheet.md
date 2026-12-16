# Inspect a declared port migration in saved evidence

Use **migration-worksheet** to review 1 to 24 explicitly declared
source and target port pairs. It does not discover ports, choose a
target, construct a device configuration, assert a cabling position or
authorize a cutover. A cable-like ID is an operator's plan row label.
The source and target folder are plan roles, not a claim about timing.

Run the fictional Nexus source and IOS target example in a new local
working folder. The selected source reply includes a local learned port
label. It records a trunk and must not be interpreted as a directly
attached endpoint.

~~~powershell
relaymap import examples/lab/migration-source.json examples/lab/migration-source --out "runs/Migration source"
relaymap import examples/lab/migration-target.json examples/switching/responses --out "runs/Migration target"
$s = (Get-FileHash -Algorithm SHA256 "runs/Migration source/snapshot.json").Hash.ToLowerInvariant()
$t = (Get-FileHash -Algorithm SHA256 "runs/Migration target/snapshot.json").Hash.ToLowerInvariant()
$plan = Get-Content -Raw "examples/lab/migration-plan-template.json" | ConvertFrom-Json
$plan.source_snapshot_sha256 = $s
$plan.target_snapshot_sha256 = $t
New-Item "Reviewed Lab Migration.json" -ItemType File -Value ($plan | ConvertTo-Json -Depth 12) -ErrorAction Stop | Out-Null
$p = (Get-FileHash -Algorithm SHA256 "Reviewed Lab Migration.json").Hash.ToLowerInvariant()
relaymap migration-worksheet "runs/Migration source" "runs/Migration target" "Reviewed Lab Migration.json" --source-expected $s --target-expected $t --expected-plan $p --csv "Saved migration fields.csv"
~~~

Read both rows, including the one that needs review:

- **CABLE-LAB-01:** the source `Eth1/17`/ `Ethernet1/17` saved fields list
  selected VLAN 381. The source-local learned label is `Eth1/17` on a
  printed trunk. The independently selected target `Gi1/0/1` has a saved
  listed VLAN 20. The source and target L2 labels are different declarations,
  not proof of translated or equivalent VLANs. It does not show what is
  directly cabled or that this endpoint can safely move.
- **CABLE-LAB-02:** the source has a separate printed status, and target
  `Gi1/0/2` does not list the requested VLAN 382. The row stays visible and
  needs review. This is not an observed traffic failure.

Use exact original snapshot and local file digests. Keep those digests
separately; do not generate and trust them from unverified artifacts after
receipt. The plan records its designated source and target digests too.
Each selected side has its own literal status and switchport names, VLAN
and declared L2 label. The tool compares only those saved fields. It
does not equate scope based on a name, equal VLAN number or similar port
spelling. Duplicate or competing literal port mappings remain held.
An unsupported or earlier field stays unknown. When the exact selected
port is printed as connected, contradictory saved status and switchport
mode/VLAN fields keep that side and the worksheet row under review. For
example, a printed status VLAN token of `routed` cannot corroborate
the same selected port's saved trunk mode. Both recorded fields keep
their own locators. A separately qualified source ARP/MAC candidate can
remain visible, but does not acquire a joined source port label. The
disagreement does not identify a cause, time order or current port mode.

The CSV contains values only, source receipt pointers and exact digests.
Both optional files omit endpoint IP/MAC fields and withhold address-like
authored labels. Use the plan row ordinal if a display label is withheld.
This is not general anonymization. Do not include private information in
authored IDs or scope labels when you plan to share the result. The JSON output retains selected proof
for controlled local follow-up. Use **--report** instead of **--csv** to
write a private local HTML worksheet, or omit both for JSON alone. Name a
new local file outside both snapshots. Neither optional format publishes
the data. Windows access follows the chosen output folder.

Exit **0** means the selected saved worksheet fields are recorded.
Exit **2** means at least one reviewed row needs more evidence and
remains in the output. Exit **1** means input, integrity, or local output
failure. No exit status constitutes a migration approval, a physical
landing result, or test of a network or service.

To move the reviewed worksheet with both pinned snapshots and regenerate
all three output forms elsewhere, use the separate
[Save and reopen a local migration worksheet project](migration-project.md)
workflow. An HTML or CSV file alone is not that project.
