# Save and reopen a local migration worksheet project

Use **migration-project** to move one reviewed worksheet with its evidence.
It is a different format from **project-transfer** for Evidence Review.
It has no desktop launch, network collection, or automatic sharing step.

## Save the reviewed worksheet

Keep three independent SHA-256 values: the exact source snapshot, target
snapshot and reviewed plan file. The plan must name the same two snapshot
digests in those roles. Use the fictional setup in
[Inspect a declared port migration in saved evidence](saved-migration-worksheet.md)
for a first run. Do not derive trust by accepting digests from an unknown
ZIP or someone else's unverified snapshot.

These examples use PowerShell variable syntax for already-retained digests.
The command is also available via `python -m relaymap`. The product does not
download a runtime or contact any device in this workflow.

~~~powershell
relaymap migration-project export "runs/Migration source" "runs/Migration target" "Reviewed Lab Migration.json" --source-expected $s --target-expected $t --expected-plan $p --out "Reviewed worksheet.zip"
~~~

Choose a new ZIP outside both original snapshots, on a local volume that
supports hard links. Use two distinct, non-nested direct saved snapshots
that the worksheet can replay. Equal snapshot digests, the same physical
root under two names, and two representations of the same saved run ID are
not supported. Use complete, stable private local files. Do not edit them
while the tool runs.

The result lists `archive_sha256`, `index_sha256`, and the four independent
role digests under `anchors`. Keep the archive and index digests separately.
The receipt digest is for the canonical `worksheet/receipt.json` bytes,
**not** the pretty JSON that the original worksheet command prints. If
you already kept a trusted canonical receipt digest, add
`--expected-receipt <sha256>` at export. Wrong pins do not publish a ZIP.

## Reopen at a different location

Move the whole ZIP. Use its separately kept hash and pick a new directory
on a private local volume.

~~~powershell
relaymap migration-project reopen "Moved/Reviewed worksheet.zip" --expected-archive $archiveHash --out "Moved/Reopened worksheet"
~~~

The reader hashes an exact bounded private copy before it parses it. It
checks the two original snapshot roles and the reviewed plan, replays the
evidence, and independently regenerates the receipt, HTML and CSV. It
publishes the project index only after the new folder replays successfully.
If a local write fails after creation, a new folder may remain without a
valid seal. Do not use files in an incomplete folder as a verified project;
choose another new destination and repeat the replay.

The reopened folder contains:

- `source/` and `target/`: the two saved snapshots, with their original
  replay-needed raw replies and inventory.
- `worksheet/`: the reviewed `plan.json`, canonical `receipt.json`,
  private `index.html` and values-only `worksheet.csv`.
- `worksheet-project.json`: the format, exact member list, role digests and
  payload checksums. Its separate retained digest anchors a folder replay.

Move the **whole** folder, not just the report, then verify it without writes:

~~~powershell
relaymap migration-project verify "Another location/Reopened worksheet" --expected-index $indexHash
~~~

**Exit 0** means the project integrity check succeeded. Read
`worksheet_status` separately: `needs_review` is still a held result. In the
fictional contradiction example, the source status field says `routed`
while the detailed switchport field says `trunk`. Both saved fields and their
receipts stay visible; the source-local learned label stays unqualified.
This is not a test of the device, a physical cable landing, or cutover approval.
**Exit 1** means the product could not verify the inputs or publish the result.
The older `migration-worksheet` still uses exit 2 when a row is held.

The ZIP is **unencrypted** and is not an anonymized report. The fact that
HTML and CSV omit certain values does not change what the complete project
contains. Keep the ZIP and folder private. On POSIX the tool requests
private file and directory modes; on Windows use a folder with a suitable
access policy. This feature does not attest native Windows behavior, withstand
malicious concurrent changes to a local filesystem, or certify crash-proof
storage across power loss.

## Explain a held source row after reopening

When the worksheet reports multiple matching source FDB rows, inspect
the reviewed row in the reopened folder. Use the **same independent
project index SHA-256** used to verify the project, not the archive or
worksheet SHA-256. Use the exact plan row ID.

~~~powershell
relaymap migration-project explain-held "runs/Reopened migration" --expected-index $indexHash --row CABLE-LAB-01
~~~

If the exact saved source is a current Nexus Files result, the tool can
show the ARP reference and the matching dynamic FDB references for
that device and VLAN. Each locator names the raw digest, result and
row ordinals, and the physical line. A repeated label is not a second
port. An FDB row in a different VLAN does not corroborate this selection.
The declared L2 scope label is not a verified site identity. An ARP
context is shown only when it is bound to the saved reply. The raw FDB
audit count is not a count of qualified locators. It can include gateway
rows for the same MAC in another VLAN and non-dynamic rows in the selected
VLAN. An ordinary row in another VLAN does not add to this count. Above
eight raw audit matches, the explanation reports the count without
locators. At eight or fewer matches, a gateway, non-dynamic or unbound
matched row withholds the entire locator set, not just that row. The
existing 256-match audit bound is unchanged. If the worksheet
reports `mac_witness_limit`, this explanation does not report a count.
Other holds and unsupported replies still need review.

Use **--report** for one new local HTML file, or **--csv** for one new
values-only file. Put it outside the existing project folder.
The explanation omits the dedicated endpoint IP address and MAC address
fields. It can show saved labels and locators, receipt digests and
capture timestamps. Saved labels are not anonymized. Keep generated
JSON, CSV and HTML files private. The explanation uses
schema 1 and does not rewrite the old worksheet or project index. A
moved intact project produces the same explanation with the same pins.
The command is the interface; internal Python helpers are not a
supported integration API.

Exit **2** means the worksheet row still needs review, even if the
explanation shows exact saved evidence. Exit **0** means the reviewed
fields of that row are recorded. Exit **1** is an input or integrity
failure, not an empty review. A usage error emits no result JSON.
Do not interpret it as a reviewed hold. No result verifies an
attachment, a target port, current service, or permission to move an endpoint.
