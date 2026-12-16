# Check a portable RelayMap release

Use a clean build from the exact revision under test. Follow [the Windows build](../windows/README.md) first. Do not use real captures, credentials, or a live collection in this check.

## Automatic gate

From the checkout, run one of these checks. Use the build interpreter except where noted:

```powershell
# Source smoke. No Tk display is required.
& $python -m tests.test_release_reopen

# Wheel only. Use a clean interpreter with the built wheel and its dependencies.
# Run the file directly so Python isolated mode excludes the checkout.
& $wheelPython -I .\tests\test_release_reopen.py --installed

# Windows builder only. Test a trusted, unpacked folder with both EXEs.
& $python -m tests.test_release_reopen --portable .\dist\RelayMap
```

The portable check launches the supplied CLI executable, not the checkout. Only test a build you trust. Run from a standard account. The Python runner belongs on the builder; it is not a customer prerequisite. This check does not install anything. The portable folder is not modified.

All three modes identify the bundled IOS XE response and import the offline campus. Each CLI call starts in a fresh process. The test moves the *new temporary* snapshot to a name with spaces, replays it against the independently retained digest, regenerates the report, and checks that a wrong anchor or a one-byte change to either raw ARP or report data causes rejection. The test then restores its own files and replays again. Never perform the corruption test on customer evidence.

The checker also starts the [change lab](../examples/lab/README.md) and expects exit **3** for its one deliberate failed rule. The receipt must keep three passes, one failure and two unknowns. It asks for a scoped IOS endpoint candidate, a route-table candidate and a reciprocal neighbor observation. A separate two-way question must keep a recorded forward RIB direction and an inconclusive return. A missing neighbor report must be inconclusive. Using the later snapshot digest for the earlier route query must fail. It also moves the three-stage evidence lab and verifies the review and HTML digests in a fresh process. These probes distinguish the new commands from an older build that may have the same version number; none asserts physical attachment or packet delivery.

The generic review check compares the normalized address on `floor-01` to
its saved response digest. The row number is a parsed record, not a raw line.
It builds the bundled six-question project across both snapshots, moves the
project, reopens it against the original inputs and tries a wrong project pin.
A correct build keeps **3 recorded, 3 needing review**, exits **2** on both
valid project operations, rejects the wrong pin, and leaves every project
file unchanged. See [saved evidence review](evidence-review.md).

The packaged [IPv6 display](ipv6-rib.md) must retain the explicit default
scope, the /64 witness at lines 8 and 9, the link-local next hop and its
printed interface. The fallback route lacks a printed egress and must return
**2**. A wrong reply digest or loopback destination must return **1**.

The same six answers also pass through [project transfer](project-transfer.md).
Use storage that supports hard links. The review, current run, baseline,
ZIP and project index each have a separate digest. A verified transfer
exits **0** and still reports **three recorded, three held**. Check the
relocated project against the original index. Reject a wrong source pin,
a ZIP/index swap and a missing empty table folder. Restoring that folder
must allow verification again. Compare all saved files against the
untouched inputs. This unencrypted ZIP contains the selected saved data.

In the [per-VLAN example](port-vlan-evidence.md), the switch run has
**14 of 16** parsed replies. The review has **two recorded, one held**.
For leaf-02 Eth1/2, check the separate port, switchport and STP digests.
The selected VLANs share the connected trunk and listed field. The
printed role and state are **Altn/BLK on 10** and **Root/FWD on 20**.
Each is on parsed row 2, physical line 12 of its own reply. No matching
display supports VLAN 30. Do not infer packet delivery.

In the [saved IOS trunk display](ios-trunk-evidence.md), keep all three
VLAN lists separate. For Po12, read physical lines **6, 10 and 14**.
VLAN 10 is on all three lists; 20 only on the first two; 40 only on the
first; 50 on none. Reject VLAN 0 and a changed file with the original
digest. Recheck the clipped copy with its own digest: expect a hold,
not an empty list. A missing entry does not explain why it is absent.

For [selected topology](saved-topology-evidence.md), expect **6/7**
parsed inputs and **5 recorded, 2 held** answers. The two LLDP directions
and the CDP question draw **two** distinct pairs, not three. Check the
endpoint labels and source lines. The private HTML must link both lines
to the correct cards and list all seven questions, including the legacy
note, one-sided hold, two-hop hold and non-topology question. A wrong
review digest must produce no report. Recheck the selective refresh with
the original baseline: earlier observations draw no line. Omitting that
baseline must fail. A drawn pair does not prove physical wiring.

Check the packaged [APIC projection](apic.md) against the original
synthetic Cisco DevNet export, not against a controller. Count **36 roots,
65 objects and 30 classes** independently. Locate object 34 at `24/4/1/1`
and object 55 at `26` (one-based). Check field names, not values. A
matching original binds only the selected projection; the run remains
incomplete. Without it expect a stored-only result. Refuse a changed
original or wrong snapshot digest. A receipt outside the plan must not
read an input. A node-only export leaves LLDP unobserved. A separate
accepted LLDP response with zero objects can establish an empty result.

Run the [saved reply inspector](saved-command-receipt.md) in the
distribution, then move its fictional snapshot. Check **15/15 replies
and 35 native rows**: five selected keys for each of IOS, IOS XR and
NX-OS. Compare each original example, saved raw file and journal digest.
Separately compare the installed source index and ordered configured
template bytes. Configuration is not a per-row execution trace.

Select IOS ARP result 3 on device index 0. The second native row must
expose six nonempty field names, not the values or a physical line.
The HTML and JSON must preserve the independent pins. Reject a raw-file
digest in place of the snapshot digest, nested output and overwrite.
An unselected key, a parameterized key and a row past the table end
must each return 2 for the correct reason. In source and installed
modes, also check the inspector's three text panes and rejection of a
late result after an edit. This worker check does not open Tk.

Use the packaged [saved reply questions](evidence-review.md) for the
same run. An unpinned create or reopen must fail. With the original
snapshot and review digests, create and verify both return 2: two
recorded answers and one needing review. Keep the IOS ARP field names
and independent reply and reader hashes. The NX-OS MAC table has two
rows with no specific row selected. The unselected IOS routes key has
no command echo, body or row. Move and reopen the whole project with
its archive and index digests. The original run, review and report must
match byte for byte with the old paths unavailable. Keep the archive
private: it includes raw replies. A separate address-like dataset key
must remain unmodified in private JSON and be withheld in both HTML
reports and the detached detail view. This is not general redaction.

Keep original response bytes. Do not re-save them to make a parse
succeed. In one **fictional IOS ARP** control the Windows CRLF copy
and the UTF-8 BOM + LF copy are both 249 bytes. The first parses; the
second is held as unrecognized. Verify both raw digests, the same
configured template, and rejection of the other snapshot’s digest.
This does not establish a general rule for other readers or encodings.

Run the [saved plan reports](saved-discovery-call-chain.md) on the
packaged examples. The named import must parse **5 of 8** planned
inputs. With or without HTML, the command must return identical JSON,
no error text and the same exit code:

- **BLUE:** inventory row 1. The total and BGP counts each equal the
  configured limit of 2 networks and subnets. Verify both saved route
  rows against the exact reply digest. Expect exit 0.
- **RED:** inventory row 2. The total is 80,004. The BGP count of 80,001
  exceeds its limit of 40,000. Keep the summary digest separate. Expect
  exit 2 and no saved route reply.
- **AMBER:** no qualified inventory row. The count check never ran.
  Report no observed count, not zero. No route reply is available.
- **NEW:** no selected route command or receipt. AMBER and NEW both
  return 2, but for different reasons.

The row numbers refer to parsed inventory rows, not physical lines.
Automatic selection can accept the IOS profile yet lack a MAC command.
An earlier parsed ARP reply does not become current. Both cases require
review. Reject missing or wrong report pins, nested output and overwrite
attempts. No live network or vendor implementation is exercised.

For [declared migration rows](saved-migration-worksheet.md), use **4/4**
source replies and **2/2** target replies from the packaged examples.
Both exports must return the same JSON, with one recorded row and one
held row. Exit **2** is intentional. The saved trunk label is not a
physical landing. A listed source VLAN 381 and target VLAN 20 do not
prove equivalence. The second target does not list VLAN 382.

Check both row ordinals, the four digests and values-only CSV cells.
The HTML and CSV must omit selected endpoint addresses and withhold
address-like authored labels. This is a limited check, not a general
redactor. Keep the JSON and reports private. Reject swapped roles,
a wrong plan digest, output in the original folders, attempts to replace
an existing export or its hard link, and requests for both formats. Keep all input bytes.

On source and installed runs, the **Saved topology** controller must
show the same seven questions in the same order, including the held and
non-topology items. Check two qualifying pairs, then zero after selective
refresh. The earlier receipts need the original baseline. This controller
test does not display a window or verify a Windows desktop.

For the [two-run switchport comparison](port-vlan-comparison.md), check
**5/5** saved inputs on each side. The port still shows connected and
trunk. VLAN 10 changes from listed to unlisted, independently of the
printed STP change from Altn/BLK to Root/FWD. Swap the two pins: the CLI
must reject them. Reopen the moved review with the original digests.

Compare the [same four conditions](diagnostic-condition-comparison.md)
on the two saved inputs. Each side has **2 matches, 1 difference and
1 unknown**. The counts hide two changes. Connected stays connected.
VLAN 10 goes from listed to unlisted. The STP token goes from BLK to
FWD. The forward RIB remains unresolved on both sides. A second
reference to the first snapshot is not a new observation: expect exit 2.
Swapping the digests must fail before any report is written. Check the
report beside the saved folders. It must use local device aliases and
retain the two snapshot pins without changing the inputs. Condition
IDs come from the question author. Do not put private labels in them.

For [LLDP detail](lldp-port-evidence.md), verify both Port IDs from their
own replies. On floor-02, Gi1/0/24 and Eth1/2 use lines 2 and 4. On
core-01, the reversed pair uses lines 19 and 18. The two-hop selection
must stay held. Neither result is a physical cable test.

For [IOS CDP detail](cdp-port-evidence.md), each reply uses row 1.
The local and remote port labels share line 5. The Entry address is on
line 3. The Management address is on line 13. These addresses differ in
the west reply. Check the roles, not the address values, in the saved
review. This is an inventory match, not proof of device identity.

In the [diagnostic](reachability-diagnostic.md), all **11/11** inputs
parse. Four layers are recorded. The return RIB is held. The ACL is a
separate model. Only the forward RIB and FIB observations match. The
selected LLDP and local port fields do not prove an egress from Vlan10.
Check the saved HTML against the independent snapshot, request and ACL
file digests. Reject each wrong pin before writing a report.

For the [seven conditions](diagnostic-expectations.md), expect exit **2**:
**3 matches, 2 differences, 2 unknown**. The saved STP field is BLK.
The separate ACL model says deny. Return routing and the selected egress
stay unresolved. Reject a wrong conditions pin before writing HTML. Keep
the raw file and canonical set pins separate. Never overwrite the first
report. No condition gives a readiness verdict.

For the [asymmetric example](reachability-diagnostic.md), import **9/9**
replies. The forward lookup for 198.51.100.74 goes from fabric-a to
fabric-b. The return lookup for 203.0.113.42 goes from fabric-b through
fabric-c to fabric-a. Check the original RIB/FIB row pairs: **2/1, 1/2**
forward and **2/3, 2/1, 3/3** return. All six reviewed fields match.

Use a fresh copy for the alternate input. Replace only fabric-c/fib.txt
with the supplied saved Drop example. Do not edit the first run. The
return lookup on fabric-c now selects FIB row 3 instead of row 1.
Expect **4 matches and 2 unknowns**. Only the return FIB and its link
are unresolved. Both RIBs and the forward FIB remain recorded. The
word Drop is not proof of packet loss. Check each condition ID, order
and expected value against the separately pinned file in both reports.

Source and installed modes also run the diagnostic form and worker.
Check five tab payloads. Reject the wrong ACL pin. This is not a visual
test. Portable mode checks the executable CLI, not the host's Python worker.

On Linux the runner removes display settings from one child process.
The [desktop check](evidence-desktop-check.md) must report **unavailable**,
exit **1**, name no GUI stage and never claim Windows Tk. This proves
only the negative control. Run the positive test separately on a local
desktop. A GUI result requires the matching platform and a successful
receipt, not merely a working CLI or a readable report.

The declared IOS profile must remain distinct from advisory IOS XE family
evidence. The [coverage census](coverage-census.md) pins three requirements
and their six inputs. Expect **6/6, 5/6, 0/6** for the original, after and
selective runs. The [capability matrix](observed-capability.md) must count
three labels as two snapshots and one alias. It must distinguish declared
but unexercised bindings from observations. Incorrect requirements and
matrix manifest digests must each return **1**. These are synthetic input
counts, not a claim of product parity.

The [IPv6 cache](ipv6-neighbor-evidence.md) must reopen after a move.
The same link-local address on Vl6 and Vl7 must retain two different
MACs, line numbers and states. The VRF stays unknown. An unrecorded
interface spelling and an incomplete row must remain held.

The [coverage comparison](coverage-comparison.md) keeps the same six
required inputs. Expect **6 → 5** with the missing floor-03 ARP and
**6 → 0** with six retained, unattributed inputs. Exit **0** means the
comparison was recorded, not that both snapshots are complete. Reusing
the same snapshot must hold. Separately reject wrong digests for each
snapshot, the canonical scope and the exact scope file. Both script-free
comparison reports must include all four digests. Failed checks must
not leave reports. Existing reports must not change. Check owner-only
file modes on POSIX. Windows access depends on the selected folder ACL.

The script-free capability HTML must retain the two run digests and
the alias without copying the chosen path. A bad manifest digest or an
attempt to write inside a snapshot must leave no new report.

In the [service example](application-evidence.md), allow two different
declarations to share one IP without merging their identities. Orders
(TCP 443) and metrics (TCP 8443) must select separate binding rows.
Their same-scope route hypotheses use the same two forward and three
return rows. The third binding is in a different scope. Hold routing
for it even though its declared identity is exact. Check each input pin
independently, including a bindings file with a UTF-8 signature and
Windows line endings. Three script-free local reports must retain the
selected identities and exact pins. Reject an existing file, an output
inside the snapshot or a failed input pin without writing a report.
No path here proves a working service.

Check the [saved reference and reviewed ACL](acl-reference-evidence.md)
separately. The interface display prints an inbound ACL name on line 6.
The other file models a deny on line 2. The outgoing reference is not set.
A valid model cannot fill in the missing reference. A valid reference cannot
repair a rule-list mismatch. Reject an incorrect digest for the snapshot,
the declaration or the reviewed display. This is not an enforcement test.

Check the [three bundle samples](bundle-evidence.md). The two ordered IOS
members come from line 6 of Po12. The two Nexus members come from line 11
of Po17. Only the same-number port-channel17 comparison lists VLAN 381
on the saved switchport line 7. Hold the different number and routed
bundle. For EOS, check the two ordered **PG+** labels of Po21 on line
16, native row 2. Two rows are printed but only one is in use. Keep
Po19 held. An unsupported VLAN join cannot erase a valid member receipt
or qualify the missing switchport. No label proves peer or cable identity.

For the [VLAN chain](vlan-chain-evidence.md), compare IOS administrative,
operational and allowed fields on lines 3, 4 and 11. A listed VLAN does
not authorize an endpoint join. Check both original neighbor and switchport
receipts on the chosen chain. The one-hop core-to-access question records
the selected fields. The second hop to Nexus lists VLAN 20 on both ends
but shows native VLANs **1 and 20**. Hold that question. A one-hop budget
must not return a qualified prefix of the two-hop path. Move the saved
project and confirm **one recorded, two held** against the three direct
answers. Never interpret this as a forwarding test.

The [two-vendor example](vendor-endpoint-evidence.md) uses the same IP,
MAC and VLAN on two devices. Verify Nexus **Eth1/17** (ARP context
`default`, lines 4 and 3) and EOS **Et14/2** (`Site.Blue`, lines 3 and 5).
Line pairs are the original ARP and FDB reply lines, respectively. The FDB
does not establish a VRF. The third question uses the wrong EOS ARP context.
Expect **two recorded, one held** after moving both the run and the review.
The saved answers must match separate scoped lookups. Refresh Nexus only.
Expect exit **2**, even with **4/4 parsed**. Only the two Nexus replies are
current. The two EOS replies are retained from the previous run.
No observation here establishes direct physical attachment.

The [Nexus switchport example](switchport-evidence.md) lists VLAN 381
and does not list VLAN 382 on Ethernet1/17. Both are successful reads of
the same allowed field, on physical line 7. Check the separate Eth1/17
observation. Hold the joined answer for the wrong port, wrong ARP context,
or a second capture with VLAN 381 removed from the allowed field. The
saved local observation can remain valid when that join is inconclusive.

The [packaged IPv4 ACL](ipv4-acl-evidence.md) and its question are pinned
separately. A modeled deny at rule 10, physical line 2, is an expected
**0**, not a test failure. Missing the reply pin gives an advisory match
without a decision (**2**). A wrong reply or question digest must fail
(**1**). Attachment, enforcement and reachability remain unverified.

The two-device [forwarding example](forwarding.md) must load five of five
saved replies. The RIB/FIB native row pairs are 2/1 and 1/2 for the same
destination. Leaving out one forwarding selection must hold the full path.
A second control changes the printed path count in a new temporary input
**before** import. The resulting snapshot is valid, but that alone cannot
qualify a partial source. Neither result is a packet-delivery test.

Accept the JSON receipt only with **runner exit 0**. Internally the campus import and valid replays must return **2**: there are four devices, 19 of 20 tables, 48 rows, six directional observations and one deliberate gap. The three campus negative controls must return **1**, not a plausible partial result. Record the revision, platform, receipt and the build archive hash separately. The snapshot digest is specific to that run, not a cross-build constant.

- Source mode starts the Windows entry *module* in Python and also checks the desktop's Open snapshot worker. It does not start Tk, PyInstaller, or a Windows binary.
- Installed mode requires a non-editable wheel. It checks the imported module against the installed package record, stages its private example copy using RECORD hashes, and launches the installed CLI in isolated Python processes outside the checkout. It does not start Tk or a frozen EXE.
- Portable mode checks both executable hashes and runs the actual CLI's hidden Tk self-check. The GUI executable is not opened by that check. The hashes identify files, not the publisher.

## Operator gate on a separate Windows host

1. Use a standard account without Python or developer paths. Disconnect the test host from the network. Unpack the full build to a local folder. Keep the EXEs and `_internal` together.
2. Open `RelayMap.exe`. In **Campus demo**, select an empty writable folder outside the installation. Choose **Run demo**. Record the generated run folder and the gap on `floor-03` ARP. No live credentials are needed.
3. Close the browser and RelayMap. Restart RelayMap from the unpacked folder. Use **Open snapshot** on the saved run. Confirm the same missing ARP and six directional neighbor observations. Opening a previous browser tab is not a reopen test.
4. In a separate test folder, make a copy of the run and remove only the copied report. Open the incomplete copy. Confirm the report is not opened. Reopen the untouched original and verify the same counts.
5. Record Windows edition/build, whether installation or elevation was required, whether the local browser opened the report, and the two launch outcomes. Keep screenshots free of identifying information.

These checks qualify a bounded offline example. They do not establish trusted-publisher status, live equipment compatibility, native in-app report rendering, or every release workflow.

Standalone Windows runtime assembly notes and helpers are intentionally not included in this source-only import. This is not a native Windows release.
