# Saved evidence review

Use this tool with a RelayMap snapshot you are allowed to read. It asks
specific questions about files, not devices. It does not open a session,
find a network target, fetch a site or execute a device command.

## Use the app-owned review window

In RelayMap, choose **Evidence review…** at the top of the left navigation.
The window opens inside the app. Choose **Create local review** and select the
saved snapshot and question JSON. Use **Build questions…** to make a validated
local question file without editing JSON. The builder saves a new file outside
the selected snapshot folders, never overwrites and does not run a review.
Choose an existing local parent directory,
then type one new review folder name. To compare with an older saved run,
select **Baseline folder** separately. For a saved project, choose **Verify
saved review** and reselect its original input folders. You can enter trusted
digests that you kept outside the artifacts.

Select a question in the results list to see its recorded status, values,
recheck guidance and receipt examples. This does not launch a device session
or automatically open a browser. Native Windows execution remains a separate
qualification gate; the fixture controller is exercised independently.

## Start with the example

Open the [offline evidence lab](evidence-lab.md) first. From the repo root,
run this command using the lab's saved snapshots:

~~~powershell
uv run --locked relaymap evidence-review create runs/evidence-lab/after examples/lab/evidence-review.json --before runs/evidence-lab/before --out runs/evidence-review
~~~

If you have a frozen Windows build, extract to a local folder where you
can write files. Keep the original snapshot folders next to your review or
in another known location. Use PowerShell in the extracted application
folder:

~~~powershell
.\RelayMap-CLI.exe evidence-lab --out "Runs\Evidence Lab"
.\RelayMap-CLI.exe evidence-review create "Runs\Evidence Lab\after" "_internal\examples\lab\evidence-review.json" --before "Runs\Evidence Lab\before" --out "Runs\Evidence Review"
Invoke-Item -LiteralPath "Runs\Evidence Review\index.html"
~~~

If RelayMap is installed as a Python package, use `relaymap` in the activated
environment and provide the supplied example question file. The main page
works without an internet connection, server, PowerShell elevation or
credentials. Exit 2 from the sample review is expected: the files verified
but some questions need review.

Use a new review folder under an existing, writable local directory. Do not use a network share.
Open **index.html** in the new folder. Each question has its own outcome and
a short result and receipt examples where available. A held question
explains what to recheck next. Use **review.json** for every
bound row and explicit gap. Use **request.json** to see the original question
bytes. The original run directories remain separate and unchanged.
A receipt describes the stored observation, not the active network.

## Ask your own questions

Copy the small [question file](../examples/lab/evidence-review.json).
Keep its schema number at 1. List from one to 24 questions with distinct
short IDs. Use literal device names from the inventory as saved in the run.
Do not provide file paths, commands, credentials, wildcards or URLs in the
question file.

| Kind | Inputs after `id` and `kind` | Result |
| --- | --- | --- |
| `facts` | `device`, `table` (interfaces, addresses, components or peers); optional `offset`, `limit` | Normalized values with bound one-based native parsed row, SHA-256 and source run. Valid historical rows remain historical. The displayed fact may not contain a raw line number. |
| `endpoint` | `device`, IPv4 `address`, `vlan` | Same-current IOS-family ARP and dynamic FDB evidence after strict local raw audit, or the precise gap. A learned logical port is not physical attachment. |
| `vendor_endpoint` | `device`, IPv4 `address`, `vlan`, exact printed `vrf`; optional EOS-only `allow_port_channel_labels` | Raw-reconciled same-device saved NX-OS/EOS learned label. The printed ARP context is retained; the FDB has no VRF. No physical attachment. |
| `vlan_chain` | Exact `source`, `target`, VLAN `vlan`; optional `max_hops` 1–16 | One selected reciprocal saved chain and separate current field receipts on each side. No VLAN forwarding or unique path claim. |
| `acl_reference` | `device`, exact `interface`, `direction` (inbound or outgoing), named `acl` | One printed IOS ACL name reference, not a packet decision or deployed policy. |
| `bundle_members` | `device`, literal `bundle` (e.g. Po12) | Saved supported group and member token receipts; no assumed member traffic or physical peer. |
| `port_status` | `device`, exact literal `port` from its saved status display | [Printed port status fields](port-status-evidence.md), including a disconnected token; never actual link state. |
| `port_vlan` | `device`, literal `port`, exact `switchport` label, `vlan`, exact `dataset` (for example `stp.10`) | [Separate status, VLAN field and STP receipts](port-vlan-evidence.md); a listed field is not forwarding. |
| `port_vlan_compare` | Both runs and the same exact `port_vlan` selectors | [Compare recorded local fields](port-vlan-comparison.md) only with matching reported device/scope continuity; no change or readiness claim when one side is held. |
| `adjacency` | `source`, `target`; optional `one_sided` | Qualified reciprocal neighbor evidence or an explicit history/coverage limit. One-sided rows cannot qualify as reciprocal. |
| `lldp_pair` | Exact `source` and `target` | [Two bounded detailed LLDP port ID receipts](lldp-port-evidence.md) for one exact selected saved edge. No CDP/summary substitution or physical inference. |
| `cdp_pair` | Exact `source` and `target` | [Detailed IOS CDP port IDs](cdp-port-evidence.md) with both explicit management-to-inventory observations, never entry fallback. |
| `rib` | `device`, IPv4 `destination`, exact `vrf`; optional `max_hops` | One bounded one-way route-table hypothesis. |
| `rib_pair` | `source_device`, `source_ip`, `source_vrf`, `destination_device`, `destination_ip`, `destination_vrf`; optional `max_hops` | Distinct forward and return results; compare them without assuming they follow the same devices. |
| `feature_plan` | `device`, `goal` (endpoint or ipv4-rib); optional exact `vrf` only for ipv4-rib | Recorded profile selection, command prerequisites and capture/native-row coverage. An advisory OS family cannot authorize a command. |
| `command_receipt` | `device`, exact fixed `dataset`, optional `native_row` (1–1,000,000) | One [pinned saved reply reader receipt](saved-command-receipt.md), separate from installed reader configuration; native row names only, not values or raw lines. |
| `fib_path` | `source`, IPv4 `destination`, exact `vrf`, explicit `selections` mapping device names to `fib` or `cef_detail`; optional `max_hops` | One saved directional RIB branch corroborated against same-destination local FIB observations. Incomplete or ambiguous evidence is withheld. |
| `changes` | None; give `--before BASELINE` separately | Counts and explicit caveats only. Use the existing `changes` and `compare` commands for full deltas. |

### Keep a saved reply receipt in a review

Use the manually authored [three-question example](../examples/lab/saved-command-review.json)
with the **Reader Practice** snapshot from the [saved reply workshop](saved-command-receipt.md).
The request is schema 1 and the new detached review is schema 2. This question
is not part of the question builder. It is read by the existing review panel
and CLI like other manually authored local questions.

~~~powershell
relaymap saved-command-demo --out "Reader Practice"
# Keep the printed snapshot SHA-256 separately and put it in $s.
relaymap evidence-review create "Reader Practice" examples/lab/saved-command-review.json --expected $s --out "Reader Review"
# Keep the printed review SHA-256 separately and put it in $r.
relaymap evidence-review verify "Reader Review" "Reader Practice" --expected $s --expected-review $r
~~~

Expect **2 recorded / 1 needs review**, with exit 2 for create and verify.
The IOS ARP card has saved result position 3 and native row 2, with six
nonempty field names. The NX-OS MAC card records two table rows without
selecting a row. The IOS routes card remains unselected and has no command
echo, raw body or native row. These cards never show a raw path or native
value, and a configured template is not proof that its execution generated
a specific row. Presentation hides address-like dataset labels; the kept
JSON retains exact operator inputs and is not anonymized. Other question
kinds can display saved values.

Supply an independently held snapshot SHA-256 at creation. To reopen,
supply the independently held review or snapshot SHA-256; use both when
available. The exact installed source-index and configured template hashes
remain part of the review. If they change, do not rewrite the stored
receipt; reopen in the matching environment or make a separate new review
with the original pinned source. A whole-project transfer uses the existing
[archive format](project-transfer.md). It carries the original saved replies,
not a redacted extract. Use only a private local folder and share only if
authorized for those replies.

Specify `"@unnamed"` only for a captured table with no label. Use `"default"`
only if that label appears in the saved evidence. Do not substitute one for
the other. Two equal labels do not establish one cross-device routing domain.

An invalid manifest stops before creation. A valid question can be
inconclusive without cancelling the others. An unlisted device is not queried
or auto-added. A question that would serialize more than 512 KiB is withheld;
it cannot qualify from an arbitrary sample. Narrow that question or use the
individual CLI view. Some returned normalized strings can identify your
network. Keep reviews of customer snapshots private.

## Verify after close or move

Keep the original snapshots and question file. Independently retain the
printed review SHA-256. If you also recorded the original snapshots' seals
outside the run folders, pass those digests explicitly.

~~~powershell
uv run --locked relaymap evidence-review verify runs/evidence-review runs/evidence-lab/after --before runs/evidence-lab/before --expected-review REVIEW_SHA256 --expected RUN_SHA256 --before-expected BEFORE_SHA256
~~~

Give the original snapshot directories, even if they have moved. Reopening
checks the saved question bytes, both supplied run anchors, regenerated view
and report. It never changes a file. An external review digest distinguishes
the exact saved project from a different internally consistent project.
An adjacent digest alone is not a signature or proof of time.
Any saved forwarding review that predates the strict RIB, interface owner, or FIB body audits must be
rebuilt from its original verified inputs. Other earlier review layouts
retain their exact reopen behavior.

- **0:** All questions reached their bounded recorded-evidence status.
- **2:** Files verified and review saved/reopened; at least one question still
  needs review. Open the report. This can be the expected result in the lab.
- **1:** Invalid inputs, missing files or failed integrity. Do not use the
  result until fixed.

RelayMap does not claim actual forwarding, hardware programming, equivalent
VRFs, policies, NAT, endpoint ownership, a service transaction or packet
delivery from these views.
