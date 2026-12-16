# Follow a saved reply to its reader configuration and native rows

Inspect one exact selected fixed dataset in one independently pinned
RelayMap Files snapshot. No network connection or device command
starts. A displayed command is a catalog label on the saved response.

## Work through a fictional saved reply

The demo combines stock RelayMap fictional inputs. It uses the saved
lab replies for the IOS and NX-OS profiles. It combines the existing
fictional IOS XR version reply and the stock XR tables for the same
lab label. These edited teaching replies do not represent one captured
time or a real device survey. Do not use customer data or credentials.

From a local folder with a compatible installed RelayMap launcher:

~~~powershell
relaymap saved-command-demo --out "runs/Reader Practice"
$s = (Get-FileHash -Algorithm SHA256 "runs/Reader Practice/snapshot.json").Hash.ToLowerInvariant()
relaymap saved-command-receipt "runs/Reader Practice" floor-01 arp --expected $s --native-row 2 --report "Reader receipt.html"
~~~

1. The import returns 15/15 accepted, totaling 35 native rows in three
   selected lab devices. Keep the exact snapshot SHA separately.
2. Inspect ARP in the IOS saved profile. The raw file index is 0 and
   the one-based result position in that device's journal is 3.
   Rehash the fictional reply at runs/Reader Practice/raw/0-arp.bin.
   It must match the saved reply's SHA, not the SHA in the template
   card. A match does not authenticate a device, author or time.
3. The installed reader card shows the independently checked local
   source index and ordered configured template digests. Its upstream
   index line refers to catalog metadata, not a line in the reply.
   RelayMap may apply additional checks, readers or finishing steps.
   This is not a per-row execution trace or historical binary proof.

   The code distinction is observable. In a separate stock fictional
   vEdge example, the guarded printed control-connections reader took
   a specialized native path without calling the configured TextFSM
   template. The standard saved layout did call that template. Both
   looked up the same configured resource, but their native field sets
   differed. This does not change what the three Cisco examples prove.
4. Read two accepted native rows. In selected native row 2, check the
   names of fields with a nonempty stored value. The viewer omits the
   values. Its one-based native ordinal is not a physical source line.

Try two further selections on the same saved snapshot:

~~~powershell
relaymap saved-command-receipt "runs/Reader Practice" floor-01 routes --expected $s
relaymap saved-command-receipt "runs/Reader Practice" metro-01 routes.red --expected $s
~~~

The first key exists but was not selected in this example. It has no
recorded command echo, body or row. The second is parameterized; this
fixed inspector does not replace it with the base table or an example
scope. For actual gated named-scope receipts, see the
[saved feature plan](saved-discovery-call-chain.md).

| Fixture | Five recorded fixed keys | Native row counts in selection order |
| --- | --- | --- |
| IOS, separately observed IOS XE advisory | version, interfaces, arp, mac, lldp | 1, 3, 2, 3, 1 |
| Explicit IOS XR | version, vrfs, ip_interfaces, arp, bgp_vrf_summary | 1, 3, 3, 3, 2 (BGP table groups, not peers) |
| Explicit NX-OS | version, interfaces, arp, mac, routes | 1, 2, 6, 2, 2 |

[Why this plan?](feature-plan.md) explains the separate IOS XE advisory
and actual selection. [Command sources](command-sources.md) gives build
and catalog provenance beyond one exercised receipt. The table does not
qualify controllers, FTD or other releases and does not establish
forwarding or compatibility in actual networks.

## Inspect in the application window

In an authorized local RelayMap desktop, open **Evidence review…**
and choose **Inspect a saved reply…**. The inspector can prefill the
review's currently typed folder and digest. It must not infer a digest
from the stored file. Enter the exact device and dataset and, if
required, a one-based native row. Use **Read saved receipt** before
reading the separate saved reply, configured reader and native fields
tabs. Editing a selector clears the older results. Close this inspector
to return to the same review; it does not save or launch a review.

The native controller and shared verification path are tested on
fictional inputs. Actual visible native Windows launch and use require
the separate desktop qualification. The CLI and static HTML can be used
without claiming a native display pass.

## Output scope

Exit 0 is a qualified current saved receipt. Exit 2 is a valid selection
without sufficient evidence. A bad required digest or unsafe output
fails. Earlier, recovered, unsupported, missing, failed or skipped
inputs never become current native rows.

The optional HTML shows the same result outside the sealed snapshot in
a new local file. POSIX requests owner-only mode; on Windows access
follows the destination folder's permissions. JSON contains selected
operator labels. Neither output promises anonymization or authorizes
sharing.
