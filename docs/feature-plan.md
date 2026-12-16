# Why this saved feature plan?

Use **why-plan** to separate three facts when reading a saved run:
the inventory/profile decision, the recorded command selection, and the
table evidence needed by a feature. RelayMap does not start a session,
add a command or infer a new device in this view.

## Follow one device

Build or open the [bundled evidence lab](evidence-lab.md). Try these local
queries. Use the SHA-256 of the corresponding run if you kept it separately.

~~~powershell
relaymap why-plan "runs/evidence-lab/before" floor-01 endpoint
relaymap why-plan "runs/evidence-lab/after" floor-03 endpoint
relaymap why-plan "runs/evidence-lab/before" border-01 ipv4-rib --vrf default
~~~

- In the first case the recorded device uses the Cisco IOS profile. The
  saved version bytes independently report IOS XE. The family is an
  **advisory observation**, not the decision that authorized the two
  endpoint inputs. The ARP and MAC table receipts contain accepted native
  rows. Use **locate** with a specific device and VLAN for a scoped join.
- In the second case the device is listed, but the ARP source is missing
  from this saved follow-up. An accepted MAC table does not substitute for
  ARP. A missing or rejected table does not mean an empty table.
- For the IPv4 RIB case, the feature needs observed route and interface
  inputs. A literal named saved table has a separate prerequisite. A
  route-count limit applies only where it was selected. If the earlier
  decision did not permit the next stage, the later stage is **not evaluated**,
  not an independent failure.

## Read the fields

| Step | Evidence |
| --- | --- |
| Selection | Declared platform, effective profile, selection mode, accepted version match if required, and exact saved version receipt. An unaccepted match remains a candidate, not an authorized follow-up. |
| Planned table | A literal saved plan choice, guarded prerequisite, or no selected table. Conditional options are not commands already sent. |
| Recorded attempt | Phase and delivery fields distinguish attempted, skipped, refused and unavailable evidence. For a file import the recorded time is processing time, not device time. |
| Accepted native rows | Row count and raw response SHA-256; a recognized empty result is different from a missing or failed input. Retained/continued/recovery results remain separate from current saved-run evidence. |
| Feature interpretation | Native eligibility is not an actual relationship, VLAN attachment, FIB, routing-domain equivalence, route policy or packet delivery. |

Use **--vrf** only for **ipv4-rib**. Use the exact label present in the
saved result or quote **'@unnamed'** for literally unnamed evidence.
The literal base labels **default** and **global** are not instructions
to issue a named-VRF command. Omit the argument to review the ordinary
base input without implying an exact routing scope.

**Exit 0** means the selected feature inputs are recorded and bounded in
the verified run. **Exit 2** means the review is valid but inputs or
requirements are unresolved. **Exit 1** means invalid input or failed
integrity. Read the reason codes rather than counting only commands
with output.

To keep this check with other questions, use **feature_plan** in a
[saved evidence review](evidence-review.md).


## Open a private saved decision report

Use a new local report filename and the independently retained snapshot
SHA-256. The HTML shows the selected goal and scope, declared and saved
profile decision, prerequisites, and exact recorded outcome in separate
sections. It displays existing catalog choices as historical text, not
a command to run. An advisory family, an unaccepted version reply or an
unreached conditional task cannot authorize a feature plan.

~~~powershell
$b = (Get-FileHash -Algorithm SHA256 "runs/evidence-lab/before/snapshot.json").Hash.ToLowerInvariant()
$a = (Get-FileHash -Algorithm SHA256 "runs/evidence-lab/after/snapshot.json").Hash.ToLowerInvariant()
relaymap why-plan "runs/evidence-lab/before" floor-01 endpoint --expected $b --report "Recorded endpoint plan.html"
relaymap why-plan "runs/evidence-lab/after" floor-03 endpoint --expected $a --report "Held endpoint plan.html"
~~~

The saved output records profile decisions and source receipts only.
A missing raw reply is different from a recognized empty table. A
recorded result ordinal is not a physical source line. An earlier
recording does not become current because it appears in a saved report.
No internet, live authentication, discovery, execution or product-wide
coverage is implied. The optional report preserves the usual JSON output.
Its containing folder sets Windows access, so take care before sharing
private labels and input digests.


Use the [saved discovery call-chain walkthrough](saved-discovery-call-chain.md)
to trace the exact RelayMap source functions and run independent BLUE,
RED and AMBER saved prerequisite cases. It is not an account of a
vendor appliance's private discovery algorithm.
