# Reading the evidence

RelayMap 0.2 derives local tables from the original NTC rows in a verified snapshot. These are RelayMap's data projections. They do not describe an IP Fabric server database, API or private schema.

## Identities and addresses

`relaymap inventory RUN` lists observation groups. Limit output with `--table devices`, `components`, `interfaces`, `addresses`, `peers` or `identity_review`. The [binding tables](../relaymap/facts.py) identify the native NTC fields used per platform. Their tests check the declared template headers.

- The operator's label, login IP, observed hostnames and serials stay separate. Exact shared serials, names, interface addresses and login addresses observed on another device are review candidates. No observation authorizes a new connection. RelayMap does not merge identities by serial alone.
- The device version's serial set is distinct from module serials. Junos chassis serial observations are accepted separately. Sparse component lists are preserved without assuming they align positionally.
- Interfaces from different commands remain individual observations. Source words are retained. Missing masks stay unknown, and a bare IP is never assigned a fabricated prefix. An address on a device is not necessarily reachable or suitable for login.
- BGP state and received-prefix counts remain separate. Numeric counts cannot justify a fabricated textual neighbor state. The EOS, Cisco, Junos and other bindings use their respective templates.

A factual row carries a device, dataset, one-based source row and SHA-256. The report can open the underlying parsed evidence. The SHA-256 identifies the stored command response. Preserve the run folder if raw text review is required.

## Neighbor and route paths

```powershell
relaymap path runs/change-lab/before floor-02 lab-01
relaymap path runs/change-lab/after floor-02 lab-01 --one-sided
relaymap explain runs/change-lab/before border-01 198.51.100.55
```

**Neighbor path** returns one shortest chain of matched directional observations, requiring both ends and exact port labels by default. A separately captured LLDP summary can supply a missing local port only when a unique row agrees on both the reported name and remote port. Disagreements are excluded from the path computation. A one-sided path is explicitly labeled. Neither path proves a VLAN, service or reachability.

**Route lookup** selects every longest matching prefix in the captured IPv4 table. A missing table, missing routing instance or missing next-hop interface observation stops that branch with an explanation. The implementation uses each platform's [route fields](../relaymap/routing.py). A directly connected or local entry stops recursion even when the reported next hop is a local interface address. The resolver does not substitute a login address for an unobserved interface.

Multiple matching owners, conflicting scopes, repeated devices and cross-VRF next hops remain unresolved. An unnamed scope may mean different things on two devices. The default bound is 16 hops and 256 candidate branches. Equal prefixes are candidates only. The model does not establish the active FIB, recursive tunnel behavior, ACLs, NAT, policy-based routing, return paths or packet delivery.

### Earlier input to a completed legacy branch

For an otherwise complete ordinary `explain` result in a continued
offline Files run, an earlier **selected** RIB row or next-hop owner
holds the result (exit 2). The matching model branch remains visible.
The optional `saved_authority` section locates the earlier roles by
branch, step, exact device and table, native ordinal, reply digest and
recorded predecessor. A different, unselected earlier device is not a
hold. This is separate from existing holds for unclear routes or
owners. The same hold applies to a complete branch in a saved offline
Files recovery without a selective refresh. This includes recovery of
a continuation with an actual retained device record. The interrupted
plan ID identifies the outer recovery; it is not a seal. A role copied
from an earlier recovery keeps its own recorded snapshot and device
record digests. This review does not reopen that parent. A role newly
completed in the interrupted plan has no such predecessor seal or
copied record digest. Use the stronger
review below to read the exact receipts. Neither model verifies a common
routing domain, current forwarding or packet delivery.

### Follow the exact route and owner receipts

Add **--evidence** to inspect an IPv4 RIB hypothesis against a verified saved run:

~~~powershell
uv run --locked relaymap explain runs/change-lab/before border-01 198.51.100.55 --evidence --expected SHA256
~~~

Supply a SHA-256 kept outside the run folder. The optional expected digest is checked against the saved snapshot before analysis. Without it, RelayMap still replays and verifies its local evidence, but cannot confirm an external anchor.

- Each route step has a **route_receipt**. Each owner observation has a **receipt**, including its dataset, one-based parsed row, raw response SHA-256, recorded capture field and source snapshot. A mismatch or unavailable capture is not silently treated as current evidence.
- Origins are current, retained, continued, recovery or unknown. Current means this recorded run, not current network state. For an import, the time is processing time. The origin for an earlier snapshot is a verified reference in this run's metadata, not proof the original parent was independently reopened.
- Observations listed under **owners_in_other_scopes** explain why a different owner was not used. They are not participating evidence. A retained, excluded owner in another scope does not disqualify the supported branch by itself.
- **candidate** (exit 0) requires exactly one terminal RIB branch bounded by current, bound evidence with no unresolved step. Incomplete inputs, repeated alternatives, branch cutoffs and participating earlier observations return **inconclusive** (exit 2) with named reasons. The possible branch can still be inspected.
- Even a **candidate** does not prove the active FIB, forwarding action, cross-device VRF identity, policy, or packet delivery. The original **explain** output remains available without the flag.


### Check a separate return hypothesis

Use **route-pair** only when you can declare both routing devices, their exact
routing-table labels, and the two IPv4 addresses. Use `'@unnamed'` for the
literal unnamed table; it is not an alias for a named `default` or `global`.

~~~powershell
uv run --locked relaymap route-pair runs/evidence-lab/before border-01 203.0.113.42 core-01 198.51.100.55 --source-vrf default --destination-vrf default --expected SHA256
~~~

In this lab, a forward RIB candidate reaches the declared core. The return
view is inconclusive because the next-hop interface scope is unconfirmed.
That is different from a verified drop or a failed service.

- `recorded_rib_pair` (exit 0): one fully bound, current RIB candidate in each
  direction, terminating at the declared opposite device and routing label.
- `inconclusive` (exit 2): at least one direction has an unresolved or
  conflicting prerequisite. The other direction can still have useful evidence.
- The two paths need not be reverses. A connected route can terminate without
  proving ownership of the endpoint IP, a shared VRF, per-flow policy, active
  FIB, NAT, service reachability, or delivery. The output lists those limits.

## Scoped IPv4 endpoint evidence

Use the existing broad **locate** command to review independent IP and MAC observations. Use **both** scope flags to ask a narrower question about one saved Cisco IOS-family device and one VLAN:

~~~powershell
uv run --locked relaymap locate runs/change-lab/before 192.0.2.1 --scope-device floor-01 --scope-vlan 10 --expected SHA256
~~~

A scoped candidate requires a current dynamic Internet/ARPA input on the literal local VLAN interface and one exact learned destination label for the same MAC and VLAN, plus strict reconciliation of both stored response files. The command reads no devices. It verifies the saved snapshot and optionally a separately kept SHA-256 before analysis. Physical line numbers are one-based, distinct from one-based parsed rows, and refer to the exact response identified by the displayed digest. A CLI import time is when RelayMap processed the file, not when the device made its observation.

| Result | What to do |
| --- | --- |
| **scoped_candidate** (0) | Follow the two raw-and-parsed witnesses. A port-channel remains a logical label. No physical attachment, VRF equivalence, VLAN forwarding or service reachability is proved. |
| **no_captured_match** (2) | The supported, verified local tables contain no matching observation for this question. The endpoint could still exist. |
| **partial**, **unknown**, **ambiguous** or **unsupported** (2) | Read the table and audit reasons. Missing, older, incompatible, excess, conflicting and unsupported data are distinct. A parsed result is available separately from its raw qualification. |
| **Error** (1) | Correct the scope or restore the original input. Do not use results after an integrity failure. |

The strict audit is deliberately narrower than the existing parsers. It can withhold a valid but unrecognized output format. A prompt, incomplete body, unexplained column or row, broken count or disagreement between raw and parsed rows is not silently ignored. These two saved tables do not establish future device state, network-wide visibility or that observers were simultaneous. No raw response text is displayed. At most 256 relevant row witnesses per table are displayed; the total and truncation indicator are kept, and a truncated projection cannot qualify.

## Changes

`relaymap compare BEFORE AFTER` gives exact multiset deltas with duplicate rows retained. `relaymap changes BEFORE AFTER` gives an additional comparison by the declared login endpoint with the [explicit timer field list](../relaymap/changes.py). A label rename at the same endpoint is identified separately. Changed platform, connection binding or observed serial set prevents an automatic device-to-device comparison.

To check the exact input for each role in one command, supply both independently
retained snapshot SHA-256 digests, once each. Use 64 lowercase hexadecimal
characters per digest. Get `$beforeDigest` and `$afterDigest` from the trusted
record of the snapshots you intend to compare, not from the folders you have
selected for this comparison.

~~~powershell
uv run --locked relaymap compare "runs/Before" "runs/After" --before-expected $beforeDigest --after-expected $afterDigest
uv run --locked relaymap changes "runs/Before" "runs/After" --before-expected $beforeDigest --after-expected $afterDigest
~~~

Neither command prints a comparison if the pair is incomplete, a digest does
not match, or a snapshot cannot be verified. Commands without the two flags
keep their existing behavior. With a valid pair the JSON and exit meanings
are unchanged, including exit 2 with a comparison that needs review. A usage
error can also return exit 2 without JSON. The result does not record whether
you used the flags. Keep the exact invocation and the trusted digests if you
need to show which exact inputs you checked.

The flags check the inputs for the given Before and After roles. They do not
prove capture order, grant access, prove current device state, or approve a
change.

If either dataset is unavailable, the result is lost coverage, gained coverage or unknown. A missing observation does not become a removed physical link. Row counts are exact. The paired report limits previews to four changed rows per side. Follow **View before** or **View after** for full parsed tables.

A completed transaction copied from a recovery is not a new observation. If
either compared side uses such a copy, the comparison holds the affected
device or dataset as `continued_evidence`. It does not increase the changed
or unchanged count. The held record identifies the recorded recovery
snapshot and digest for each affected side, plus the original reply hashes.
This is a source reference, not evidence that the recovery was independently
reopened during comparison. Fresh datasets on other devices still compare.
The existing selective refresh result `not_refreshed` remains separate.

A previously saved detached changes review may have counted copied inputs as
current. Exact verification rejects a review that no longer reproduces.
Keep the original files and independent pins. Build a new review from those
verified snapshots in a different folder. Do not overwrite either snapshot
or the earlier review. No saved comparison establishes live state.

## Relationship to the reference

Relevant public product concepts include [discovery and address ownership](https://docs.ipfabric.io/latest/overview/How_Discovery_Works/CLI_discovery/), [serial number handling](https://docs.ipfabric.io/latest/IP_Fabric_API/serial_numbers/), [snapshot changes](https://docs.ipfabric.io/latest/IP_Fabric_GUI/management/changes/) and [intent verification](https://docs.ipfabric.io/latest/IP_Fabric_API/intent_verification_rules/). The local implementation is independently tested. No behavior equivalence or vendor qualification follows from those references.
