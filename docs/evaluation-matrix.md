# RelayMap evaluation matrix

This matrix reports tested behavior of RelayMap's offline evidence features.
It does not certify parity with a commercial digital twin or a device version
outside the fixtures and bindings listed here.

| Capability | Demonstrated here | Boundary / next acceptance |
| --- | --- | --- |
| Load saved replies | Six listed devices in the change lab. Original CLI bytes, parsed observations and a verifiable saved run. A moved run reopens in another process. | A saved import is not a live session. No new sessions or targets are part of this evaluation. |
| Identify a family | An explicit IOS XE header can yield a family observation in the unchanged Cisco IOS inventory profile; mixed, malformed or insufficient evidence is withheld. | A reported family does not authorize follow-up commands. Further releases need matched captures. |
| Explain feature selection | The [saved feature plan](feature-plan.md) separates declared/effective profile, optional family evidence, guarded task choices and recorded input coverage. | Never schedules a command; an unmet earlier prerequisite makes a later decision not evaluated. |
| Check a reviewed denominator | The [coverage census](coverage-census.md) keeps every explicit native input position, even if excluded, absent, not attempted, failed or retained. | A complete declared census cannot certify an unlisted fleet or service. |
| Normalize native rows | Interface, address, component and peer facts retain the device, dataset, one-based native row, digest and origin. Evidence on an earlier or later page can prevent qualification. | Controller projections have separate readers. Missing masks, context and unsupported facts stay unknown. These examples do not cover all vendor tables. |
| Relate ARP and learned MACs | One current IOS-family device, IPv4 address and explicit VLAN can produce a raw-reconciled learned label. Hidden columns, earlier observations and oversized or ambiguous results are withheld. | No direct attachment, common remote L2 domain, edge role, VRF equivalence or VLAN forwarding claim. |
| Explain adjacency | Both directions of an observed CDP/LLDP port pair bind to their saved results. Inherited or one-sided rows cannot replace a current direction. | Recorded neighbor observations are not a test of physical wiring, VLAN continuity or service. |
| Explain recorded IPv4 routes | A bounded one-way RIB trace retains prefix, next-hop owners and source runs. A separate paired query can qualify asymmetric captured routes, or hold one direction. | Active FIB, NAT, ACL policy, cross-device routing domain equivalence, service and delivery are separate. Full multi-device IPv6 and application modelling are not established here. |
| Corroborate recorded FIB rows | One current, unique Nexus RIB branch and selected per-hop FIB rows agree for the same destination, exact captured scope and native attributes. Qualified results also require raw RIB, owner and FIB audit provenance. | Does not establish active ASIC state, policy or return, and unknown IOS routing context is withheld. |
| Compare scoped cross-vendor endpoint evidence | [NX-OS and EOS saved replies](vendor-endpoint-evidence.md) independently associate one printed ARP context, IPv4 address and VLAN with one qualifying FDB label on the same saved device. The report keeps each literal label and source row. | The FDB does not carry a VRF. Unprinted context, raw conflicts and earlier evidence hold. Shared IP or MAC values do not join devices. |
| Model one ACL decision | A [single reviewed saved IOS XE ACL](ipv4-acl-evidence.md) separates first match from implicit denial, and unpinned advisory from exact-file review. | No installed policy, device identity, attachment, NAT, live forwarding or endpoint transaction is established. |
| Observe an IPv6 cache | One [IPv6 address and literal interface](ipv6-neighbor-evidence.md) yields an audited cache witness. A duplicate address on two interfaces can produce different local values. | VRF stays unknown. No live state, route/neighbor join, physical attachment or packet outcome. |
| Observe multiple saved platforms | The [capability matrix](observed-capability.md) separates declared, exercised and older direct bindings from separate controller projections. | Report only the explicitly supplied verified data; alias labels and declared but unexercised templates do not add proof. |
| Review one IPv6 route table | An [explicit saved IOS XE default RIB display](ipv6-rib.md) binds the exact longest-prefix witnesses to physical lines, preserves separate via/interface and holds unsupported input. | Does not join devices or prove a VRF, interface zone, FIB, routing policy or delivery. |
| Compare snapshots | Unavailable inputs remain lost coverage. Different nonempty observed serial sets withhold automatic comparison at the same declared endpoint. | A missing row does not prove physical removal. A successful diff does not claim unchanged network state. |
| Create and reopen a local review | Multiple independently scoped questions, a native review window and local page, and exact re-verification against original saved runs. | No centralized state, multi-user access control or cloud platform is tested by this project view. |
| Install and use offline | Main example page opens from an extracted folder without Python. Separate-process CLI and installed Linux wheel checks. Hash-pinned Windows x64 Python dependency kit available for an existing interpreter. | Native Windows GUI or EXE verification and physical equipment trials are distinct gates. |

## Measure one operation

In a controlled Linux fixture, one IPv4 route explanation over 100,000 saved
rows used 196 verified gzip page loads instead of 294. The selected route
still pointed to exact native row 100,000. The median of three warm measured
runs on the same host went from 1.142 s to 0.623 s. This measures the stored
route scan, not snapshot import, live collection, Windows speed or appliance
throughput.

Before applying the optimization, an independent check compared 52 paired
CLI results, including stdout, stderr and exit status. Named scopes,
backup-only outcomes, duplicate candidates, bounds and prior-run evidence
kept the original behavior. A review can also reuse an exactly repeated
question during one verified build. Indices, scopes and limits remain in the
key; there is no result cache across builds or snapshots.

## Try it without changing a network

Use the [five-minute operator acceptance card](operator-acceptance.md) for
an independently scoreable replay and separate Windows qualification.

1. **Open.** Build the three bundled runs from the [evidence lab](evidence-lab.md),
   or open the provided example. Compare Before, After and Selective.
2. **Trace.** Find the IOS-family receipt and the normalized Vlan10 address.
   Follow the 192.0.2.1 ARP/FDB result to the local device and VLAN. Confirm
   that the learned label is not presented as direct attachment.
3. **Change one condition.** Compare Before with After. The RIB answer changes
   while the local endpoint candidate remains. Compare Before with Selective.
   Seeing the same older evidence does not make it current.
4. **Reopen.** Create a [saved evidence review](evidence-review.md), retain the
   printed review digest separately, move the review folder, and verify
   it with both original runs. Exit 2 is expected for the sample: the files
   match and some questions require review.
5. **Check refusal.** Work only on a disposable copy. Change one saved byte
   and confirm that integrity verification rejects it. Restore from the
   untouched copy.

For a production pilot, predeclare the exact OS releases, approved selectors,
coverage expectations and review criteria. Compare saved evidence with
independent observations under the same scope and time. Report missing,
conflicting and stale evidence separately. A matched example cannot
establish parity for the rest of the product.
