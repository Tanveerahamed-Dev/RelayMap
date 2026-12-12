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

## Changes

`relaymap compare BEFORE AFTER` gives exact multiset deltas with duplicate rows retained. `relaymap changes BEFORE AFTER` gives an additional comparison by the declared login endpoint with the [explicit timer field list](../relaymap/changes.py). A label rename at the same endpoint is identified separately. Changed platform, connection binding or observed serial set prevents an automatic device-to-device comparison.

If either dataset is unavailable, the result is lost coverage, gained coverage or unknown. A missing observation does not become a removed physical link. Row counts are exact. The paired report limits previews to four changed rows per side. Follow **View before** or **View after** for full parsed tables.

## Relationship to the reference

Relevant public product concepts include [discovery and address ownership](https://docs.ipfabric.io/latest/overview/How_Discovery_Works/CLI_discovery/), [serial number handling](https://docs.ipfabric.io/latest/IP_Fabric_API/serial_numbers/), [snapshot changes](https://docs.ipfabric.io/latest/IP_Fabric_GUI/management/changes/) and [intent verification](https://docs.ipfabric.io/latest/IP_Fabric_API/intent_verification_rules/). The local implementation is independently tested. No behavior equivalence or vendor qualification follows from those references.
