# Compare Cisco routing and forwarding observations

Open **Forwarding demo → Run example** in Windows. Choose **distribution**, enter `198.51.100.5` in **Destination IPv4**, then choose **Compare**. Routing and forwarding each have two paths. Open the row links on either side. The two routing rows correspond to separate next hops in one forwarding row. Inspect both module records for each interface.


The report shows observations from the routing information base (RIB) and forwarding information base (FIB). The lookup uses local evidence only. It sends no packets and never contacts a returned next hop.

## Try the four cases

| Device and destination | Input | Expected result |
| --- | --- | --- |
| `distribution` · `198.51.100.5` | `fib` | The /24 and both next-hop and interface pairs agree. Two slots report the same rewrite for each matched adjacency. The adjacency display has no routing-instance label. |
| `distribution` · `198.51.100.221` | `fib` | The RIB selects a /24. The FIB has a more specific /25 with a Drop token and Null0. The lookup keeps both prefixes. |
| `distribution` · `203.0.113.85` | `fib` | The /24 is common to both displays. The reported next hops differ. An asterisk appears in the forwarding display, and the slot rewrites differ. The meaning of the mark is unverified. |
| `edge` · `198.51.100.5` | `fib` or `cef_detail` | The selected next-hop IP agrees. The route does not state its interface. The unlabelled routing context and missing interface remain unknown. |

The [branch input](../examples/forwarding/responses/branch/cef_detail.txt) advertises four prefixes and stops after three. Select **branch** in the coverage table to inspect the stored counts. Its detailed CEF selection is unavailable. There is no fallback to another table. All seven [local inputs](../examples/forwarding/README.md) are simulated. The demonstration parses six of seven selections for 27 rows. Its five forwarding-related selections include four accepted inputs. The remaining two selections are ordinary routing displays.

The browser’s **Save lookup JSON** button downloads the comparison for one destination. **Export coverage CSV** exports the filtered selection list. Keep both private when working with actual network data.

## Reproduce from a checkout

Choose new local output folders. For a portable build, replace `uv run --locked relaymap` with `.\RelayMap-CLI.exe`. These are local application commands.

```powershell
$run = uv run --locked relaymap forwarding demo --out runs/forwarding | ConvertFrom-Json
uv run --locked relaymap forwarding coverage runs/forwarding --expected $run.sha256
uv run --locked relaymap forwarding lookup runs/forwarding distribution 198.51.100.5 --expected $run.sha256
uv run --locked relaymap forwarding lookup runs/forwarding distribution 203.0.113.85 --expected $run.sha256
uv run --locked relaymap forwarding lookup runs/forwarding edge 198.51.100.5 --table cef_detail --expected $run.sha256
Invoke-Item -LiteralPath .\runs\forwarding\report.html
```

The demo, coverage and the last two lookups return 2 to call attention to gaps or differences. The first distribution lookup returns 0 for agreement on that destination. Its result does not certify any other prefix or device. An invalid input, changed digest or ambiguous forwarding-table choice returns 1. Supply `--table` when both available reader types were selected, even if a reply failed.

### Review a completed continuation

Use the pinned `forwarding coverage` or `forwarding lookup` command above
when inspecting a continued run. A copied device is `continued`. Its
recorded recovery snapshot ID, digest and copied device-record digest
remain separate from the selected RIB, FIB and adjacency reply digests.
Coverage returns 2 when a selected forwarding table is earlier, even if
its saved reply parsed. Lookup keeps the earlier match or difference for
inspection and returns 2 with `earlier_or_recovered`. Those values do not
establish new observations. Current means assigned to this saved run,
not observed on a live device. Refresh-retained and recovery-only bases
are also earlier, as before.

The sealed snapshot's historical HTML is not rewritten, so it can retain
its prior local comparison label. Do not use that label to judge origin.
Use the pinned CLI review for this check. The separate `forwarding path`
command still checks all participating receipts and their origins.

## Corroborate a saved directional route

Use `forwarding path` when you already have a unique, saved IPv4 RIB
candidate and an explicit local FIB selection for each participating device.
This is different from the single-device comparison above.

~~~powershell
uv run --locked relaymap forwarding path runs/forwarding distribution 198.51.100.5 --vrf default --select distribution=fib --expected SHA256
~~~

This example can hold because the local table has competing paths and there
is not one qualified direction to corroborate. A local match is valuable,
but it does not validate every hop. To request a separate saved FIB table,
repeat `--select exact-device-name=fib` for that device. Nothing is sent to it.

**Recorded RIB/FIB path** (exit 0) means one recorded directional RIB branch
whose individual local FIB results align. The supported positive shape uses
Nexus RIB label `default` and FIB label `default/base`. Each hop uses the
**original destination**, not its next-hop address. The receipt independently
checks native RIB/FIB row indices, prefix, next-hop or terminal action,
interface, digest and recorded origin. The FIB row number need not match
the RIB row number. The strict Nexus RIB audit also reconciles all printed
sections, declared unicast best-path counts and row order in the saved
response. The FIB audit separately reconciles all printed paths,
continuations and markers, and refuses an unterminated or unrecognized
display. The resulting receipts locate each selected route and FIB path by
exact line. Accepting a complete-looking local file still does not prove
that the device emitted every line.
A malformed or unknown raw layout cannot qualify even when the basic
parser extracted the expected rows. At an intermediate device the review
also reconciles expected owner rows against selected current Nexus brief or
detailed interface bodies. A hidden duplicate primary or unknown address
layout cannot be ignored. The audit is limited to 64 such saved tables and
32 MiB. It does not search other devices or prove address uniqueness beyond
the audited saved evidence.

**Inconclusive** (exit 2) includes earlier observations, unlabelled IOS CEF,
missing selections, different prefix/action/next hop/interface, ambiguous
alternatives, unlabelled or inconsistent adjacency observations, unsupported
routing contexts, contradictory native next-hop interface details or unverified terminal tokens. A more specific reported
Drop or Null0 is a difference to review, not an observed packet loss result.
Exit 1 means there is an argument or integrity error.

No view establishes the active ASIC, physical adjacency, equivalent routing
domains, policy, NAT, return path or actual delivery. To repeat this question
with other exact assumptions, use `fib_path` in a local
[saved review](evidence-review.md).

### Try a qualified synthetic pair

~~~powershell
$fixture = uv run --locked relaymap forwarding path-demo --out "runs/Nexus fixture" | ConvertFrom-Json
uv run --locked relaymap forwarding path "runs/Nexus fixture" fabric-a 198.51.100.74 --vrf default --select fabric-a=fib --select fabric-b=fib --expected $fixture.sha256
~~~

The two-device fixture is fictional. The source's recorded route and local
FIB match the **destination** /24. The first FIB also contains a deliberately
different /32 for the next-hop address. Do not substitute that address
for the original destination. At the second device the selected /24 is
direct in the RIB and has the matching attached FIB action. Inspect the row
pairs: RIB row 2/FIB row 1, then RIB row 1/FIB row 2. The report gives no
adjacency, ASIC, return path or packet-delivery conclusion.

## Exact operations and source evidence

Each selection is optional. The key in the first column is local to RelayMap. No extra operations are appended automatically. Review the [inventory](../examples/forwarding/inventory.json) with `relaymap plan` or use **Command sources** before choosing live collection. The [pinned template catalog](command-sources.md) links every selected column to its declaration.

| Local profile and dataset | Fixed CLI | Evidence |
| --- | --- | --- |
| `cisco_ios` · `fib` | `show ip cef` | [Cisco Express Forwarding example](https://www.cisco.com/c/en/us/td/docs/ios/ipswitch/configuration/guide/convert/ips_cef/cef_basic_config.html) and [NTC samples](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_cef) |
| `cisco_ios` · `cef_detail` | `show ip cef detail` | [Cisco IP Switching commands](https://www.cisco.com/c/en/us/td/docs/ios/ipswitch/command/reference/isw_book/isw_s1.html) and [NTC detailed samples](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_cef_detail) |
| `cisco_nxos` · `fib` | `show forwarding ipv4 route` | [Nexus 3000 example](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus3000/sw/unicast/7x/b_Cisco_Nexus_3000_Series_NX-OS_Unicast_Routing_Configuration_Guide_Release_7_x/b_Cisco_Nexus_3000_Series_NX-OS_Unicast_Routing_Configuration_Guide_Release_7_x_chapter_010001.html), [Nexus 3600 example](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus3600/105x/configuration/unicast/cisco-nexus-3600-switch-nx-os-unicast-routing-configuration-guide/m-configuring-unicast-rib-and-fib.html) and [NTC forwarding samples](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_forwarding_ipv4_route) |
| `cisco_nxos` · `forwarding_adjacency` | `show forwarding adjacency` | [Cisco Nexus adjacency verification](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/93x/unicast/configuration/guide/b-cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide-93x/b-cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide-93x_chapter_01111.html), [command reference](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/show/b_n9k_show_commands_1063/m_f_showcmds.html) and [NTC adjacency samples](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_forwarding_adjacency) |

The detailed IOS request matches the exact 8.2.0 CLI rows at [IOS 185](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE 202](https://matrix.ipfabric.io/8.2.0/family/200121755). The other three have separate Cisco command evidence without an identical CLI row in the reviewed associated family tables. This comparison establishes spelling only. Firmware support, production authorization and appliance equivalence are **not verified**.

For a routing comparison include the ordinary [routes selection](catalog.md) on the same device. Select SSH or the existing [Nexus ASCII adapter](vendor-api.md) as appropriate to your reviewed equipment. File import expects one `.txt` response per key under the device directory. The Cisco toolkit format is outside this workflow. Full displays can be large. [Route-count limits](route-limits.md) protect their specified routing selections only. These four additional reads have the ordinary byte and time bounds. The application cannot predict their cost from an unrelated routing summary.

## What the checks mean

- The reader requires a supported heading, well-formed addresses and masks, and a one-to-one mapping from every printed path to the actual template values. It preserves duplicates for review where the source permits multiple observations. Two occurrences of the same FIB prefix outside a recognized continuation are ambiguous. The reader refuses the whole table on a failed check.
- A label-free IOS table is compared only with unlabelled routing records. The supported Nexus forwarding layout must identify `default/base` and uses only `default` RIB rows. Named tables and other forwarding contexts are excluded. A label-free input does not establish its actual routing instance. A file’s intended source cannot be authenticated from its heading.
- Each side independently selects the longest matching prefix. The comparison accounts for path multiplicity, actions, next hops and interface spelling. Cross-VRF next hops, tunnel or segment metadata and an absent interface can leave the result unresolved. A maximum of 256 candidate paths or matching adjacency rows applies to each comparison. Exceeding that limit withholds the affected set.
- An adjacency requires the same next-hop address and exact interface text. Multiple slots remain separate. Duplicate observations for one slot, different rewrites or an unmatched pair require review. There is no interface-name expansion or inferred MAC, session or discovered device.
- The collector retains the original CLI bodies for accepted and parser-refused responses. The displayed counts and Nexus row markers are separate RelayMap evidence, rechecked during replay. A marker stays bound to the displayed prefix during comparison and [history](history.md). The Changes view lists up to eight sample prefixes per side when markers change. A different row order alone need not change the normalized digest.
- A brief display can end at a valid row without a detectable truncation marker. Detailed layouts are intentionally narrow. Unsupported headers, recursive dependencies, unrecognized flags, partial slot sections, mixed scopes and mismatched counts can make a table unusable. No result proves ASIC installation, packet delivery, return routing or live state.

## Audit the source locally

[The independent verifier](../tests/verify_forwarding_sources.py) checks six exact page hashes, matrix entries, parser fields, original token positions and complete fixture outcomes. Save the six Cisco pages linked in the table as `cef-example.html`, `cef-reference.html`, `n3k-route.html`, `n3600-route.html`, `n9k-routing.html` and `n9k-reference.html`, respectively. Use the Git revision and family-page directory in the [catalog instructions](command-sources.md#rebuild-the-index-offline).

```powershell
uv run --locked --with PyYAML==6.0.3 python -m tests.verify_forwarding_sources OFFICIAL_DIR NTC_REPO MATRIX_DIR
```

Ten complete files matched all 210 expected rows. Eight were refused. Five detailed responses contained fewer rows than their advertised totals. One display reported disabled CEF. A Nexus routing display contained three prefixes with host bits set. A Nexus adjacency file ended with two slot headers without the corresponding tables. The [transmission tests](../tests/test_forwarding_wire.py) use local simulators only. The [behavior tests](../tests/test_forwarding.py) include scope isolation, changed bytes, conflicting slots, paging, marker changes, retained evidence and recovery.
