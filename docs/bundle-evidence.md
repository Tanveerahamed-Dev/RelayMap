# Inspect the printed members of one saved logical bundle

Use **bundle-evidence** with an authorized saved IOS, NX-OS or EOS snapshot.
Supply one exact device name and the literal **Po** label from the display.
RelayMap visits only the original saved bundle input; it does not collect,
change a channel, add a device or estimate the link that traffic chose.

~~~powershell
relaymap import examples/lab/ios-bundle.json examples/lab/ios-bundle --out "runs/Bundle proof"
$pin = (Get-FileHash -Algorithm SHA256 "runs/Bundle proof/snapshot.json").Hash.ToLowerInvariant()
relaymap bundle-evidence "runs/Bundle proof" floor-bundle Po12 --expected $pin
~~~

The two members shown in the fictional **Po12** row are **Gi1/0/1** and
**Gi1/0/2**. The return includes native row 1, exact raw line 6, each
member's printed (P) marker and original reply pin. The selected group says
**SU / LACP** in the admitted display; this is only an observation of the saved
labels, not a test of both members, health, peer, throughput or traffic.

The IOS reader checks both declared counts and every group's exact native
projection before accepting one witness. The Nexus reader separately checks
the printed group ID, type, status and member labels. It recognizes complete local
LACP-shaped summaries with all selected members printed as (P), subject to
declared limits and compatible plain formatting. An unresolved/suspended
member, unknown state, repeated physical member, missing terminal newline,
count discrepancy or unsupported row or context withholds the result. This
does not establish that other valid IOS display variants are unreliable.

- **0:** One qualified recorded local bundle-member list, with an optional independently listed VLAN field.
- **2:** Earlier, absent, unsupported, unbound or contradictory saved evidence.
  No captured match does not mean a physical aggregate does not exist.
- **1:** Invalid literal scope or source/pin failure.

## Optional separate Nexus switchport evidence

~~~powershell
relaymap import examples/lab/nxos-bundle.json examples/lab/nxos-bundle --out "runs/Nexus bundle"
$sha = (Get-FileHash -Algorithm SHA256 "runs/Nexus bundle/snapshot.json").Hash.ToLowerInvariant()
relaymap bundle-evidence "runs/Nexus bundle" nexus-bundle Po17 --expected $sha --switchport port-channel17 --vlan 381
~~~

The actual saved Nexus display shows **Po17** with members **Eth1/17**
and **Eth1/18**. It does not print declared totals; the result leaves those
fields unreported rather than deriving device counts. The group **Po23** is
visible as routed context but does not qualify as a switched LACP bundle.
An exact reviewed pair of **Po17** and **port-channel17** can bring the
separate same-run switchport VLAN field into the result. Both proofs
stay visible. An unlisted VLAN or different name holds the combination.
This does not select a member, establish where a cable lands, or test
packet treatment, STP, control state or delivery.

The selected plain supported displayed flags are narrower than the device
command. On IOS, the optional switchport comparison permits only the exact
same literal displayed name. In NX-OS it permits the same-number short/long
bundle pair confirmed in [Cisco's corresponding NX-API/CLI summary examples](https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/port-channel-commands/).

See the [Catalyst 9300 IOS XE 17.13 EtherChannels guide](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-13/configuration_guide/lyr2/b_1713_lyr2_9300_cg/configuring_etherchannels.html)
and [Cisco's exact aligned continuation example](https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/220367-troubleshoot-etherchannels-on-catalyst-9.html).
These references establish narrow literal display examples. They do not
license guessing missing peer identity or physical port membership.

## EOS uses different totals and printed status markers

~~~powershell
relaymap import examples/lab/eos-bundle.json examples/lab/eos-bundle --out "runs/EOS bundle"
$sha = (Get-FileHash -Algorithm SHA256 "runs/EOS bundle/snapshot.json").Hash.ToLowerInvariant()
relaymap bundle-evidence "runs/EOS bundle" eos-bundle Po21 --expected $sha
~~~

The fictional **Po21** row prints **U / LACP(a)**, with **Et13/1** and
**Et14/1** marked **PG+** (native row 2, physical line 16). The captured
display has two rows, but prints one channel in use and one aggregator.
This dialect reconciles both totals to the shown **U** subset; **Po19** is
a captured down/fallback row, not a second qualified bundle. EOS does not
print a separate numeric group column in this layout. The reader compares
all admitted rows, not just the chosen channel, and holds an unmatched count,
unknown column, missing final newline or unsupported label/state. It does not
attach an EOS switchport, infer state on a member, or accept an IOS/Nexus
label mapping. The [Arista EOS 4.17.2F guide, PDF page 562](https://www.arista.com/assets/data/docs/Manuals/EOS-4.17.2F-Manual.pdf#page=562)
shows the `U`, `LACP(a)` and `PG+` vocabulary; RelayMap additionally
requires a supported saved column and indentation layout. This is not a claim
that every EOS release or valid command form is supported.
