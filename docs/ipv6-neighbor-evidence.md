# Inspect a saved IPv6 neighbor cache

Use **ipv6-neighbor-evidence** to answer a question about one literal IPv6
address and one literal interface on one saved direct IOS-profile device.
The command verifies the snapshot and reconciles the whole supported raw
cache with the stored native rows. It never opens a device connection.
The IPv6 cache does not print a VRF in this layout, so RelayMap does not infer
one from the interface or join this report to the standalone IPv6 route display.

## Replay the fictional cache

From an installed RelayMap source checkout in PowerShell:

~~~powershell
$sample = "examples/ip-interfaces/ipv6-cache"
relaymap import "$sample/targets.json" "$sample/responses" --out "runs/IPv6 cache example"
$sha = (Get-FileHash -Algorithm SHA256 "runs/IPv6 cache example/snapshot.json").Hash.ToLowerInvariant()
relaymap ipv6-neighbor-evidence "runs/IPv6 cache example" edge-cache fe80::2 --interface Vl6 --expected $sha
relaymap ipv6-neighbor-evidence "runs/IPv6 cache example" edge-cache fe80::2 --interface Vl7 --expected $sha
relaymap ipv6-neighbor-evidence "runs/IPv6 cache example" edge-cache 2001:db8:10::2 --interface GigabitEthernet0/0/2 --expected $sha
~~~

Vl6 and Vl7 independently print the same link-local address with different
MAC values. Each exact address/interface pair retains its own native row and
one-based raw display line. Interface text is literal: Vlan6 is not substituted
for Vl6. The third line is incomplete and stays held. An imported file's local
time is not independently authenticated device time.

| Exit | Interpretation |
| --- | --- |
| 0 | One bounded recognized cache observation in this saved run. This is not a live neighbor test. |
| 2 | Missing, incomplete, unqualified, unsupported, earlier or ambiguous input. Read the reason and raw-audit witnesses where available. |
| 1 | Invalid query, missing file or failed snapshot/response integrity. |

The supported ASCII display requires its header, saved LF or CRLF termination
and exact native rows. Each local selection needs one nonambiguous unicast
MAC in a supported state. A duplicate, unsupported column, mixed parse or
late unsupported row cannot certify a previous match. The raw response is
not copied into the result. The audit bounds reported witnesses to 256,
reconciles every supported line and fails closed above its input limits.

The [Catalyst 9500 IOS XE 17.9 command reference, Table 41](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9500/software/release/17-9/command_reference/b_179_9500_cr/ip_addressing__services_commands.html)
provides a format reference. The narrow reader uses the existing local
optional ipv6_neighbors dataset. It does not change selected commands,
confirm an IOS XE variant, prove physical attachment, provide an IPv6 path
or establish operational reachability.
