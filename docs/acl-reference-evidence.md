# Distinguish a saved ACL name reference from a modeled ACL

The **acl-reference** command verifies a literal interface-level ACL name
printed in one saved IOS IPv4 interface display. It checks the whole supported
raw response and stored native rows, then shows the original byte digest,
native row and physical heading and ACL line. It neither queries a device
nor proves where an ACL was deployed, how a packet was treated, or which
policy was effective.

For one offline review, **acl-saved-evidence** keeps that saved reference
and a separately pinned [reviewed ACL model](ipv4-acl-evidence.md) next to each
other. The display and scope declaration are supplied by the reviewer, not
obtained from the device. A matching name is not authentication of the
second file or proof it belongs to the captured run. This command performs
neither traffic testing nor a policy change.

## Use these fictional inputs

The first step replays one saved interface response. The declaration
template is not valid until you put its exact saved snapshot ID in it.
Do not overwrite a previously reviewed declaration.

~~~powershell
$source = "runs/Policy reference"
$run = relaymap import examples/lab/policy-interface.json examples/lab/policy-interface --out $source | ConvertFrom-Json
relaymap acl-reference $source policy-gateway GigabitEthernet0/0 REVIEW-LAB --direction inbound --expected $run.sha256
if (Test-Path -LiteralPath "Policy declaration.json") { throw "Choose a new declaration filename" }
$request = Get-Content -Raw -LiteralPath "examples/lab/acl-reference-template.json" | ConvertFrom-Json
$request.snapshot = $run.snapshot
$request | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath "Policy declaration.json" -Encoding utf8
$acl = "examples/lab/acl-review.txt"
$d = (Get-FileHash -LiteralPath "Policy declaration.json").Hash.ToLowerInvariant()
$a = (Get-FileHash -LiteralPath $acl).Hash.ToLowerInvariant()
relaymap acl-saved-evidence $source "Policy declaration.json" $acl --expected $run.sha256 --expected-declaration $d --expected-display $a
~~~

The fictional interface prints **REVIEW-LAB** inbound on physical line 6;
the separately reviewed display models a deny at rule 10 on line 2. Match
the exact digests to their own files. The outward direction explicitly shows
not set. If you make a separately reviewed outgoing declaration, the same
ACL model can still describe the file but does not resolve the interface
reference; the combined result is held. A reported Common ACL stays
separate. An unreported Common ACL is not evidence that none applies.

The declarative script is a practice recipe. In an actual review, retain
approved exact digests outside the artifact folder, not freshly calculated
hashes as substitutes for trusted originals. The model still does not
establish actual ACL state or order, NAT, FIB, return traffic or reachability.

- Exit **0**: exact saved name reference (standalone) or both a recorded
  reference and a pinned one-file model (combined). Distinguish the model's
  permit/deny field from the tool's exit status.
- Exit **2**: unsupported, missing, earlier, contradictory or incomplete
  evidence. A qualified result on one side does not repair the other.
- Exit **1**: malformed input, missing local file or failed byte integrity.

The [Cisco IOS XE saved display reference](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/command/iosxe/qualified-cli-command-reference-guide/m-troubleshooting-commands.html)
shows separately printed interface and Common fields. The bounded reader
does not interpret other platforms or infer their policy composition.
