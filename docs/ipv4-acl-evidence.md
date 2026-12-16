# Model one saved IPv4 ACL decision

Use **acl-explain** with a saved Cisco IOS XE named extended IPv4 ACL display
and a version 1 local question. RelayMap checks one declared unfragmented
unicast packet against a small model. It does not run a command, apply an ACL,
send a packet, test a target or modify a saved snapshot.

## Replay the fictional example

From a source checkout on Windows PowerShell, with RelayMap installed in your
chosen Python environment:

~~~powershell
$reply = "examples/lab/acl-review.txt"
$question = "examples/lab/acl-review.json"
$sha = (Get-FileHash -Algorithm SHA256 $reply).Hash.ToLowerInvariant()
$qSha = (Get-FileHash -Algorithm SHA256 $question).Hash.ToLowerInvariant()
relaymap acl-explain $reply $question --expected $sha --expected-question $qSha
~~~

For this example only, the files above let you calculate the pinned values
directly. For operational review, keep the accepted digest and reviewed
sequence list separately. Recalculating hashes in a newly changed folder
does not establish that these are the bytes you reviewed.

The example checks TCP from 192.0.2.10 to 198.51.100.20 on destination port
443. Rule 10 denies the modeled tuple before rule 20 could admit it.
The result records sequence 10 and the SHA-256 of physical line 2, excluding
its line ending. Change only the source to 192.0.2.11 in a copy of the question
to observe rule 20. A separate query for destination port 80 has no match;
with both reviewed closure inputs, the result models an implicit deny.

Every valid query explicitly specifies both addresses and the protocol.
TCP/UDP require numeric source and destination ports. ICMP requires null
for both ports. The expected sequences must be an ordered, nonempty review
of the captured rule list for a modeled decision. They do not prove the
device returned or installed the complete ACL.

## Interpret the outcome

- Exit **0**: the exact saved reply digest and ordered sequence review agree
  with one supported nonempty display. Read **modeled_permit** or
  **modeled_deny** separately. A modeled deny is not a program error.
- Exit **2**: no qualified decision. An unpinned but fully supported display
  can give an advisory explicit match, never an advisory implicit deny.
  Unknown syntax, empty lists, unsupported options, reordered or missing
  sequences, incomplete bytes and conflicting headers withhold the decision.
- Exit **1**: invalid or missing file/selector, a local input limit, or a
  supplied exact digest disagrees. No result JSON is emitted.

Supported rule predicates are ordered positive sequence, permit/deny,
ip/tcp/udp/icmp, host/any or a canonical contiguous inverse wildcard, and
at most one numeric TCP/UDP eq predicate per rule. A supported trailing
displayed match counter has no effect on matching. Remarks, objects,
service names, time ranges, TCP flags and state, fragments, noncontiguous
wildcards, unsupported layout or extra lines withhold the entire result;
RelayMap does not skip them to announce a later match. Empty displays
stay held even if pinned. Input limits: 256 KiB reply, 512 entries, 512 ASCII
bytes per rule, 32 KiB question; one complete LF or CRLF display only.

Neither the digest nor the sequences identify the device or establish
freshness, completeness of the device's actual configuration, application to
an interface, ACL direction, enforcement, state, NAT, FIB, return path or
reachability. The optional exact question SHA-256 is separate from the saved
reply and does not promote a result that lacks reviewed reply closure.

Primary format and semantics references:
[Cisco IOS XE 17 ACL sequence numbers](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-acl-seq-num.html),
[Cisco Catalyst 9000 ACL guide](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/security/acls/acls-configuration-guide/access-control-lists.html)
and [Cisco IOS XE 17 IP access list overview](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-access-list-ov-0.html).
These sources describe vendor features beyond this reader; a saved display
matching the narrow subset does not implement those other features.
