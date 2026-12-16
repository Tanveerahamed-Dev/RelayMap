# Bind one declared service to saved route evidence

**application-evidence** separates the application name you declare from the
route evidence the saved network contained. It does not authenticate an
application inventory, discover a workload, send a packet, run a command,
assess exposed services, test policy or determine delivery.

Optionally pass **--report "Service review.html"** for a script-free private
page outside the original snapshot. It shows declared identity and each
recorded or held direction separately. Use a new filename. User-declared
labels, device names and addresses can be private; the page is not published
and should not be shared without reviewing them.
The file is created owner-only on POSIX. On Windows it inherits the chosen directory's permissions; use a folder with the access you intend.

The application bindings file lists exact **workload**, **service**, **protocol**,
and **port**, with separately declared device, IPv4 address and routing scope.
The entire file belongs to a named revision and one exact saved snapshot.
The question repeats the identity selector and declares the source device,
address and routing scope. Each of the two file digests and the separate saved
snapshot digest have different meanings. Keep independent copies when you
want to reproduce a particular review.

## Walk through the fictional service

From a source checkout with the exact RelayMap CLI available, use PowerShell.
Use new local paths. The template is deliberately not a valid manifest
until you bind it to an actual saved run ID.

~~~powershell
$runFolder = "runs/Service evidence"
$run = relaymap import examples/lab/service-network.json examples/lab/service-network --out $runFolder | ConvertFrom-Json
if (Test-Path -LiteralPath "Service bindings.json") { throw "Choose a new bindings filename" }
$template = Get-Content -Raw -LiteralPath "examples/lab/service-bindings-template.json" | ConvertFrom-Json
$template.snapshot = $run.snapshot
$template | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath "Service bindings.json" -Encoding utf8
$bindingsSha = (Get-FileHash -LiteralPath "Service bindings.json").Hash.ToLowerInvariant()
$q = "examples/lab/service-question.json"
$qSha = (Get-FileHash -LiteralPath $q).Hash.ToLowerInvariant()
relaymap application-evidence $runFolder "Service bindings.json" $q --expected $run.sha256 --expected-bindings $bindingsSha --expected-question $qSha
~~~

The declaration identifies **training-portal / orders / tcp / 443** as binding
1. On these archived examples the forward RIB runs **service-west →
service-east**, and the independent return RIB runs **service-east →
service-return → service-west**. Both are RIB hypotheses, not measured
forwarding or live service operations.

In a separate question, select **training-reports / metrics / tcp / 8443**.
It selects binding 2 even though the declared address and saved routes are
the same. The route model uses device, address and routing scope, never TCP
port. The **training-shadow** declaration shares the destination address too,
but its separately declared **LAB** does not match the source scope; its
routing stays held. No identity is inferred from the IP.

## Open the same inputs inside the app

Choose **Application evidence…** in the left navigation. Select the same
saved snapshot, bindings JSON and question JSON, and enter the independently
kept snapshot and bindings digests. The exact question digest remains
optional. Choose **Review saved evidence**. Declaration, Forward RIB, Return
RIB and Pins and limits are separate tabs. Nothing writes to the input
folders or opens a browser. To keep the response, use the explicit CLI
report command. The local pane's file/controller workflow is tested
headlessly; native Windows presentation is a separate gate.

## Selectors and stops

- Bindings are capped at 64, question at 8 KiB, manifest at 64 KiB. The
  question's optional **max_hops** is an integer 1–64, default 16. Only
  exact lowercase **tcp** and **udp**, ports 1–65535, and canonical unicast
  IPv4 anchors are accepted here. Identifiers are literal, not patterns.
- A malformed file or contradictory supplied digest exits **1**. Wrong
  revision, wrong saved run ID, duplicate or conflicting identity, missing
  scope, earlier or incomplete direction and conflicting terminal evidence
  leave status **inconclusive**, exit **2**. A selected declaration can be
  shown without a qualified route.
- Exit **0** means a selected declaration and two qualifying saved RIB
  directions for the exact IPv4 anchors. **@unnamed** requests the saved
  table without a label, not **default** and not an equivalence across
  devices. Cross-label joins are held. The result is not service health,
  device ownership, an ACL/NAT decision, active FIB, actual return packets,
  traceroute, latency or end-to-end reachability.
- A digest verifies agreement with supplied bytes, not the issuing person,
  freshness or truth of what was declared. Keep the original snapshot,
  binding revision and checked question together in your controlled store.
