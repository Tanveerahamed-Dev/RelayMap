# Follow the saved discovery decision to accepted rows

This is the **RelayMap** offline path implemented in this source archive,
not the proprietary implementation of an IP Fabric appliance. The
command labels below are exact strings selected by the local catalog in
fictional saved cases. Do not send them to a device while doing this
exercise. You do not need a credential, session, network target, live
collector or vendor application.

## Run the smallest useful case

Start with [Why this saved feature plan?](feature-plan.md). Open the
verified floor-01 endpoint report. From one associated selected table:

1. **Read the stored profile decision.** The declared Cisco IOS
   evidence profile is not a broader IOS XE coverage guarantee. A version
   advisory can say IOS XE without authorizing a different profile.
2. **Read the selected catalog command.** This report shows a historical
   plan, not all commands a product supports. Conditional choices not
   selected in the saved plan are not commands sent.
3. **Read the actual saved input status.** This file import read a selected
   local response; a configured transport label is not evidence of an SSH
   session. An absent response does not have a reply digest or a row
   count. A previously parsed response remains earlier if its origin is
   an earlier saved run.
4. **Read the native row count and response digest.** A result ordinal
   locates a table receipt, not a native row or a physical line. A
   version-advisory physical line is labeled separately. The verifiable
   input pin is necessary; the HTML is not a signature or substitute for
   the original run.

## What the local code does

| Step | Function in the source | What the saved view can establish |
| --- | --- | --- |
| 1. Open reviewed fixture inputs | [engine.py](../relaymap/engine.py), `Files.collect` and `_acquire` | Read bytes from the selected local input folder. Missing, unsafe and oversize files stay separate. No wire acquisition occurs here. |
| 2. Select version and candidate work | [acquire.py](../relaymap/acquire.py), `_steps` and `_commands` | The stored plan only admits reviewed selectors. If version is a prerequisite, later commands stay unavailable until a single acceptable eligible candidate exists. |
| 3. Classify the same saved version reply | [acquire.py](../relaymap/acquire.py), `interpret`; [inventory.py](../relaymap/inventory.py), `classify` | The candidate-specific version readers examine one saved body. Matching more than one candidate, ambiguous printed boundaries, or a confirmation mismatch does not select a follow-up. The optional family advisory is a later separate read. |
| 4. Check requested scope and limit | [scopes.py](../relaymap/scopes.py), `decision`; [route_limits.py](../relaymap/route_limits.py), `decision` | A guarded named route dataset can stop before opening the requested reply. If named scope fails, an unvisited count guard is not itself a measured threshold violation. |
| 5. Parse and seal | [catalog.py](../relaymap/catalog.py), `parse`; [engine.py](../relaymap/engine.py), `_acquire` | Store original response SHA, recorded result and ordered native rows if accepted. A completed import can still have a rejected input or no admissible relationship. |
| 6. Verify and explain | [engine.py](../relaymap/engine.py), `verify`; [feature_plan_review.py](../relaymap/feature_plan_review.py), `explain_saved_feature_plan` | Verify the saved command metadata, original source digest and replayed rows, then explain only the selected goal. This report is not live discovery, a normalized vendor model or a network result. |

## Named-scope examples from the same saved run

Use a new local folder to import the stock fictional cases, then keep the
resulting verified snapshot pin. The import can return 2 because some
planned stages are intentionally held.

~~~powershell
relaymap import examples/lab/why-plan-scopes.json examples/lab/why-plan-scope-inputs --out "runs/Saved named gates"
$s = (Get-FileHash -Algorithm SHA256 "runs/Saved named gates/snapshot.json").Hash.ToLowerInvariant()
relaymap why-plan "runs/Saved named gates" edge-01 ipv4-rib --vrf BLUE --expected $s --report "Saved BLUE plan.html"
relaymap why-plan "runs/Saved named gates" edge-01 ipv4-rib --vrf RED --expected $s --report "Saved RED plan.html"
relaymap why-plan "runs/Saved named gates" edge-01 ipv4-rib --vrf AMBER --expected $s --report "Saved AMBER plan.html"
~~~

- **BLUE** is an exact saved named scope. The recorded count is 2 and
  the selected total and BGP limits are 2. The named route input has two
  accepted native rows. No forwarding or application result follows.
- **RED** is also printed. The saved count of 80,001 BGP routes exceeds
  the selected limit of 40,000. The named route input was not acquired
  in this saved fixture; there is no raw route reply SHA to cite.
- **AMBER** was requested in the plan but the literal scope was not
  observed in the qualified inventory. The route and its count check are
  withheld. Do not describe the unvisited count as a measured failure.

In this single-device fictional save, the zero-based device file position
is 0. Check the **BLUE** response digest shown in the report against
the actual local saved bytes. This path applies to this exact example
only. It is not the native row number or the one-based result ordinal.

~~~powershell
Get-FileHash -Algorithm SHA256 "runs/Saved named gates/raw/0-routes.BLUE.bin"
~~~

The admitted source hash matches the receipt. The corresponding RED and
AMBER route-reply files are absent here because those particular planned
route stages were withheld. The RED *summary* file is separate. Do not
treat a missing response file in a different run as proof that it was
skipped for the same reason. These sample bytes are fictional.

Try the auto-selection lab separately. The saved version body can decide
the allowed Cisco IOS profile while only ARP, not MAC, is selected for
that device. Thus an accepted profile does not imply a complete endpoint
input. Use the exact local report to distinguish that case from version
confirmation failure, rejected raw input, and earlier retained evidence.
