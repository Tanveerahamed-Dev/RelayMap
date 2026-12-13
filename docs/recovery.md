# Inspect, recover and continue

New recordings from 0.31 verify the exact collector format for the saved plan, completed direct journals, worker schedule where present, and snapshot checksum file. Recovery checks committed command checkpoints. Controller request records are also checked against their recorded format. Adding whitespace to one of these generated files can now prevent replay. Keep all original files together and retain a trusted copy of the snapshot digest separately. Earlier recordings continue to use their applicable verification rules. User-created inventories, scopes and vendor responses do not need to follow the collector’s internal JSON formatting.

[APIC recovery](apic.md#review-an-authorized-https-collection) checks a contiguous prefix of accepted or failed request receipts. Class file and HTTPS inputs remain distinct from an ACI export. Only the selected properties and positions are retained.

[Catalyst Center recovery](catalyst-center.md#replay-and-recovery) preserves verified request receipts. Device and interface lists require their own matching count checks. A hidden token is never recovered or reused. See also [SD-WAN Manager](manager.md) for its request sequence.

For Dashboard runs, use [request recovery](meraki.md#import-and-replay-offline). The same `status` and `recover` commands work for committed API responses. Recovered Dashboard evidence cannot resume a live token or continue a previous pagination chain.

RelayMap preserves completed device transactions and checkpoints a completed command prefix when another exchange is pending. An unsealed folder is never treated as a finished snapshot. The recovery operation is offline.

An interrupted [selective refresh](refresh.md) preserves its selection during continuation. The `preparing` state means the original copy never committed its plan. In that case return to the verified parent and start a new refresh. An unselected device must never become a new connection merely because the local copy was interrupted.

## Inspect durable progress

```powershell
relaymap status runs/original
```

A **device journal** is a completed transaction, including any collection errors. A **command checkpoint** is a point-in-time record from an unfinished transaction. The next live command may have been sent, so delivery is marked uncertain until a response is durably recorded. An interrupted login can leave its attempt and authentication state unknown. A receipt file is not evidence that a process is still running.

The status command inspects unsealed progress without trusting unverified raw bytes. On a sealed run, it verifies the snapshot and report. Allow any active collection to stop before starting recovery.

## Preserve the recorded evidence

```powershell
relaymap recover runs/original --out runs/recovered
relaymap connections runs/recovered
```

The desktop **Recover collection** view uses the same operation. Recovery validates the inventory, reconstructs rows from completed raw responses, revalidates HTTPS envelopes, and checks the plan and index binding of each pending checkpoint. It writes a separate snapshot. Its report warns that the original run was unsealed. A partial or orphaned body without a published receipt is never counted as a successful capture.

The checkpoint timestamp marks the last published progress, not the time of an operating system failure. The checkpoint file is replaced atomically after writing and flushing its contents. An incomplete temporary file does not supersede the prior published checkpoint. The final device journal takes precedence once published. Local hashes detect inconsistencies, but they cannot authenticate an attacker-controlled set of files. Keep original run folders private and retain the recovery digest separately.

## Continue the remaining work

Supply the same inventory in the same order and select the recovered snapshot. The launcher shows retained devices and the exact commands that may run again. For a live SSH collection, review the plan before using the collection command.

```powershell
relaymap plan ..\inventory.json --continue-from runs/recovered
relaymap collect ..\inventory.json --continue-from runs/recovered --username operator --known-hosts ..\known_hosts --out runs/continued
```

Use `--parent-sha256` with the independently retained recovery digest when available. The desktop review binds the selected digest and checks it again before collection. Plain import works similarly with `relaymap import INVENTORY FOLDER --continue-from RECOVERY --out NEW`. Select the original transport or import type. The response byte limit must be at least as large as the original limit.

- Completed device transactions are retained byte for byte. This includes recorded failures. Continuation does not automatically retry an authentication failure, or silently re-run an entire earlier inventory.
- Interrupted devices restart at their first selected command in a new session. Previously sent commands on these devices may therefore repeat. This avoids mixing two command sessions inside a single device record and preserves the earlier partial record in the recovery directory.
- Non-seeds remain subject to the approved inventory and observed management-address eligibility. Retained evidence can make an explicitly listed non-seed eligible.
- The result spans more than one collection time. Retained device records are identified separately and excluded from fresh connection totals. Use a fresh collection when all observations must refer to a new change window.

The older 0.1 and 0.2 formats can still be verified when their interpretation matches. Their interrupted folders lack per-command checkpoints. Never manufacture a missing receipt or substitute raw files to force a successful recovery.
