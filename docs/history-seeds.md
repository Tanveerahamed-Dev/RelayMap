# Discovery rounds and historical seeds

Open **Discovery rounds** in a current device snapshot. Select a round, search for an address, then choose a device. A qualifying observation links to its exact response row. A conflicting address and name remain available for review. An unscheduled device is distinct from one whose collection failed.

A normal seed starts in round one. Other devices wait for their [requested discovery evidence](discovery.md). When a previous collection is available, an operator can explicitly start selected devices earlier. IP Fabric's [discovery seed guide](https://docs.ipfabric.io/main/IP_Fabric_Settings/Discovery_and_Snapshots/Discovery_Settings/discovery_seeds/) describes historical reuse and time windows. RelayMap implements its own controls and file format. The default is no reuse.

## Try the missing-neighbor example

Open **Discovery history → Run historical seeds example**. Alternatively, use a new output folder in the following commands.

```powershell
uv run --locked relaymap seeds demo --out runs/starts
uv run --locked relaymap seeds evidence runs/starts/after --basis runs/starts/before
Invoke-Item -LiteralPath .\runs\starts\after\report.html
```

The example uses the six [simulated campus devices](../examples/lab/README.md). The first import is complete. The second deliberately omits the core LLDP file and substitutes the existing version sample from another switch for `floor-02`. Both commands return 2 because the second run needs review.

| Device | What happened in the second run |
| --- | --- |
| `core-01` | The configured seed started normally. One requested response was missing. |
| `border-01` | A selected earlier record allowed a first-round start. Its profile and serial matched. Seven subsequent responses were read. |
| `floor-02` | The version bytes were retained. The serial differed. None of the eight follow-up files was opened. |
| `lab-01`, `floor-01`, `floor-03` | No qualifying observation. No input files were read for these devices. |

![Historical seeds and device outcomes](discovery-rounds.png)

## Select historical starts

1. In **Response files** or **Live collection**, choose the current inventory. A saved [collection scope](collection-scope.md) is also accepted.
2. Select **History seeds** and choose one verified earlier run. Enter an age limit in days or an earliest date in UTC.
3. Use Space, double-click or **Toggle device** to mark eligible rows. No additional device is selected initially. A seed is already in the first round. Excluded devices cannot be selected.
4. Confirm the additional devices. **Clear seeds** restores the original list. Each input method has its own selection. A live run still requires the ordinary trust and account checks. Read the conditional commands and the source and review digests before connecting.

The CLI also works offline. Run the example first, then use its original snapshot to review a separate file import.

```powershell
$inventory = "examples/lab/inventory.json"
$earlier = "runs/starts/before"
uv run --locked relaymap seeds review $inventory $earlier --days 7
$selection = @("--seed-from", $earlier, "--seed-days", "7", "--seed-device", "border-01")
$plan = uv run --locked relaymap plan $inventory @selection | ConvertFrom-Json
$plan.seed_history
$plan.devices | Where-Object action -eq "history_seed"
uv run --locked relaymap import $inventory examples/lab/before @selection --seed-sha256 $plan.seed_history.sha256 --out runs/selected
uv run --locked relaymap seeds evidence runs/selected --basis $earlier
```

Repeat `--seed-device` for each selected name. Use either `--seed-days` (1 to 3650 days before run start) or `--seed-since` (midnight UTC on an ISO calendar date). The corresponding review options are `--days` and `--since`. The time limit applies to the **version response timestamp**. Import times record when the file was read. They cannot establish its original capture time.

For authorized live use, prepare a plan using the same live source method as the earlier run. Keep the same inventory, source, window and names when running `preflight` and `collect`. The live CLI requires the selection digest from the plan via `--seed-sha256` before prompting for credentials. The digest binds the source snapshot, filters, current device and command choices, selected names, prior identities and age policy. It is separate from the original snapshot hash. Keep trusted copies of both.

## Who qualifies

- A device must already be an active non-seed in the current inventory. Its exact name, address, port, transport, explicit platform, account label and login method must match the earlier assignment. No hostname resolution, address expansion, alternate account or credential retry occurs. The identity of an account holder is outside this check.
- The earlier transaction must be current to its run, complete, inside the time window and from the same direct source method. A live basis must have authenticated. Controller snapshots, recovery snapshots, earlier retained transactions and toolkit imports do not qualify. An offline sample cannot authorize a network session.
- The earlier version output must match one supported profile and contain one usable serial. Shared and ambiguous serials are rejected. Device components cannot substitute for a missing version serial. The current selection must already include `version` first. No command is added automatically.
- A reviewed SSH session can still have the explicitly selected [session setup](sessions.md#pagination). The first dataset request must pass the profile and serial checks. A missing, malformed, ambiguous or different identity stops further dataset requests. SSH host-key and TLS verification remain necessary. A serial comparison happens after access and cannot establish trust before login.
- Selected first-round devices share the existing [site and account limits](session-limits.md). A confirmation does not imply that later commands succeeded.

## Recheck evidence

The original inventory flags are unchanged. The local `seed_history` receipt records the earlier snapshot ID, SHA-256, observation window, selected names, expected identity, version digest, prior array index and discovery round. It omits source paths. Ordinary replay validates the decision structure, current raw response, identity requirement, round, and all subsequent request outcomes against the saved plan.

Supply `seeds evidence RUN --basis EARLIER` to independently re-read the original source and recompute the decision. Without the basis, `basis_replayed` is false. The evidence command returns 2 for an unconfirmed or incomplete selection. An integrity failure returns 1. A separately held current digest can also be supplied via `--expected`.

Continuation or selective refresh requires the same original history selection and a still-valid window. A carried record keeps its earlier identity outcome but does not count as a new confirmation. If the approval has expired, start a fresh run from the current inventory. A history catalog, UI label or previous neighbor advertisement alone cannot grant access.

## Evidence limits

[The optional verifier](../tests/verify_seed_examples.py) reads the pinned [public NTC examples](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests) and checks each parsed version against its expected YAML. It also performs two loopback SSH sessions for each enabled profile.

| Explicit profile | Single-serial examples |
| --- | ---: |
| `cisco_ios` | 5 |
| `cisco_nxos` | 8 |
| `arista_eos` | 3 |
| `juniper_junos` | 1 |
| `cisco_asa` | 3 |

Across the eight version candidates, another 16 parsed samples lacked a supported single serial. Three Junos inputs were refused by the parser. No FastIron single-serial sample was verified. These observations establish behavior on the tested examples only. Hardware and production access remain unverified.

```powershell
uv run --locked python -m unittest tests.test_seed_history tests.test_seed_window tests.test_seed_wire
uv run --locked --with PyYAML python -m tests.verify_seed_examples PATH_TO_NTC_CLONE
```
