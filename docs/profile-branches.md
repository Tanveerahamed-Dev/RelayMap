# Reviewed profile selection

An operator can approve several possible command lists for a single inventory address. RelayMap sends or imports the common version request once. Only one permitted match can activate the corresponding list. A response can parse successfully for one family and still fail the independent check for contradictory headings.

## Inspect the offline example

Open **Campus demo**, enable **Review automatic profile selection** and choose **Run profile demo**. In **Identification**, open `mixed-01`. Its NX-OS and EOS headings appear on lines 2 and 11. Follow **Version evidence** to the hash and saved response. Expand the candidate rows to see the commands that remained withheld.

```powershell
uv run --locked relaymap identification-demo --out runs/profiles
uv run --locked relaymap identification runs/profiles
uv run --locked relaymap identification runs/profiles --device core-01
uv run --locked relaymap identify examples/identification/responses/mixed-01/version.txt --candidate cisco_nxos --candidate arista_eos --explain
Invoke-Item -LiteralPath .\runs\profiles\report.html
```

The first two commands return 2 because one simulated device has conflicting evidence. The third returns 0 for the selected NX-OS profile. The last command to examine a single transcript returns 2 without opening a connection.

![A parsed NX-OS section is withheld when another version heading appears in the same response](conflicting-headings.png)

## Plan device-specific follow-ups

The following is a **RelayMap inventory** used by the local planner. All addresses are documentation addresses. The `branches` object maps permitted local profile IDs to ordered lists of fixed dataset names. A version-only choice is an empty list. A single version request is implicit. It must never be repeated inside a branch.

```json
{
  "devices": [
    {
      "name": "example",
      "host": "192.0.2.1",
      "platform": "auto",
      "branches": {
        "cisco_xr": ["inventory", "vrfs"],
        "cisco_s300": ["system", "lldp"],
        "arista_eos": []
      }
    }
  ]
}
```

1. In **Build inventory**, choose `auto`. Open **Profiles** and explicitly include allowed candidates. Select datasets on each tab. The editor shows the exact outbound command next to the local dataset. The saved order is used during collection.
2. Choose **Apply branches** and **Save new inventory**. The initial `datasets` field can be omitted or set to `["version"]`. Other initial sets conflict with the conditional plan and are rejected. CSV supports the same `branches` JSON object in a quoted cell. Duplicate keys, duplicate datasets and literal command strings are rejected.
3. Inspect `relaymap plan INVENTORY` or the desktop plan review. Check the common command and every `after_identification` entry before using [live SSH collection](../README.md#collect-over-ssh).
4. Use [a trusted host key and one assigned read-only login](accounts.md). Confirm the software release and review the [Nexus release advisory](sessions.md#optional-platform-identification). No paging adjustment or named VRF request is selected in this mode. Use a fixed profile to plan those separately.

## What can match

The eight candidates below have the same reviewed `show version` spelling in the [base catalog](catalog.md) or [additional profile references](profiles.md). A common spelling alone cannot establish device support or identity.

| Local profile | Family | Public full version examples accepted |
| --- | --- | ---: |
| `cisco_ios` | Cisco IOS and IOS XE | 9 |
| `cisco_nxos` | Cisco NX-OS | 8 |
| `arista_eos` | Arista EOS | 5 |
| `juniper_junos` | Juniper Junos | 2 |
| `cisco_xr` | Cisco IOS XR | 5 |
| `cisco_asa` | Cisco ASA | 4 |
| `cisco_s300` | Cisco S300 | 2 |
| `brocade_fastiron` | Brocade FastIron | 1 |

The original `auto` plan without `branches` stays limited to the first four profiles. Its previous shared dataset selection is unchanged. A known platform among the eight can use `confirm_platform` with version first. Only the declared platform can proceed. Extra parser checks run against the already received bytes and add no network probes.

## Decision evidence

- Each selected version response records parser outcomes, the permitted match or refusal, and up to eight observed version heading locations when there is a single parser match. A separate flag identifies additional headings. The guard can veto a match. A heading alone cannot authorize a command.
- For a conditional plan, the SSH transport initially permits the one common version command. It rechecks the captured version before enabling the exact ordered list for the chosen profile. A repeated, out-of-order or unselected branch command is refused. File imports read only the corresponding files. The indexed toolkit importer still requires its documented fixed profiles.
- The plan keeps all alternatives. Each device journal records the actual activation and relevant dataset order. Unselected branches are absent from the requested dataset count. A withheld conditional decision has no follow-ups. **Identification** shows the alternatives and **Connections** distinguishes offline reads, sent commands and uncertain delivery.
- Only successfully parsed observations from the selected work can qualify another [listed device](discovery.md). The scheduler continues to enforce [session limits](session-limits.md). An ambiguous response creates no discovery evidence.
- Replay re-evaluates the decision, command spelling and order against the saved version bytes and the declared choices. A changed approval list cannot be used for a continuation or selective refresh. An interrupted device restarts from its initial request. A retained transaction keeps its earlier origin.
- `relaymap identification RUN [--device NAME] [--expected DIGEST]` returns code 2 when the requested decisions include earlier, unavailable or unresolved evidence. Check the general collection status separately. A confirmed profile does not establish that later commands succeeded.

## Reproduce the evidence

Use a local [NTC clone at the pinned commit](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56). The optional corpus and SSH programs read Git objects locally. The browser check requires Playwright and an installed Chromium browser.

```powershell
uv run --locked python -m unittest tests.test_profile_branches tests.test_sessions
uv run --locked python -m tests.verify_identification PATH_TO_NTC_CLONE
uv run --locked --with pyyaml python -m tests.verify_profile_branches PATH_TO_NTC_CLONE
uv run --locked --with playwright python tests/check_identification_browser.py runs/profiles --chromium PATH_TO_CHROMIUM
```

The single-input check covers 75 transcripts from 26 families. It exercises 24 original and 36 opt-in matches. Neither plan accepted a joined pair among the 5,625 ordered pairs tested. The encrypted simulation exercised one login and three commands on each of the eight profiles with 188 matching rows. No physical device, production account or unfamiliar prompt was qualified. Unrecognized partial responses remain an open risk.
