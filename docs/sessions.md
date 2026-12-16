# Session evidence and identification

Use `relaymap connections RUN` for the session outcome and the individual command gaps. The inventory is a list of explicitly scoped literal IPs, never a network range. `seed` defaults to true. A non-seed is eligible only after an exact match from an [approved evidence source](discovery.md). Names and candidate aliases do not authorize connections.

## What happened on the device?

| Evidence | Interpretation |
| --- | --- |
| `attempted` | The collector began a TCP connection for this target. An unknown SSH host key can prevent even this step. |
| `authenticated` | SSH login succeeded or the HTTPS API returned a verified command result. This flag makes no statement about authorizations for other commands. |
| `stage` | The session reached a recorded stage such as host-key verification, authentication, shell, prompt, paging, TLS, identification or completion. |
| `delivery` | `not_sent` means no dataset command was sent. `uncertain` means sending began and the request may be partial. `sent` means the local send completed. `offline` records an import. |
| `elapsed_ms` | Monotonic elapsed time in milliseconds. Live command measurements include waiting for a response. Offline import values measure local work. |
| `phase` | The collector separates a rejected CLI response, a parser refusal, a transport failure and a skipped selection. |

A failed login skips **all** selected commands. The same error can explain multiple gaps but is counted once in the device list. A committed response can still fail parsing. Session setup is recorded separately from dataset commands. Version 0.3 records incomplete handoffs separately. Carried transactions remain visible and are excluded from fresh connection totals. Version 0.1 snapshots lack delivery and timing evidence. Their attempt counts remain unknown.

## Optional platform identification

The automatic and confirmation paths require consistent version evidence. In earlier builds a permissive parser could recognize one complete section of a joined response while ignoring another. Starting with 0.11, a [separate response check](../relaymap/identification.py) looks for duplicate or conflicting version headings and known foreign formats. The check can only veto a parser decision. It cannot grant permission for another platform or command. A refusal records the captured body and skips the remaining commands. A previously accepted ambiguous recording can therefore fail replay under this build.

The [offline qualification](../tests/verify_identification.py) uses the same pinned [NTC fixture tree](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests) as the command catalog. It includes version, system-information and controller examples, including unsupported families. It also checks every ordered pair built from the selected inputs. Run `python -m tests.verify_identification PATH_TO_NTC_CLONE` with the pinned Git objects available. Two Junos inputs contain repeated system sections, and a VM host input has no parsed Junos version. No fallback command is issued to resolve those unknowns. Header checks remain heuristic for unfamiliar or incomplete output.

`relaymap identify FILE` classifies a saved version response offline. By default `auto` uses four profiles with [the same version selection](catalog.md). Operators can instead specify [individual profile branches](profile-branches.md) from the eight supported candidates. RelayMap issues the version command once and runs the permitted parsers on those bytes. Only one consistent match permits follow-ups. A refusal, ambiguous match or timeout prevents further commands. No banner guessing, automatic enable mode, alternate syntax or retries are used. The matching profile is an inference from the transcript.

```json
{"devices":[{"name":"example","host":"192.0.2.5","platform":"auto","datasets":["version","interfaces","lldp"]}]}
```

Without `branches` the shared auto selection is limited to version, inventory, interfaces, LLDP, VLANs, ARP and MAC, with version first. Every candidate branch is visible in `plan`. For one of the eight supported profiles, set the local field `confirm_platform` to true with version first to require confirmation. The default is false. [A Nexus 9000 advisory](https://docs.ipfabric.io/latest/support/known_issues/Vendors/cisco/Nexus_9k_Show_Version/) reports a version command hang on release 7.0(3)I7(4). Review that command before collecting. Use an explicit platform and omit the version selection for affected devices.

### Read-only OS family evidence

Run **identify FILE --family-evidence** to explain a saved version reply and show an advisory OS-family observation. For example, with the bundled identification fixture:

~~~powershell
uv run --locked relaymap identify examples/identification/responses/floor-01/version.txt --family-evidence
~~~

The additional JSON field **family_evidence** reports the state, vendor, family, reason and source line numbers. For that fixture, **matched_profile** remains **cisco_ios** while the advisory family is **ios-xe**. Family evidence never changes the selected profile, the allowed commands, or existing snapshots and receipts. No network connection is opened.

| State | Meaning |
|---|---|
| observed | The existing parser and boundary check accepted a qualified profile. For IOS XE the primary line has an explicit inline IOS-XE label or a compatible, preceding dedicated version heading. |
| family_only | The existing IOS profile was accepted but the reply did not establish a variant. The family is **ios-family**, not an assumption of classic IOS. |
| profile_only | The collection profile was accepted but this report does not assign a more specific family label. |
| withheld | The existing classification was rejected or the optional family evidence conflicts or does not qualify. |

The explicit heading is not sufficient by itself. For IOS XE the selected primary version line must supply the parsed release, the uptime must follow it, and extra parser-shaped software version records prevent refinement. For two version headings, the dedicated heading must be immediately before the primary one (blank lines are allowed). Dotted numeric components are compared without leading zeros, and suffixes must agree. A known Cisco copyright notice is not a version heading. These are deliberately conservative conditions; unfamiliar banners or release shapes can remain unqualified. Cisco publishes examples with separate or inline headings in its [Catalyst 9300 command reference](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-2/command_reference/b_172_9300_cr/system_management_commands.html) and [IOS XE command reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/xe3se/3850/fundamentals-xe-3se-3850-cr-book/show-commands-xe-3se.html).

Evidence line numbers are 1-based after normalizing CRLF and CRCRLF. At most the first two XE heading signals are returned; they are witnesses, not a total count. The SHA-256 still identifies the original bytes. No reply text is added to the JSON. The opt-in command exits 0 for **observed**, 2 for an unresolved family, and 1 for an input error; plain identify and the existing --explain keep their prior output and exit behavior.


## Pagination

The default behavior leaves terminal settings alone and fails closed on recognized pager markers. To opt in, set the local field `disable_paging` to true on a supported, explicitly selected SSH platform. The plan lists the exact setup command. The collector expects an operational prompt at login. Do not use a login that enters a configuration shell.

| Platform | Session command and evidence |
| --- | --- |
| IOS and IOS XE | `terminal length 0` · [Cisco command reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/Cisco_IOS_Configuration_Fundamentals_Command_Reference.pdf#page=1427) · [IOS XE matrix](https://matrix.ipfabric.io/8.2.0/family/200121755) |
| NX-OS | `terminal length 0` · [Cisco Nexus reference](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/config/b_n9k_config_commands_1063/m_t_cmds.pdf#page=187) |
| EOS | `terminal length 0` · [Arista command reference](https://www.arista.com/en/um-eos/eos-command-line-interface-cli). Applies to the session in EXEC mode. Global configuration mode would persist it. |
| Junos | `set cli screen-length 0` · [Juniper command reference](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/set-cli-screen-length-junos-cli.html). This also turns off restart-on-upgrade for the session. |

The initial implementation accepts a silent return to the same prompt on Cisco, a pagination-disabled message on EOS and a zero-screen-length confirmation on Junos. These narrow checks are informed by static application evidence. Unsupported messages stop the run for that device. A quiet prompt is heuristic. A prompt-like output line can still truncate a response. No paging continuation keys are sent.

CLI options `--timeout` and `--login-timeout` set absolute exchange and SSH login limits. The login deadline defaults to the exchange deadline. [SSH response controls](ssh-responses.md) can override the SSH exchange limit and add a separate silence limit without changing login or HTTPS timing. These local choices differ from [IP Fabric timing settings](https://docs.ipfabric.io/latest/IP_Fabric_Settings/Discovery_and_Snapshots/Discovery_Settings/advanced_cli/).
