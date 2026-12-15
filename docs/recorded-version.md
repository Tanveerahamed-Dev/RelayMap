# Saved IOS Linux experimental version displays

A complete `show version` reply can contain an experimental header with a build label. The [pinned NTC reader](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_version.textfsm) expects the ordinary version tag immediately after the image identifier. The extra qualifier can leave two captures empty even when the rest of the table parses.

The archive reviewer can recover **only** `software_image` and `version` from such a header. The request must already be bound to the IOS version reader. The normal result must be `incomplete_output` for the same bytes. Recovery does not change the live request catalog, authorize contact with a device or confirm an operating system for later commands.

## Field boundaries

The [Cisco IOS binding](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/show_platform.py#L63-L68) inherits the [Cisco Genie version parser](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_platform.py#L361-L385). Its [experimental header expression](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_platform.py#L422-L432) and [field assignments](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_platform.py#L751-L776) separate the image identifier, version, label and build label.

| Printed evidence | Existing NTC cell | Behavior |
| --- | --- | --- |
| Parenthesized image identifier | `software_image` | Preserve the exact Genie `image_id` text. |
| Numeric experimental version with parenthesized date and time | `version` | Preserve the whole printed version, including punctuation. |
| Bracketed build note | No added cell | Require a well-formed note. Keep `release` empty. |
| Remaining printed details | Other 16 cells | Recheck the native row unchanged against the recorded roles. |

A [Cisco Community Linux example](https://community.cisco.com/t5/routing-and-sd-wan/eigrp-summary-route-flap-when-ad-set-to-250-what-triggers-it/m-p/5570073) illustrates the experimental header. [Digi's Cisco example](https://ftp1.digi.com/support/documentation/AN_54_DMVPN_Cisco_Transport.pdf#page=39) independently illustrates the Linux bootstrap and processor lines. These are layout references. They do not establish how a particular device was reached, when its software was installed, or that the capture is authentic.

## Evidence required

The reader checks a single supported ASCII display with ordered boilerplate, a consistent calendar and uptime syntax, one hostname, an absolute Unix image path, an explicit board identifier, memory and interface counts and the exact reviewed final register marker. It preserves the printed running-image path separately from the software identifier. No hardware model is inferred from the image name. No hostname, serial, restart time or path is imported from another request or a device record.

Three local acceptance profiles cover a short 12-line display, a 26-line form with a recognized masked notice and a 27-line form containing an explicit restart line and the public notice. Line counts exclude blank lines. Checks bind each whole notice by SHA-256. These constraints describe the layouts observed during verification. Other firmware releases may use different banners or restart lines. A missing line, mixed form, unsupported variant, pager, terminal control, changed template or discrepancy in any original cell keeps the original failure. The archived command and raw bytes remain untouched.

The supported 12-line sample uses the Linux image form. The two longer profiles use the [Linux L2 image form](https://community.cisco.com/t5/network-access-control/dot1x-using-windows-server-as-an-authenticator/td-p/4268562). The recovery reader requires those observed combinations, positive counts, singular or plural agreement, and a compilation day no earlier than the build day. It compares display dates only. It does not infer a timezone or determine whether clocks were synchronized. A removed extended block cannot qualify as a short display under the same L2 header. A fully rewritten but internally consistent capture still requires independent provenance.

## Recheck offline

Run `python -m unittest tests.test_recorded_version` for simulated replies and failure cases. For an offline reference replay, run `python -m tests.verify_recorded_version_sources GENIE_CHECKOUT NTC_CHECKOUT` with [Genie 909afac](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f) and [NTC e60dae3](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56). The verifier reads pinned source expressions as data. It checks two simulated layouts, the public notice, line deletion and duplication, and refusal of all nine ordinary NTC fixtures. The masked notice is verified privately against recorded examples. There is no claim that an entire public device transcript matched the recovery reader.
