# Saved IPv4 multicast routes

The offline `multicast_routes` reader accepts one complete filtered request fingerprint from IOS and IOS XE recordings. The related public base is `show ip mroute` at [IOS row 115](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE row 128](https://matrix.ipfabric.io/8.2.0/family/200121755). Neither the base alone nor a different filter activates this reader. It supplies no live operation, named VRF request or API.

## Interpret the result

The reader requires a complete supported legend, a unique displayed source and group pair for every section, one incoming interface line and a closed outgoing list shape. The [Cisco IOS monitoring guide](https://www.cisco.com/en/US/docs/ios/ipmulti/configuration/guide/imc_monitor_maint.html) describes these positions. Legends are matched by full digest after normalization of horizontal spacing. A missing legend line, repeated group identity, unrecognized extension or incomplete section withholds the whole response.

| Saved evidence | Result |
| --- | --- |
| Recognized legend with route sections | One row per accepted source and group pair in display order |
| Explicit disabled statement, then a supported legend with no route sections | `multicast_forwarding_disabled` |
| Supported legend only | `multicast_header_only` |
| Disabled statement combined with a route section | `ambiguous_output` |
| Blank output or an error recorded by the session | Withheld under the corresponding reply or delivery reason |

Neither disabled forwarding nor a legend alone proves that there are zero routes. A printed Null outgoing list is evidence about one route. It leaves the outgoing cells empty while preserving that route. A Null incoming interface remains a literal cell. A complete-looking section can survive loss of a later whole section or outgoing line because the supported displays carry no independent total. Treat the result as observations at the saved boundaries.

## Follow a route

The [pinned NTC fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_mroute.textfsm) provide 13 lowercase column names. The wildcard source stays `*`. Group addresses must be multicast. Only the rendezvous point and reverse-path neighbor may carry the literal zero-address sentinel. The other unicast roles exclude [this-network, loopback and reserved IPv4 space](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml). Interface components are limited to canonical unsigned 32-bit numbers as a local representation bound.

The four outgoing cells are parallel lists in one row. Read the same line number in `outgoing_interface`, `forward_mode`, `outgoing_multicast_up_time` and `outgoing_multicast_expiration_time`. Their positions are preserved without resolving next hops or converting timers. Repeated interfaces inside the same outgoing list are ambiguous. A port can be printed in different roles. The reader preserves flags as displayed, checks that their letters occur in the legend and makes no assertion about combined flag semantics, routing scope, packet delivery or active forwarding.

The NTC template handles individual Sparse and Dense modes. A separate layout check supports the [Cisco Sparse-Dense observation](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipmulti_pim/configuration/xe-16-6/imc-pim-xe-16-6-book/imc-verify.pdf#page=9), also present in [this Genie example](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpMroute/cli/equal/golden_output12_output.txt). These specific lines are validated separately and excluded from NTC input. Every other projected cell must agree with NTC. A local row annotation distinguishes `sparse_dense_list`, `outgoing_list` and `null_outgoing_list`. The extended Genie display also contains unsupported outgoing flag fields and is withheld as a whole.

## Reproduce the checks

Run `python -m unittest tests.test_recorded_mroute` from the checkout. The separate verifier reads pinned Git objects from a local NTC clone. The optional second directory is the [Genie fixture folder](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpMroute/cli/equal) with the exact raw and expected files for examples 2 and 12.

```text
python -m tests.verify_recorded_mroute_sources PATH_TO_NTC_CHECKOUT --genie-fixtures PATH_TO_GENIE_EQUAL
```

The [three NTC pairs](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_mroute) contain seven accepted rows and an explicit disabled example. The two Genie pairs supply three further checked rows and the extended case. The verifier compares blob identities before reading data, evaluates only literal expected dictionaries and makes no network requests.
