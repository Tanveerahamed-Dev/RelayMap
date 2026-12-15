# Saved Cisco host lookup evidence

`host_lookup` reads a complete, attributed IOS or IOS XE recording with one reviewed filtered request fingerprint. The public base is `show hosts` in [IOS rows 38 and 158](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE rows 38 and 169](https://matrix.ipfabric.io/8.2.0/family/200121755). Base text alone, another filter, another family or the separate summary operation does not select this reader.

No name or address obtained here is resolved, probed, used to identify a device or proposed as a collection target. Keep the source files and any separately exported rows private. The default review can show counts and role labels without displaying hostnames, aliases, domains or server addresses.

## Count observations by role

Every accepted display starts with a resolver row. A header without host entries can still provide explicit resolver settings. Do not interpret that as proof that the device has no hosts. An empty reply, missing resolver setting, unknown legend or incomplete section is withheld.

| Local row state | Evidence in that row |
| --- | --- |
| `resolver_settings` | The printed default domain and any separately reported lookup method, view or server list |
| `resolver_domain_unset` | An explicit unset domain marker, with the domain cell left blank |
| `classic_host` | One printed permanent IP entry and its ordered addresses |
| `address_record` | One Internet-class A record in the DNS-style display |
| `pointer_record` | One Internet-class PTR record in the DNS-style display |

An absent server or view cell stays blank. The [all-ones server value shown in an IOS example](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipaddr_dns/configuration/12-4t/dns-12-4t-book/dns-dyn-dns-supp-ios.pdf#page=22) remains a literal value. It supplies no evidence of a reachable DNS server. [Cisco's static example](https://www.cisco.com/c/en/us/support/docs/voice/ip-telephony-voice-over-ip-voip/211306-In-Depth-Explanation-of-Cisco-IOS-and-IO.pdf#page=69) shows the global lookup view and static method. Other views are outside the supported layouts.

## Trace each field

The [Cisco classic table and field reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipaddr/command/ipaddr-cr-book/ipaddr-r1.html) describes the Host, Port, Flags, Age, Type and Address(es) positions. This reader accepts the fixed-width permanent, OK, IP form with a literal None port. A line containing just an address must begin under the address column and immediately follow a host or another address for that host. The private table keeps the whole ordered list in `Address(es)` separated by line breaks. It never creates a separate host from a continuation.

The [pinned Cisco Genie source](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_hosts.py#L20-L60) supplies `default_domain`, `name_servers`, `name`, `ttl`, `class`, `type` and `data`. The classic Type column also uses lowercase `type`. Print values stay as strings. The Name/address lookup and Name lookup view cells follow the printed Cisco labels. Resolver server entries retain their order on separate lines.

The DNS-style reader requires a complete heading and underline. It preserves the reported owner and data text for A and PTR rows. It checks IPv4 spelling, reverse-owner structure and the [TTL range](https://www.rfc-editor.org/rfc/rfc2181.html#section-8) without a DNS request. No association between a forward record and a reverse record is inferred. The reader holds conflicting TTLs for the same owner, class and type as an ambiguity. It does not claim a verified authoritative record set.

The classic layout supports up to eight observed addresses per host and a one- or two-digit age. These are local coverage bounds. Unsupported widths, duplicate classic aliases, repeated addresses within a host, unsupported table roles, unknown columns and orphan continuations withhold the whole display. The recorded format has no independent total. The loss of a whole trailing host or an entire valid continuation can remain undetectable. A shortened final address that still forms a valid address can also pass.

## Recheck offline

Run `python -m unittest tests.test_recorded_hosts` for simulated classic entries, resolver roles, ordered continuations, width and control failures. Then run `python -m tests.verify_recorded_hosts_sources PATH_TO_IOSXE` with the directory containing [the pinned IOS XE parser](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe). The optional `--fixtures` argument selects a separate [ShowHosts equal directory](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowHosts/cli/equal). The verifier checks the Git blob identities and reads literal expectations without importing external code. The three public fixture pairs verify resolver and DNS-record layouts. They do not qualify the classic wrap width on every device release.
