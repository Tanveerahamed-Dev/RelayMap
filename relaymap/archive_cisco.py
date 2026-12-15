"""Saved-only Cisco readers. No transport, inventory or live command builders.

Every binding must identify both family and complete saved text, separately
validate the body, and provide a public field source. A matrix prefix by
itself never enters the registry.
"""

from collections.abc import Callable
from dataclasses import dataclass
from functools import partial

from . import (
    recorded_absence,
    recorded_bgp,
    recorded_bgp_summary,
    recorded_dhcp_stats,
    recorded_hosts,
    recorded_ldp,
    recorded_legacy_vrf,
    recorded_mpls,
    recorded_mroute,
    recorded_multicast,
    recorded_ospf,
    recorded_protocols,
    recorded_snooping,
    recorded_stp,
    recorded_tables,
    recorded_tree,
    recorded_udld,
)
from .archive_reader import ensure, sha
from .catalog import PAGER

FORM = "recorded_table"


@dataclass(frozen=True)
class Reader:
    identify: Callable
    parse: Callable
    annotate: Callable
    fields: tuple
    references: tuple
    templates: tuple = ()
    empty: Callable | None = None


def _selection(source, dataset, references, templates=()):
    return Reader(
        lambda family, name: source.identify(family, name) == dataset,
        partial(source.parse, dataset),
        partial(source.annotations, dataset),
        source.COLUMNS[dataset],
        references,
        templates,
    )


def _absence(dataset, references):
    return Reader(
        lambda family, name: recorded_absence.identify(family, name) == dataset,
        partial(recorded_absence.parse, dataset),
        partial(recorded_absence.annotations, dataset),
        recorded_absence.COLUMNS,
        references,
        empty=partial(recorded_absence.empty_summary, dataset),
    )


_READERS = {
    recorded_dhcp_stats.STATUS: _selection(
        recorded_dhcp_stats,
        recorded_dhcp_stats.STATUS,
        (
            (
                "Cisco switch DHCP snooping status",
                "https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960/software/release/15-2_1_e/command/reference/cr_2960/cli2.html#show_ip_dhcp_snooping",
            ),
            ("IOS matrix", "https://matrix.ipfabric.io/8.2.0/family/200121752"),
        ),
    ),
    recorded_dhcp_stats.STATS: _selection(
        recorded_dhcp_stats,
        recorded_dhcp_stats.STATS,
        (
            (
                "Cisco DHCP snooping counters",
                "https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960/software/release/15-2_1_e/command/reference/cr_2960/cli2.html#show_ip_dhcp_snooping_statistics",
            ),
            (
                "Cisco Genie counter fields",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_dhcp.py#L561-L606",
            ),
        ),
    ),
    recorded_udld.DATASET: Reader(
        recorded_udld.identify,
        recorded_udld.parse,
        recorded_udld.annotations,
        recorded_udld.COLUMNS,
        (
            (
                "Cisco UDLD port fields",
                "https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960xr/software/15-2_2_e/layer2/command_reference/b_Layer2_3_1522e_2960xr_cr.pdf#page=81",
            ),
            (
                "Cisco Genie UDLD fields",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_udld.py#L69-L85",
            ),
        ),
    ),
    recorded_absence.TEMPLATES: _absence(
        recorded_absence.TEMPLATES,
        (
            (
                "Cisco peer policy templates",
                "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_bgp/command/irg-cr-book/bgp-s1.pdf#page=122",
            ),
            (
                "Cisco Genie template selector",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_ip_bgp.py#L1201-L1219",
            ),
        ),
    ),
    recorded_absence.SPAN: _absence(
        recorded_absence.SPAN,
        (
            (
                "Cisco monitor sessions",
                "https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst3650/software/release/3e/consolidated_guide/command_reference/b_consolidated_3650_3e_cr/b_consolidated_3650_3e_cr_chapter_0111.pdf#page=27",
            ),
            (
                "Cisco Genie session selector",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_monitor.py#L67-L89",
            ),
        ),
    ),
    recorded_ldp.DATASET: Reader(
        recorded_ldp.identify,
        recorded_ldp.parse,
        recorded_ldp.annotations,
        recorded_ldp.COLUMNS,
        (
            (
                "Cisco LDP fields",
                "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/mpls/command/mp-cr-book/mp-s2.html#wp1028137600",
            ),
            (
                "Cisco Genie LDP peer fields",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_mpls.py#L532-L671",
            ),
        ),
    ),
    recorded_bgp_summary.DATASET: Reader(
        recorded_bgp_summary.identify,
        recorded_bgp_summary.parse,
        recorded_bgp_summary.annotations,
        recorded_bgp_summary.COLUMNS,
        (
            (
                "Cisco BGP summary",
                "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_bgp/command/irg-cr-book/bgp-s1.pdf#page=119",
            ),
            (
                "Cisco Genie summary fields",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_bgp.py#L2009-L2086",
            ),
        ),
    ),
    recorded_protocols.DATASET: Reader(
        recorded_protocols.identify,
        recorded_protocols.parse,
        recorded_protocols.annotations,
        recorded_protocols.COLUMNS,
        (
            (
                "Cisco routing protocols",
                "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_pi/command/iri-cr-book/iri-cr-s1.html",
            ),
            (
                "Cisco Genie process fields",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_protocols.py#L318-L405",
            ),
        ),
    ),
    recorded_legacy_vrf.DATASET: Reader(
        recorded_legacy_vrf.identify,
        recorded_legacy_vrf.parse,
        recorded_legacy_vrf.annotations,
        recorded_legacy_vrf.COLUMNS,
        (
            (
                "Cisco VRF display",
                "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/mp_l3_vpns/configuration/15-s/mp-l3-vpns-15-s-book.pdf#page=141",
            ),
            (
                "Cisco Genie VRF fields",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_vrf.py#L23-L78",
            ),
        ),
    ),
    recorded_snooping.DATASET: Reader(
        recorded_snooping.identify,
        recorded_snooping.parse,
        recorded_snooping.annotations,
        recorded_snooping.COLUMNS,
        (
            (
                "Cisco IGMP field reference",
                "https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960x/software/15-2_7_e/command_reference/b_1527_2960x_cr/igmp_snooping_and_mvr_commands.html",
            ),
            (
                "Cisco Genie fields",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_igmp.py#L1695-L1879",
            ),
        ),
    ),
    recorded_mpls.DATASET: Reader(
        recorded_mpls.identify,
        recorded_mpls.parse,
        recorded_mpls.annotations,
        recorded_mpls.COLUMNS,
        (
            (
                "Cisco MPLS reference",
                "https://www.cisco.com/c/en/us/td/docs/ios/mpls/command/reference/mp_s2.pdf#page=53",
            ),
            (
                "Cisco Genie fields",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_mpls.py#L1777-L1824",
            ),
        ),
    ),
    recorded_bgp.DATASET: Reader(
        recorded_bgp.identify,
        recorded_bgp.parse,
        recorded_bgp.annotations,
        recorded_bgp.COLUMNS,
        (
            (
                "Cisco BGP reference",
                "https://www.cisco.com/c/en/us/td/docs/ios/iproute_bgp/command/reference/irg_book/irg_bgp4.html",
            ),
            (
                "Cisco Genie fields",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_bgp.py#L2870-L2935",
            ),
        ),
    ),
    recorded_tree.DATASET: Reader(
        recorded_tree.identify,
        recorded_tree.parse,
        recorded_tree.annotations,
        recorded_tree.COLUMNS,
        (
            (
                "Cisco detail reference",
                "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/lanswitch/command/lsw-cr-book/lsw-s1.html",
            ),
            (
                "Cisco Genie port fields",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_spanning_tree.py#L219-L405",
            ),
            (
                "NTC root fields",
                "https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_spanning-tree_root.textfsm",
            ),
        ),
    ),
    recorded_hosts.DATASET: Reader(
        recorded_hosts.identify,
        recorded_hosts.parse,
        recorded_hosts.annotations,
        recorded_hosts.COLUMNS,
        (
            (
                "Cisco host table fields",
                "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipaddr/command/ipaddr-cr-book/ipaddr-r1.html",
            ),
            (
                "Cisco Genie record fields",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_hosts.py#L20-L60",
            ),
        ),
    ),
    recorded_mroute.DATASET: Reader(
        recorded_mroute.identify,
        recorded_mroute.parse,
        recorded_mroute.annotations,
        recorded_mroute.COLUMNS,
        (
            (
                "Cisco multicast monitoring",
                "https://www.cisco.com/en/US/docs/ios/ipmulti/configuration/guide/imc_monitor_maint.html",
            ),
            (
                "Cisco interface states",
                "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipmulti_pim/configuration/xe-16-6/imc-pim-xe-16-6-book/imc-verify.pdf#page=9",
            ),
        ),
        (recorded_mroute.TEMPLATE,),
    ),
    recorded_multicast.PEERS: _selection(
        recorded_multicast,
        recorded_multicast.PEERS,
        (
            (
                "Cisco Genie peers",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_pim.py#L1748-L1862",
            ),
            (
                "IOS reference",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/show_pim.py#L49-L90",
            ),
        ),
    ),
    recorded_multicast.INTERFACES: _selection(
        recorded_multicast,
        recorded_multicast.INTERFACES,
        (
            (
                "Cisco PIM reference",
                "https://www.cisco.com/en/US/docs/ios-xml/ios/ipmulti/command/imc-xe-3se-3850-cr-book.pdf#page=168",
            ),
            (
                "Cisco Genie interfaces",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_pim.py#L528-L580",
            ),
        ),
    ),
    recorded_multicast.GROUPS: _selection(
        recorded_multicast,
        recorded_multicast.GROUPS,
        (
            (
                "Cisco IGMP reference",
                "https://www.cisco.com/en/US/docs/ios-xml/ios/ipmulti/command/imc-xe-3se-3850-cr-book.pdf#page=125",
            ),
            (
                "Cisco Genie groups and sources",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_igmp.py#L430-L596",
            ),
        ),
    ),
    recorded_ospf.DATASET: Reader(
        recorded_ospf.identify,
        recorded_ospf.parse,
        recorded_ospf.annotations,
        recorded_ospf.COLUMNS,
        (
            (
                "Cisco Genie fields",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_ospf.py#L1795-L1876",
            ),
            (
                "Cisco interface reference",
                "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_ospf/command/iro-xe-3se-3850-cr-book.pdf#page=100",
            ),
        ),
    ),
    recorded_tables.MAP: _selection(
        recorded_tables,
        recorded_tables.MAP,
        (
            (
                "Cisco routing policy reference",
                "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_pi/command/Cisco_IOS_IP_Routing_Protocol-Independent_Command_Reference/IP_Routing_Protocol-Independent_Commands_S_through_T.pdf#page=132",
            ),
            (
                "Cisco path selection",
                "https://www.cisco.com/c/en/us/td/docs/ios/iproute_bgp/command/reference/irg_book/irg_bgp4.pdf#page=62",
            ),
        ),
        (recorded_tables.TEMPLATES[recorded_tables.MAP],),
    ),
    recorded_tables.STANDBY: _selection(
        recorded_tables,
        recorded_tables.STANDBY,
        (
            (
                "Cisco standby reference",
                "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipapp_fhrp/command/fhp-cr-book.pdf#page=57",
            ),
            (
                "Cisco IPv6 example",
                "https://www.cisco.com/c/en/us/support/docs/ip/hot-standby-router-protocol-hsrp/113216-ipv6-hsrp-00.html",
            ),
            (
                "Cisco Genie IPv6 fields",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_standby.py#L425-L431",
            ),
        ),
        (recorded_tables.TEMPLATES[recorded_tables.STANDBY],),
    ),
    recorded_stp.DATASET: Reader(
        recorded_stp.identify,
        recorded_stp.parse,
        recorded_stp.annotations,
        recorded_stp.COLUMNS,
        (
            (
                "Cisco Genie fields",
                "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_spanning_tree.py#L73-L107",
            ),
            (
                "Cisco summary reference",
                "https://www.cisco.com/en/US/docs/ios-xml/ios/lanswitch/command/lsw-se-s1.pdf#page=36",
            ),
        ),
        empty=recorded_stp.empty_summary,
    ),
}


def identify(family, name, *, legacy=False):
    if (
        type(legacy) is not bool
        or family not in ("cisco@ios", "cisco@ios-xe")
        or not isinstance(name, str)
    ):
        return None
    if not 0 < len(name) <= 1024 or not name.isascii():
        return None
    digest = sha(name.encode("ascii"))
    if legacy is not False and (
        digest == recorded_ldp._MAPPED
        or digest in recorded_absence._REQUESTS.values()
        or digest in recorded_dhcp_stats._REQUESTS
    ):
        return None
    if legacy is not True and (
        recorded_legacy_vrf.abbreviated(family, name)
        or digest
        in (
            recorded_bgp._LEGACY,
            recorded_bgp_summary._LEGACY,
            recorded_ldp._LEGACY,
            recorded_mpls._LEGACY,
            recorded_protocols._LEGACY,
        )
    ):
        return None
    matches = [key for key, reader in _READERS.items() if reader.identify(family, name)]
    # A new, conflicting binding must not silently inherit another role.
    return matches[0] if len(matches) == 1 else None


def parse(dataset, body):
    reader = _READERS.get(dataset)
    ensure(reader and isinstance(body, bytes), "unsupported_dataset")
    ensure(len(body) <= 4 << 20, "response_limit")
    ensure(not PAGER.search(body), "pager")
    rows = reader.parse(body)
    ensure(
        isinstance(rows, list)
        and all(
            isinstance(row, dict) and row.keys() == set(reader.fields) for row in rows
        ),
        "recorded_projection_mismatch",
    )
    ensure(rows or reader.empty, "unconfirmed_empty")
    return rows


def annotations(dataset, body, rows):
    reader = _READERS[dataset]
    if not rows:
        ensure(reader.empty, "unconfirmed_empty")
        proof = reader.empty(body)
        if proof["state"] == "explicit_absence":
            return "absence_summary", proof
        return "empty_summary", proof
    return "recorded_context", reader.annotate(body, rows)


def template_files():
    """Only trusted package data referenced by offline readers."""
    return {name for reader in _READERS.values() for name in reader.templates}


def sources():
    return {
        "cisco_ios/" + dataset: {
            "request": None,
            "fields": list(reader.fields),
            "references": [
                {"label": text, "url": url} for text, url in reader.references
            ],
            "templates": list(reader.templates),
        }
        for dataset, reader in _READERS.items()
    }
