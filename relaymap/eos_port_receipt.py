"""One reviewed EOS ARP/FDB spelling pair, not a general alias resolver.

Primary display basis: Arista ATD 2026.3.0, L2 and L3 EVPN, step 8 on
s1-leaf1. The same local MAC at VLANs 112 and 134 is printed with
Port-Channel5 in ARP and Po5 in the FDB. The separate remote rows do not
supply a mapping for other labels.
https://labguides.testdrive.arista.com/2026.3.0/data_center/l2_l3_evpn_symm_aa/

ID shape: EOS Port Channels and LACP, "Maximum Port Channel ID Increase".
https://www.arista.com/en/um-eos/eos-port-channels-and-lacp
An ID within this display range is not a platform capability assertion.
"""

import re


_ARP_BUNDLE = re.compile(r"Port-Channel([1-9][0-9]{0,5})")
_FDB_BUNDLE = re.compile(r"Po([1-9][0-9]{0,5})")
_ETH_ID = r"[1-9][0-9]{0,4}(?:/[1-9][0-9]{0,4})?"


def eos_port_receipt(arp_label, fdb_label) -> dict:
    """Check two literal fields only; never emit or transform supplied labels.

    Caller must separately establish a unique, eligible, same-device pair
    with the selected ARP context, MAC, VLAN and trusted saved receipts.
    No member, MLAG peer, physical link or cross-device identity follows.
    """
    reason = "unsupported_label_pair"
    if type(arp_label) is str and type(fdb_label) is str:
        arp = _ARP_BUNDLE.fullmatch(arp_label)
        fdb = _FDB_BUNDLE.fullmatch(fdb_label)
        if arp and fdb:
            if arp[1] == fdb[1]:
                return {"status": "qualified", "reason": None, "source_class": "arista_atd_port_channel"}
            reason = "label_number_mismatch"
        elif re.fullmatch("Ethernet" + _ETH_ID, arp_label) and re.fullmatch("Et" + _ETH_ID, fdb_label):
            # Both spellings exist independently. They have not met the
            # same local ARP/FDB display-pair gate for this reader.
            reason = "unverified_ethernet_pair"
    return {"status": "unqualified", "reason": reason, "source_class": None}
