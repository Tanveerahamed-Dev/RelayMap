"""Reject mixed version evidence before automatic CLI follow-ups.

Markers are observed response lines in the pinned NTC fixtures. A marker is
only a reason to withhold a decision. It can never select a device profile.
"""

import re
from itertools import islice

# A single primary version marker is expected per supported input. In IOS XE
# the XE heading and the main IOS Software line belong to the same response.
# FastIron can contain several per-unit software versions in one chassis reply.
_PRIMARY = {
    "cisco_ios": r"Cisco IOS Software\b",
    "cisco_nxos": r"(?:NXOS|system):[ \t]+version\b",
    "arista_eos": r"Software image version:",
    "juniper_junos": r"Junos:",
    "cisco_xr": r"Cisco IOS XR Software\b",
    "cisco_asa": r"Cisco Adaptive Security Appliance Software Version\b",
    "cisco_s300": r"(?:SW version[ \t]+[0-9]|Active-image:[ \t]+flash:)",
    "brocade_fastiron": r"Copyright \(c\).*Brocade Communications Systems",
}
VERSION_PROFILES = tuple(_PRIMARY)
_PRIMARY_LINES = re.compile(
    r"^[ \t]*(?:"
    + "|".join(f"(?P<{name}>{marker})" for name, marker in _PRIMARY.items())
    + r")",
    re.IGNORECASE | re.MULTILINE,
)

# Other version and system-information families in the qualification corpus.
# They are exclusion signals only, not an alternative classification mechanism.
_OTHER = re.compile(
    r"^[ \t]*(?:Image stamp:|System Description\.{2}|Product version Check Point Gaia\b|"
    r"Cisco NFV Infrastructure Software\b|Product Name\.{2}|Dell Real Time Operating System Software\b|"
    r"EPLD Version:|Ericsson IPOS Version\b|Current-time[ \t]+:|Aruba Operating System Software\b|"
    r"MainVersion[ \t]+:|main software version[ \t]+=|\*+[ \t]+system infomation\b|"
    r"The number of configured ONT|PATCH[ \t]+:|Huawei Versatile Routing Platform Software\b|"
    r"pve-manager/|Copyright \(c\) Ruckus Networks|Build ID:|ZTE ZXCTN Software\b)",
    re.IGNORECASE | re.MULTILINE,
)
_JUNIPER = re.compile(
    r"^[ \t]*(?:JUNOS OS Kernel\b|Hostname:[ \t]+\S)", re.IGNORECASE | re.MULTILINE
)


def boundaries(platform, body):
    # Called only after the parser has accepted the original bytes.
    text = body.decode("utf-8").replace("\r\r\n", "\n").replace("\r\n", "\n")
    markers = list(islice(_PRIMARY_LINES.finditer(text), 9))
    foreign = _OTHER.search(text)
    if platform != "juniper_junos":
        other = _JUNIPER.search(text)
        if other and (not foreign or other.start() < foreign.start()):
            foreign = other
    if not markers:
        state = "missing_version_heading"
    elif len(markers) > 1:
        state = "multiple_version_headings"
    elif markers[0].lastgroup != platform:
        state = "different_profile_heading"
    elif foreign:
        state = "other_format_observed"
    else:
        state = "consistent"
    return {
        "state": state,
        "headings": [
            {"profile": m.lastgroup, "line": text.count("\n", 0, m.start()) + 1}
            for m in markers[:8]
        ],
        "more_headings": len(markers) > 8,
        "other_format_line": text.count("\n", 0, foreign.start()) + 1
        if foreign
        else None,
    }


def supports_version(platform, body):
    return boundaries(platform, body)["state"] == "consistent"
