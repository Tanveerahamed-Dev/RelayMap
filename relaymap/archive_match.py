"""Map saved events to readers. The live command registry never imports this module."""

import hashlib
import re
from collections import defaultdict
from functools import lru_cache

from . import archive_cisco, ios_health, recorded_advertised, recorded_ios, recorded_vrf
from .archive_prior import scope_for
from .catalog import COMMANDS, profile_commands
from .operation_sources import catalog

# Complete, distinct saved request fingerprints. The values contain neither
# executable command strings nor any device configuration. See docs/archives.md.
PEER = "peer_recording"
PRIVATE_REQUESTS = ("scoped_recording", PEER)
OFFLINE = (
    "recorded",
    recorded_ios.ALIAS,
    recorded_ios.SOURCE,
    archive_cisco.FORM,
    *PRIVATE_REQUESTS,
)

_RECORDED = {
    "3f12dca86bb75dc3212dfca8c177486c6ef97b665cc967802f124c6a385148a8": (
        "ntp",
        ("cisco@ios", "cisco@ios-xe"),
    ),
    "dd848b142e07702de94051d35e7ea1b829bb369c445dfa947e28545f48f73798": (
        "arp",
        ("cisco@ios", "cisco@ios-xe"),
    ),
    "b1dc3e2dd08a8a4165596c6711b80585ec3880a9a64a85309f723fd760cb6d23": (
        "bundles",
        ("cisco@ios",),
    ),
    "42c6417877bc7b9524608c789c01c5df6d2d2d0d3023d6bdbf024c7fd7f3cc5c": (
        "cdp",
        ("cisco@ios", "cisco@ios-xe"),
    ),
    "2f3048219e58b1bdbe13a60b8b893968cca27fd94a59ef2900f4ae9e59e35ef6": (
        "cef_detail",
        ("cisco@ios",),
    ),
    "afc56fd8cf04f6b4863f5dad57e823145b3561e683adbe2bf496afb6e8275769": (
        "dhcp_bindings",
        ("cisco@ios",),
    ),
    "76ce3d36ee98ad1ea83553be3db8b4b42c45b9ee3395204fa49a0f89af6583b8": (
        "interface_detail",
        ("cisco@ios", "cisco@ios-xe"),
    ),
    "60a204353ceec9ecd22a4d690c11247f6d51215cf9e2905fbba4d89ef22e791f": (
        "inventory",
        ("cisco@ios", "cisco@ios-xe"),
    ),
    "431d13c44c9aac55e6cd65defd78b89a0f42964a17b8e127731358fd707c6a60": (
        "ip_interfaces",
        ("cisco@ios",),
    ),
    "c97761456f508557437f558230139008161a898157825ce1cf5d2b030dc5c674": (
        "ipv6_neighbors",
        ("cisco@ios", "cisco@ios-xe"),
    ),
    "bb5033cf91f89ee2c6b6f6d270cdd3a696ae35f1bb8a47f246428ff805fd23ab": (
        "lldp",
        ("cisco@ios", "cisco@ios-xe"),
    ),
    "75c9064b093e7299b62207f3879aa972a99f101dd60ef4659915d4054a73275c": (
        "lldp_summary",
        ("cisco@ios", "cisco@ios-xe"),
    ),
    "8659f2689e614cea546f9d26cbfbd3cc00baef65dbb131a54bbd4e393d50ac41": (
        "mac",
        ("cisco@ios", "cisco@ios-xe"),
    ),
    "4d0aa56a01e5c181944afdac0b956f60398a509c37e5e2634976aafcfaf8e386": (
        "ospf",
        ("cisco@ios", "cisco@ios-xe"),
    ),
    "96d42464d96f5840978e8ae1a9f590ee5344c8d65d3a930ceeb7d8d028e0f1fa": (
        "poe",
        ("cisco@ios", "cisco@ios-xe"),
    ),
    "ee9194c0df60f3e8fdba61ee8c189ec68a0b082d3555576addb98f2ad068f4d9": (
        "route_summary",
        ("cisco@ios", "cisco@ios-xe"),
    ),
    "a5988aca3cb778cec82b778c79f5861767a589a1666152a4369264dd3bd02b4e": (
        "routes",
        ("cisco@ios", "cisco@ios-xe"),
    ),
    "701c6b9b7ce6b91c918651d830bc0f561ff44e444ad780ac87f257f7b502be8a": (
        "snooping",
        ("cisco@ios",),
    ),
    "f2f18be3a0aee1616cc8ed24705d2db4c78138b676296c4cdf079b99695437bd": (
        "stack",
        ("cisco@ios",),
    ),
    "2f9f61380efeeb833bebc2b9c5c52fb46aa1ec58d88116823856905390da9095": (
        "vlans",
        ("cisco@ios", "cisco@ios-xe"),
    ),
    "853b8f1d50c1344afe4cc5593c57059c1142ab1fbde0c102f9cfc0deea2395ab": (
        "vrfs",
        ("cisco@ios", "cisco@ios-xe"),
    ),
}


@lru_cache(maxsize=1)
def _indexes():
    database = catalog()
    profiles = {key: r["profile"] for key, r in database["families"].items()}
    rows = {
        key: {p["sha256"]: tuple(p["rows"]) for p in r["cli"]}
        for key, r in database["family_positions"].items()
    }
    exact = defaultdict(dict)
    for platform, selectors in COMMANDS.items():
        if platform == ios_health.PROFILE:
            selectors = profile_commands(platform)
        for selection, request in selectors.items():
            if request in exact[platform]:
                raise ValueError("ambiguous fixed reader")
            exact[platform][request] = selection
    return profiles, rows, exact


def identify(version):
    if not isinstance(version, dict):
        return None, None
    vendor, family = version.get("vendor"), version.get("family")
    if not all(
        isinstance(v, str) and re.fullmatch(r"[a-z0-9.-]{1,40}", v)
        for v in (vendor, family)
    ):
        return None, None
    key = vendor + "@" + family
    profile = _indexes()[0].get(key)
    return (key, profile) if profile else (None, None)


def filtered_reference(family, name):
    """A literal matrix prefix plus one exact filter. No command equivalence."""
    if (
        family not in ("cisco@ios", "cisco@ios-xe")
        or not isinstance(name, str)
        or not 8 < len(name) <= 1024
        or not name.isascii()
        or not recorded_vrf.has_filter(name)
    ):
        return None
    base = name[:-8]
    positions = _indexes()[1][family].get(
        hashlib.sha256(base.encode("ascii")).hexdigest()
    )
    if positions:
        return base, positions
    return None


def classify(family, name, *, legacy=False):
    profiles, rows, exact = _indexes()
    profile = profiles.get(family)
    if (
        type(legacy) is not bool
        or not profile
        or not isinstance(name, str)
        or not 0 < len(name) <= 1024
    ):
        return "unknown", None, ()
    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()
    positions = rows[family].get(digest, ())
    if name in exact[profile]:
        return "exact", exact[profile][name], positions
    if profile == "cisco_ios" and digest in _RECORDED:
        dataset, permitted = _RECORDED[digest]
        if family in permitted:
            return "recorded", dataset, positions
    if profile == ios_health.PROFILE:
        binding = recorded_ios.classify(family, name)
        if binding and (binding[1] != recorded_ios.ALIAS or legacy is True):
            dataset, form = binding
            return form, dataset, positions
        if legacy is False and recorded_advertised.identify(family, name):
            return PEER, recorded_advertised.DATASET, positions
        scope = scope_for(family, name, legacy=legacy)
        if scope:
            return "scoped_recording", scope.dataset, positions
        dataset = archive_cisco.identify(family, name, legacy=legacy)
        if dataset:
            return archive_cisco.FORM, dataset, positions
        if not positions and filtered_reference(family, name):
            # Keep literal row positions reserved for the entire saved text.
            return "filtered", None, ()
    return ("published" if positions else "unknown"), None, positions
