"""Reopen three fictional selected profiles from stock packaged replies, not devices."""

from pathlib import Path
from tempfile import TemporaryDirectory

from .engine import Files, run, verify
from .inventory import inventory, read_file
from .workspace import identification_assets, lab_assets, xr_assets


# The hostname keys identify fictional local capture directories. Every
# command label comes from the installed catalog, not this fixture.
_CASES = (
    ("floor-01", "192.0.2.11", "auto", ("version", "interfaces", "arp", "mac", "lldp")),
    ("metro-01", "192.0.2.250", "cisco_xr", ("version", "vrfs", "ip_interfaces", "arp", "bgp_vrf_summary")),
    ("core-01", "192.0.2.1", "cisco_nxos", ("version", "interfaces", "arp", "mac", "routes")),
)


def build_saved_command_demo(out):
    """Import fifteen explicitly reviewed existing example inputs exactly once."""
    targets = inventory({
        "devices": [
            {"name": name, "host": host, "platform": profile, "datasets": list(datasets)}
            for name, host, profile, datasets in _CASES
        ],
    })
    with (
        lab_assets() as lab,
        identification_assets() as identification,
        xr_assets() as xr,
        TemporaryDirectory(prefix="relaymap-fictional-readers-") as staging,
    ):
        replies = Path(staging)
        for name, _, profile, datasets in _CASES:
            selected = replies / name
            selected.mkdir()
            for dataset in datasets:
                if profile == "cisco_xr":
                    original = (identification if dataset == "version" else xr) / "responses"
                else:
                    original = lab / "before"
                data = read_file(original / name / (dataset + ".txt"), 1 << 20)
                with (selected / (dataset + ".txt")).open("xb") as marker:
                    marker.write(data)
        run(targets, Files(replies), out)
    return verify(out)
