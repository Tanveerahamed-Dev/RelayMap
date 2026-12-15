# Build the console and GUI from one module inventory and one shared runtime.
import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, copy_metadata

base = Path(SPECPATH).parent
sys.path.insert(0, str(base))
from relaymap.catalog import all_templates
from relaymap.archive_cisco import template_files as offline_templates
assets = [
    (str(base / "relaymap" / "ui"), "relaymap/ui"),
    (str(base / "relaymap" / "source-index.json"), "relaymap"),
    (str(base / "examples" / "demo"), "examples/demo"),
    (str(base / "examples" / "lab"), "examples/lab"),
    (str(base / "examples" / "controller"), "examples/controller"),
    (str(base / "examples" / "routing"), "examples/routing"),
    (str(base / "examples" / "wireless"), "examples/wireless"),
    (str(base / "examples" / "dashboard"), "examples/dashboard"),
    (str(base / "examples" / "identification"), "examples/identification"),
    (str(base / "examples" / "switching"), "examples/switching"),
    (str(base / "examples" / "vedge"), "examples/vedge"),
    (str(base / "examples" / "manager"), "examples/manager"),
    (str(base / "examples" / "catalyst"), "examples/catalyst"),
    (str(base / "examples" / "routeros"), "examples/routeros"),
    (str(base / "examples" / "xr"), "examples/xr"),
    (str(base / "examples" / "route-limits"), "examples/route-limits"),
    (str(base / "examples" / "campus-access"), "examples/campus-access"),
    (str(base / "examples" / "batch"), "examples/batch"),
    (str(base / "examples" / "apic"), "examples/apic"),
    (str(base / "examples" / "junos-chassis"), "examples/junos-chassis"),
    (str(base / "examples" / "forwarding"), "examples/forwarding"),
    (str(base / "examples" / "ip-interfaces"), "examples/ip-interfaces"),
    (str(base / "examples" / "ios-health"), "examples/ios-health"),
    (str(base / "third_party" / "network-sketcher-cisco-extension"), "licenses/network-sketcher-cisco-extension"),
    (str(base / "examples" / "accounts" / "inventory.json"), "examples/accounts"),
    (str(base / "third_party" / "ntc-templates"), "licenses/ntc-templates"),
]
templates = ["templates/" + name for name in sorted(set(all_templates()) | offline_templates())]
template_files = collect_data_files("ntc_templates", includes=templates)
if len(template_files) != len(templates):
    raise RuntimeError("Incomplete template bundle")
assets += template_files
for dist in ["ntc-templates", "textfsm", "paramiko", "cryptography", "bcrypt",
             "cffi", "pycparser", "PyNaCl", "invoke"]:
    assets += copy_metadata(dist)
for license_file in Path(sys.base_prefix).glob("LICENSE*"):
    if license_file.is_file():
        assets.append((str(license_file), "licenses/python"))

a = Analysis([str(base / "windows" / "entry.py")], pathex=[str(base)], datas=assets,
             excludes=["pytest", "tests", "unittest.mock"], noarchive=False)
pyz = PYZ(a.pure)
gui = EXE(pyz, a.scripts, [], exclude_binaries=True, name="RelayMap",
          console=False, strip=False, upx=False)
cli = EXE(pyz, a.scripts, [], exclude_binaries=True, name="RelayMap-CLI",
          console=True, strip=False, upx=False)
coll = COLLECT(gui, cli, a.binaries, a.datas, strip=False, upx=False, name="RelayMap")
