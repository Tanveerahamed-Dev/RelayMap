"""Compare selected fields with local copies of primary sources. No SDK execution."""

import ast
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path
from unittest.mock import patch

from relaymap.reference_input import (
    ARP,
    COLUMNS,
    HEADINGS,
    VERSION,
    device_bytes,
    inventory_bytes,
)

# See docs/reference.md for exact revisions, excerpts and normalization.
PINS = {
    "ipfabric-8.2.0-py3-none-any.whl": "902d248d320774b957c2dc0f48fc858a7d6ac1ebcfa867ec53200fdfbfd4d45f",
    "inventory.md": "f97a05faaaf7f0e04bbdc440bb2ecb9e769a7616014e5e47f0b7d78a00142f61",
    "retrieving_device_json_file.md": "5e9b067a9e3c1a9b3ff60ce4ead347b4baeddbecfc0ca4ff1c45b663c0246032",
    "ipf_device_search.json": "1ab754b402fbbeefa5eaa7298e5d7126c2386e2df9475417304902b5272c38cd",
    "ipf_device_search.csv": "0cec2c78d2391769f7b910a1a72d5739ad4179ed343163f8212f7b882cddf300",
}


def check_wheel(archive):
    with zipfile.ZipFile(io.BytesIO(archive)) as wheel:
        search = ast.parse(wheel.read("ipfabric/scripts/device_search.py"))
        model = ast.parse(wheel.read("ipfabric/models/device.py"))
    (defaults,) = [
        n.value
        for n in search.body
        if isinstance(n, ast.Assign)
        and any(
            isinstance(k, ast.Name) and k.id == "DEFAULT_COLUMNS" for k in n.targets
        )
    ]
    assert tuple(ast.literal_eval(defaults)) == COLUMNS
    (device,) = [
        c for c in model.body if isinstance(c, ast.ClassDef) and c.name == "Device"
    ]
    fields = set()
    for item in device.body:
        if not isinstance(item, ast.AnnAssign):
            continue
        name = item.target.id
        if isinstance(item.value, ast.Call):
            for value in item.value.keywords:
                if value.arg == "alias":
                    name = ast.literal_eval(value.value)
        fields.add(name)
    assert set(COLUMNS) <= fields and "sn" in fields and "sn" not in COLUMNS
    print(
        len(COLUMNS),
        "Device Inventory Search default names and corresponding Device fields verified via AST.",
    )


def audit(folder):
    def read(name):
        data = (folder / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == PINS[name], name
        return data

    check_wheel(read("ipfabric-8.2.0-py3-none-any.whl"))
    definitions = read("inventory.md").decode()
    for field in (*COLUMNS, "sn"):
        assert "(" + field + ")" in definitions, field
    assert (
        "Serial Number (snHw)" in definitions
        and "Unique serial number (sn)" in definitions
    )
    source_json = read("ipf_device_search.json")
    source_csv = read("ipf_device_search.csv")
    assert source_csv.decode().splitlines()[0] == ",".join(
        '"' + k + '"' for k in HEADINGS
    )
    rows = inventory_bytes(source_json)["rows"]
    assert len(rows) == 1 and rows == inventory_bytes(source_csv)["rows"]
    assert set(json.loads(source_json)[0]) == set(COLUMNS) - {"loginIpv6"}
    print(
        len(HEADINGS),
        "published CSV headings matched. JSON and CSV examples give the same row.",
    )
    # Only terminate the first complete ARP item and its enclosing array/object.
    # The example in the documentation deliberately ends with an ellipsis.
    excerpt = read("retrieving_device_json_file.md").decode().splitlines()
    assert excerpt[15].startswith("```json") and excerpt[54].strip() == "..."
    partial = "\n".join(excerpt[16:54]).rstrip()
    assert partial.endswith("},")
    raw = (partial[:-1] + "]}").encode()
    observed = json.loads(raw)
    detail = device_bytes(raw)
    assert (
        detail["ip"] == observed["ip"]
        and detail["isLoggedIn"] == observed["isLoggedIn"]
    )
    assert detail["timestamp"] == observed["timestamp"]
    assert detail["snHw"] == observed["sn"]["snHw"]
    assert detail["versionDetail"] == {
        k: observed["versionDetail"][k] or None for k in VERSION
    }
    (record,) = observed["arp"]
    assert set(ARP) <= record.keys()
    (row,) = detail["arp"]
    assert row["ip"] == record["ip"] and row["intL3Name"] == record["intL3Name"]
    assert row["mac"].replace(":", "") == record["mac"].replace(".", "")
    assert not any(
        observed[k] in json.dumps(detail)
        for k in ("credentialsId", "logFile", "vTaskId", "vCollectId")
    )
    print(
        "Partial device JSON example checked. One ARP item, five version fields and no retained opaque IDs or log paths."
    )


if __name__ == "__main__":
    with patch("socket.socket", side_effect=AssertionError("offline only")):
        audit(Path(sys.argv[1]))
