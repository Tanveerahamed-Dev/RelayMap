"""Read-only audit of four public Cisco DevNet files. See docs/manager.md."""

import hashlib
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from relaymap import manager_contract as contract
from relaymap.engine import verify
from relaymap.manager_analysis import observations
from relaymap.manager_capture import collect
from relaymap.manager_input import Export
from tests.manager_samples import DATA

PINS = {
    "sample_sdwan_export.json": "6c7e61262dea0ad8e2b7e51c2378393351b3efce",
    "models_vmanage.py": "afebd7428be7b17cb46d71457598947f5d27a926",
    "models_base.py": "3e9fb68de53b75b2524bb962e3da17af93625430",
    "fetch_from_vmanage.py": "7717be9960cb15185e14506afd22e859798bc47d",
}


def read(root, name):
    raw = (root / name).read_bytes()
    # Verify a Git object ID, not a cryptographic signature.
    obj = hashlib.sha1(
        b"blob " + str(len(raw)).encode() + b"\x00" + raw, usedforsecurity=False
    ).hexdigest()
    assert obj == PINS[name], (
        f"Unexpected public file. Check source revision and line endings for {name}."
    )
    return raw


def audit(folder):
    source = folder / "sample_sdwan_export.json"
    sample = json.loads(read(folder, source.name))
    exporter = read(folder, "fetch_from_vmanage.py").decode()
    base = read(folder, "models_base.py").decode()
    models = read(folder, "models_vmanage.py").decode()
    for key, route in contract.PATHS.items():
        if key == "devices":
            assert f'_grab("{route}",' in exporter
        else:
            assert '_grab(f"' + route + '?deviceId={sysip}"' in exporter
    assert "api_params = ('deviceId',)" in base
    assert all(
        code in base
        for code in (
            "payload['header']['fields']",
            "field['property']",
            "payload['data']",
        )
    )
    assert all(
        repr(k) in models
        for k in (
            "uuid",
            "deviceId",
            "host-name",
            "site-id",
            "device-type",
            "device-model",
            "reachability",
        )
    )
    print(
        f"Four verified Git blobs. {len(contract.PATHS)} documented paths, including the four deviceId queries."
    )
    rows = contract.export_tables(sample)
    checked = 0
    observed = 0
    demo = json.loads(DATA.read_bytes())
    for table, keys in contract.PROPERTIES.items():
        assert len(keys) == len(set(keys))

        def flat(values, key=table):
            if key == "devices":
                return values
            return [item for group in values.values() for item in group]

        native = flat(sample[table])
        allowed = flat(rows[table])
        for field in keys:
            assert any(field in row for row in native), (table, field)
            checked += 1
        for actual, original in zip(allowed, native, strict=True):
            assert actual == {k: original[k] for k in keys if k in original}
            observed += 1
        for item in flat(demo[table]):
            assert set(item) <= set(keys)
            for prop, value in item.items():
                assert any(
                    prop in source and type(source[prop]) is type(value)
                    for source in native
                ), (table, prop)
        print(table, len(allowed), "source records,", len(keys), "bound fields")
    assert (observed, checked) == (424, 92)
    print(
        f"{observed} original rows, {checked} table-specific field bindings. Synthetic names and types checked."
    )
    assert not any(
        sample[k][owner]
        for k in ("lldp_neighbors", "cdp_neighbors")
        for owner in sample[k]
    )
    print(
        "LLDP and CDP have no records in the pinned sample. No neighbor schema or calls enabled."
    )
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch("socket.socket", side_effect=AssertionError("offline only")),
    ):
        dest = Path(tmp) / "export"
        result = collect(None, Export(source), dest)
        assert result == verify(dest)
        assert result["manager"]["gaps"] == 9 and result["manager"]["unselected"] == 0
        assert (dest / "responses" / "1.json").read_bytes() == source.read_bytes()
        data = observations(result)
    # Count opposite records independently of the projection indexes.
    reports = [
        (local, r) for local, group in sample["bfd_sessions"].items() for r in group
    ]
    opposite = mirrored = 0
    for local, entry in reports:
        matches = [
            r
            for peer, r in reports
            if peer == entry["system-ip"]
            and r["system-ip"] == local
            and r["local-color"] == entry["color"]
            and r["color"] == entry["local-color"]
            and r["proto"] == entry["proto"]
        ]
        assert len(matches) == 1
        opposite += 1
        reverse = matches[0]
        mirrored += all(
            entry[a] == reverse[b]
            for a, b in (
                ("src-ip", "dst-ip"),
                ("dst-ip", "src-ip"),
                ("src-port", "dst-port"),
                ("dst-port", "src-port"),
            )
        )
    assert opposite == data["reciprocal_pairs"] * 2 == 100
    assert mirrored == data["mirrored_pairs"] * 2 == 88
    assert Counter(w["match"] for w in data["wan_interfaces"]) == {
        "single_record": 16,
        "both_families": 12,
    }
    assert data["reasons"] == {
        "empty_export_or_failure": 9,
        "peer_site_difference": 5,
        "transport_endpoints_different": 12,
    }
    assert len(data["control_connections_history"]) == 19
    print(
        "50 reciprocal BFD pairs, 44 mirrored pairs, 12 dual-family WAN bindings, 19 history rows and 26 review items."
    )


if __name__ == "__main__":
    audit(Path(sys.argv[1]))
