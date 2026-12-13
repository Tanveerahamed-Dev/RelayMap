"""Local test responses derived only from the pinned synthetic Cisco export.

Class responses are simulations. The exporter supplies the totalCount/imdata
envelope and the example supplies every object and property. No real APIC.
"""

import json
from pathlib import Path

from relaymap import apic_contract as api
from relaymap.engine import encode

HOME = Path(__file__).resolve().parents[1] / "examples" / "apic"
EXAMPLE = HOME / "sample_export.json"


def document():
    return json.loads(EXAMPLE.read_bytes())


def scope(classes=None, *, host="192.0.2.11", port=443):
    raw = json.loads((HOME / "scope.json").read_bytes())
    raw.update(controller=host, port=port)
    if classes is not None:
        raw["classes"] = list(classes)
    return api.parse_scope(raw)


def envelope(objects):
    return encode({"totalCount": str(len(objects)), "imdata": objects})


def classes(doc=None):
    items = (doc or document())["imdata"]
    # Keep top-level class attributes. Nested policy belongs to exports only.
    return {
        key: envelope(
            [
                {key: {"attributes": entry[key]["attributes"]}}
                for entry in items
                if key in entry
            ]
        )
        for key in api.ROOTS
    }


def split(root, doc=None, chosen=None):
    root.mkdir()
    for key, data in classes(doc).items():
        if chosen is None or key in chosen:
            (root / (key + ".json")).write_bytes(data)
    return root
