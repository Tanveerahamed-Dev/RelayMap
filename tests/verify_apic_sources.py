"""Verify APIC selections from existing public files offline without importing vendor code.

Pass the folder containing the five original files described in docs/apic.md.
The local name tenant_collection.json refers to the linked Postman JSON.
"""

import argparse
import ast
import hashlib
import json
from pathlib import Path

from relaymap import apic_contract as api
from relaymap.engine import digest, encode
from tests.apic_samples import EXAMPLE, classes, scope

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    "fetch_from_apic.py": "5f01b205faccc89672760cde4b5ec5d57e5a40c4",
    "sample_export.json": "4a827c13a35e10a2c92619c8e24329be8332c70f",
    "tenant_collection.json": "b929f0783a42436e72b3bc903dd29e25b61fc0bb",
    "LICENSE": "261eeb9e9f8b2b4b0d119366dda99c6fd7d35c64",
    "NOTICE": "051088572af551048c4413741a251e2a024235e5",
}


def read(directory):
    files = {}
    for name, expected in SOURCES.items():
        value = (directory / name).read_bytes()
        tag = b"blob " + str(len(value)).encode() + b"\0"
        assert (
            hashlib.sha1(tag + value, usedforsecurity=False).hexdigest() == expected
        ), name
        files[name] = value
    assert EXAMPLE.read_bytes() == files["sample_export.json"]
    assert digest(files["sample_export.json"]) == api.DEMO
    for name in ("LICENSE", "NOTICE"):
        assert (
            ROOT / "third_party" / "network-sketcher-cisco-extension" / name
        ).read_bytes() == files[name]
    return files


def tenant_path(collection):
    def responses(items):
        for item in items:
            if "request" in item:
                yield item["request"]
            yield from responses(item.get("item", []))

    candidates = []
    for item in responses(collection["item"]):
        url = item.get("url")
        if (
            not isinstance(url, dict)
            or item["method"] != "GET"
            or item.get("body")
            or url.get("query")
        ):
            continue
        if url.get("path") == ["api", "node", "class", "fvTenant.json"]:
            suffix = "/" + "/".join(url["path"])
            if url["raw"].endswith(suffix):
                candidates.append(suffix)
    (path,) = candidates
    return path


def check_client(files):
    tree = ast.parse(files["fetch_from_apic.py"])
    functions = {f.name: f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)}

    def statement(name, expected):
        query = ast.dump(ast.parse(expected).body[0])
        assert any(ast.dump(node) == query for node in ast.walk(functions[name])), name

    # The code must contain the selectors and loop, not just matching text in comments.
    statement("_request", 'headers = {"Content-Type": "application/json"}')
    statement(
        "_request", 'headers["Cookie"] = f"' + api.SESSION_NAME + '={self.token}"'
    )
    statement(
        "_request",
        'req=urllib.request.Request(url,data=body,headers=headers,method="POST" if data is not None else "GET")',
    )
    statement(
        "_request", "body = json.dumps(data).encode() if data is not None else None"
    )
    statement("get_class", 'path = f"/api/class/{cls}.json"')
    statement("get_class", 'return self._request(path).get("imdata",[])')
    statement("fetch_mit", '_grab("fabricNodeIdentP")')
    statement("fetch_mit", "for cls in _TOPOLOGY_CLASSES:\n    _grab(cls)")
    statement("fetch_mit", 'return {"totalCount":str(len(imdata)),"imdata":imdata}')
    statement("_grab", "mos=client.get_class(cls,query)")
    assignments = [
        obj
        for obj in tree.body
        if isinstance(obj, ast.Assign)
        and any(
            isinstance(t, ast.Name) and t.id == "_TOPOLOGY_CLASSES" for t in obj.targets
        )
    ]
    (assignment,) = assignments
    classes = set(ast.literal_eval(assignment.value)) | {"fabricNodeIdentP"}
    selected = {k: "/api/class/" + k + ".json" for k in classes if k in api.ROOTS}
    assert len(selected) == 10 and "fvTenant" not in selected
    selected["fvTenant"] = tenant_path(json.loads(files["tenant_collection.json"]))
    assert sorted(selected) == sorted(api.ROOTS) and selected == api.PATHS
    review = api.review(scope())
    assert review["method"] == "GET" and review["max_requests"] == 11
    assert [(r["class"], r["path"]) for r in review["requests"]] == [
        (k, selected[k]) for k in api.ROOTS
    ]
    return selected


def properties(files):
    sample = files["sample_export.json"]
    doc = json.loads(sample)
    fields = {}
    parents = {}
    roots = []
    all_items = []
    paths = {}

    def visit(row, position, base, parent=None):
        ((kind, content),) = row.items()
        if parent is not None:
            assert parents.setdefault(kind, parent) == parent
        elif kind not in roots:
            roots.append(kind)
        attrs = content["attributes"]
        keys = fields.setdefault(kind, [])
        for name in attrs:
            if name not in keys:
                keys.append(name)
        point = [*base, kind]
        assert paths.setdefault(kind, point) == point
        all_items.append({"kind": kind, "fields": attrs, "position": position})
        for index, child in enumerate(content.get("children", []), 1):
            visit(child, [*position, index], [*point, "children"], kind)

    for index, row in enumerate(doc["imdata"], 1):
        visit(row, [index], ["imdata"])
    assert len(doc["imdata"]) == 36 and len(all_items) == 65
    assert fields == api.FIELDS and sum(map(len, fields.values())) == 82
    assert parents == api.PARENT and len(parents) == 19
    assert roots == api.ROOTS
    projected = api.project(sample)
    assert projected == {
        "sample": True,
        "items": all_items,
        "input_count": 36,
        "omitted": 0,
    }
    assert digest(encode(projected)) == api.DEMO_PROJECTION
    for kind, raw in classes(doc).items():
        accepted = api.project(raw, kind)["items"]
        assert [i["fields"] for i in accepted] == [
            i["fields"] for i in all_items if i["kind"] == kind
        ]
    return {
        k: [[*paths[k], "attributes", v] for v in attrs] for k, attrs in fields.items()
    }


def audit(directory, index):
    files = read(directory)
    requests = check_client(files)
    expected = properties(files)
    records = json.loads(index.read_bytes())["controller"]
    records = [r for r in records if r["profile"] == api.PROFILE]
    assert len(records) == 30 and {r["dataset"] for r in records} == set(expected)
    for row in records:
        key = row["dataset"]
        assert row["fields"] == expected[key]
        assert row["method"] == ("GET" if key in requests else None)
        assert row["path"] == requests.get(key) and row["query"] == []
        refs = {r["label"]: r["url"] for r in row["references"]}
        assert refs["synthetic ACI example"].endswith(
            "/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/aci_converter/Input_data/sample_export.json"
        )
        if key in requests:
            assert (
                "/97bfd108cb0b16aa2d35cd2991d60de7af551d7a/aci_converter/src/fetch_from_apic.py#L57-L71"
                in refs["request construction"]
            )
            if key == "fvTenant":
                assert (
                    "/a8c75a16c30889f723d094e8df0bb5decb06f0f7/postman_config/"
                    in refs["tenant list request"]
                )
            else:
                assert refs["class reader"].endswith("#L93-L114") and refs[
                    "class selection"
                ].endswith("#L128-L152")
    print(
        "Five pinned original blobs, including the unchanged sample, license and notice."
    )
    print(
        "11 literal GET paths checked, including the separate plain tenant request. No live queries."
    )
    print(
        "36 root and 29 child records, 30 classes, 19 export-only children, 82 property paths."
    )
    print(
        "All projected native values and positions matched. Per-class fixtures are simulations."
    )
    print("Input", api.DEMO, "Projection", api.DEMO_PROJECTION)
    print("Source index", digest(index.read_bytes()))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions for this audit")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--index", type=Path, default=ROOT / "relaymap" / "source-index.json"
    )
    options = parser.parse_args()
    audit(options.directory, options.index)
