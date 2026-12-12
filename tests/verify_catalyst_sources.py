"""Audit Catalyst Center 2.3.7.9 source and test shapes without importing vendor code."""

import argparse
import ast
import hashlib
import json
import subprocess
import zipfile
from functools import cache
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from relaymap import catalyst_contract as contract

PIN = "d6ac865d9e7c5cc9a7751a396369cf040f820f7f"
WHEEL = "ea9844164b7044370f7a525106b44c49fc74dbc7a57109fe72bc655d4ae576b2"
VERSION = "v2_3_7_9"
OPERATIONS = {
    "device_count": ("devices", "get_device_count"),
    "devices": ("devices", "get_device_list"),
    "interface_count": ("devices", "get_device_interface_count"),
    "interfaces": ("devices", "get_all_interfaces"),
    "topology": ("topology", "get_physical_topology"),
}
EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "catalyst"


def git(root, *args):
    return subprocess.check_output(["git", "--no-lazy-fetch", "-C", str(root), *args])


def function(tree, name):
    found = [
        fn
        for fn in ast.walk(tree)
        if isinstance(fn, ast.FunctionDef) and fn.name == name
    ]
    assert len(found) == 1, name
    return found[0]


def schema(tree):
    # The pinned validators contain a static JSON literal with indentation removed.
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "loads"
        ):
            value = node.args[0]
            assert isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
            assert value.func.attr == "replace" and isinstance(
                value.func.value, ast.Constant
            )
            return json.loads(value.func.value.value.replace("\n" + " " * 16, ""))
    raise AssertionError("missing schema literal")


def sample(tree, name):
    fn = function(tree, name)
    matching = [
        n
        for n in ast.walk(fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "dumps"
    ]
    assert len(matching) == 1
    return ast.literal_eval(matching[0].args[0])


def method(fn, key):
    assignments = {
        ast.unparse(k): a.value
        for a in ast.walk(fn)
        if isinstance(a, ast.Assign)
        for k in a.targets
    }
    assert ast.literal_eval(assignments["e_url"]) == contract.PATHS[key]
    assert (
        ast.unparse(assignments["endpoint_full_url"])
        == "apply_path_params(e_url, path_params)"
    )
    calls = [
        n
        for n in ast.walk(fn)
        if isinstance(n, ast.Call) and ast.unparse(n.func).startswith("self._session.")
    ]
    assert calls
    for call in calls:
        assert ast.unparse(call.func) == "self._session.get"
        assert len(call.args) == 1 and ast.unparse(call.args[0]) == "endpoint_full_url"
        assert {n.arg for n in call.keywords} in ({"params"}, {"headers", "params"})
    if key in contract.COUNT_KEYS:
        doc = ast.get_docstring(fn)
        assert "offset >= 1" in doc or "1-based indexing" in doc
        assert "Min: 1, Max: 500" in doc
        args = {n.arg for n in fn.args.args}
        entries = {
            (k.value, v.id)
            for n in ast.walk(fn)
            if isinstance(n, ast.Dict)
            for k, v in zip(n.keys, n.values, strict=True)
            if isinstance(k, ast.Constant) and isinstance(v, ast.Name)
        }
        for param in ("offset", "limit"):
            assert param in args and (param, param) in entries
        for offset, limit in ((1, 500), (501, 1)):
            item = contract.Request(key, "page", offset, limit)
            assert parse_qsl(urlsplit(item.path()).query) == [
                ("offset", str(offset)),
                ("limit", str(limit)),
            ]


def run(root, wheel=None):
    if not __debug__:
        raise ValueError("verification requires Python assertions")
    assert git(root, "rev-parse", PIN + "^{commit}").decode().strip() == PIN
    assert contract.API_VERSION == "2.3.7.9" and set(OPERATIONS) == set(contract.PATHS)
    paths = git(root, "ls-tree", "-r", "--name-only", PIN).decode().splitlines()
    validators = [
        p
        for p in paths
        if p.startswith("tests/models/validators/" + VERSION + "/jsd_")
        and p.endswith(".py")
    ]

    @cache
    def module(path):
        assert path in paths
        data = git(root, "show", PIN + ":" + path)
        if path.startswith("catalystcentersdk/") and wheel is not None:
            with zipfile.ZipFile(wheel) as package:
                assert package.read(path) == data, path
        return ast.parse(data.decode("utf8"))

    if wheel is not None:
        assert hashlib.sha256(wheel.read_bytes()).hexdigest() == WHEEL
    auth = module("catalystcentersdk/restsession.py")
    assert any(
        k.value == contract.HEADER and "token" in ast.unparse(v).lower()
        for n in ast.walk(auth)
        if isinstance(n, ast.Dict)
        for k, v in zip(n.keys, n.values, strict=True)
        if isinstance(k, ast.Constant)
    )
    mocks = module(f"tests/mock/server/{VERSION}.py")
    types = {}
    for key, (owner, name) in OPERATIONS.items():
        fn = function(module(f"catalystcentersdk/api/{VERSION}/{owner}.py"), name)
        method(fn, key)
        test = function(
            module(f"tests/api/{VERSION}/test_{owner}.py"), "is_valid_" + name
        )
        ids = [
            node.value.split("_")[1]
            for node in ast.walk(test)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.value.startswith("jsd_")
        ]
        assert len(ids) == 1
        (datafile,) = [
            p for p in validators if ids[0].endswith(Path(p).stem.removeprefix("jsd_"))
        ]
        props = schema(module(datafile))["properties"]
        reply = sample(mocks, owner + "_" + name + "_response")
        assert set(props) == set(reply) == {"version", "response"}
        assert props["version"]["type"] == "string" and isinstance(
            reply["version"], str
        )
        response = props["response"]
        actual = contract.project(key, json.dumps(reply).encode())
        if key in contract.COUNT_KEYS.values():
            assert response["type"] == "integer" and type(actual) is int
        else:
            if key == "topology":
                assert response["type"] == "object"
                assert (
                    set(response["properties"])
                    == set(reply["response"])
                    == {"id", "nodes", "links"}
                )
                assert response["properties"]["id"]["type"] == "string"
            for group in ("nodes", "links") if key == "topology" else (key,):
                zone = response["properties"][group] if key == "topology" else response
                assert zone["type"] == "array"
                row = actual[group][0] if key == "topology" else actual[0]
                props_ = zone["items"]["properties"]
                assert set(row) == set(contract.FIELDS[group]) <= props_.keys()
                types[group] = {k: props_[k]["type"] for k in row}
                for k in row:
                    assert types[group][k] == (
                        "number"
                        if (group, k) == ("devices", "lastUpdateTime")
                        else "string"
                    )
        print(
            key,
            fn.lineno,
            fn.end_lineno,
            name,
            contract.PATHS[key],
            Path(datafile).name,
        )
    assert set(types) == set(contract.FIELDS) and sum(map(len, types.values())) == 64

    cursor = contract.Cursor(
        contract.parse_scope(json.loads((EXAMPLE / "scope.json").read_bytes()))
    )
    names = {"scope.json"}
    while action := cursor.pending:
        assert action.filename() not in names
        names.add(action.filename())
        data = (EXAMPLE / action.filename()).read_bytes()
        native = json.loads(data)
        # No field or value in the generated example may vanish in projection.
        result = contract.project(action.key, data)
        assert set(native) == {"response", "version"} and result == native["response"]
        if action.key in contract.COUNT_KEYS or action.key == "topology":
            for group in (
                ("nodes", "links") if action.key == "topology" else (action.key,)
            ):
                for row in result[group] if group in ("nodes", "links") else result:
                    for col, v in row.items():
                        assert type(v) in (
                            (int, float) if types[group][col] == "number" else (str,)
                        )
        cursor.consume(action, result)
    assert cursor.halt is None and cursor.topology_seen and len(names) == 11
    assert names == {p.name for p in EXAMPLE.glob("*.json")}
    print(
        "Five GETs, two page parameters, token header, five SDK examples, 64 typed fields and ten simulation files passed."
    )
    if wheel:
        print(
            "Wheel digest, session module and both versioned API modules matched the pinned checkout."
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--wheel", type=Path)
    args = parser.parse_args()
    run(args.checkout, args.wheel)
