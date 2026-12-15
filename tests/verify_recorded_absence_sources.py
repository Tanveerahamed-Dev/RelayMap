"""Offline scope checks. Public fixtures establish populated counterexamples only."""

import argparse
import ast
import hashlib
import json
import re
import unittest
from pathlib import Path

from relaymap import recorded_absence as reader
from tests.verify_operation_sources import Matrix

GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
ROOT = Path("src/genie/libs/parser")
PAGES = {
    "200121752": (
        "c6230f8fff04d0d46333fad6ac752db693472cf64a60892ac75bd014be9059bc",
        152,
    ),
    "200121755": (
        "96e5db38b806fb40e754b9b92567ca82fa09a8cf37286954004f88ee1ebf18ee",
        165,
    ),
}
SOURCES = {
    "ios/show_bgp.py": "d1483a7bdf8d57cd6c6b2a714356b43e0ab4546974d0fb1c31b207e2f4ac2ef9",
    "iosxe/show_ip_bgp.py": "fa716901891deb6cd9977d80cac83b99ff43b91fcb8e31acfad3eebde2d3c5c8",
    "iosxe/show_monitor.py": "c41bc3f0476aac634aafebd2c783cb215f6ffcb06eb398a306234d6b65cf171e",
}
TEMPLATE = "ShowIpBgpTemplatePeerPolicy"
SAMPLES = {
    TEMPLATE + "/cli/equal/golden_output": (
        "f1efaf715785a76c18bff7902215a9c3d457a70261b87385fa6de96f35707a0a",
        "008135fd64993c5ffd4b87808f8f7d241814c51cd595f54a3cde5a833be6adbd",
    ),
    TEMPLATE + "/cli/equal/golden_output_1": (
        "e1ac076e70240aee7d776faac1c58f44ff41c0aeddd685e10c06974d71ccabe3",
        "ccb3e35fe20ba36eb85abc651db9b3214094c7a90856897ccb8421f302dd145c",
    ),
    TEMPLATE + "/cli/equal/golden_output_2": (
        "5923a4e3dff1f8b5ff1ba6614ae79a2d7bf63b29798107dcd5ea56dfc124514a",
        "e62fb20b4f9c02c7403c2168341c5441b63f6f73714817d389efad22a243b1bd",
    ),
    "ShowMonitor/cli/equal/golden_output7": (
        "c03eb35b3c485da66167348e8536aeb32e1129130f36aad508684b3fe30681ab",
        "27592b3b1f263d87022fd8b995f8f5530fb6058517e10e56984da43f535cc966",
    ),
}
ARGUMENTS = "d257bd98cbf2d7d4b5e33cef5dcad2120892c38b911b7928b846979b24a01c06"
CHECK = unittest.TestCase()


def read(path, pin):
    with path.open("rb") as stream:
        raw = stream.read(1_000_001)
    if len(raw) > 1_000_000 or hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("unverified public source")
    return raw


def declarations(root):
    def methods(path, key):
        module = ast.parse(read(root / path, SOURCES[path]))
        (definition,) = [
            n for n in module.body if isinstance(n, ast.ClassDef) and n.name == key
        ]
        return definition

    def commands(definition):
        (values,) = [
            ast.literal_eval(n.value)
            for n in definition.body
            if isinstance(n, ast.Assign) and n.targets[0].id == "cli_command"
        ]
        return values

    ios = methods("ios/show_bgp.py", TEMPLATE)
    CHECK.assertEqual(ios.bases[0].id, TEMPLATE + "_iosxe")
    named, base = commands(methods("iosxe/show_ip_bgp.py", TEMPLATE))
    _, span = commands(methods("iosxe/show_monitor.py", "ShowMonitor"))
    args = json.loads(
        read(
            root / "iosxe/tests/ShowMonitor/cli/equal/golden_output7_arguments.json",
            ARGUMENTS,
        )
    )
    CHECK.assertEqual(args, {"session": "all"})
    return base, named, span.format(**args)


def check(genie, pages):
    base, named, span = declarations(genie / ROOT)
    CHECK.assertEqual(base, "show ip bgp template peer-policy")
    CHECK.assertEqual(span, "show monitor session all")
    for page, (pin, span_row) in PAGES.items():
        doc = Matrix()
        doc.feed(read(pages / (page + ".html"), pin).decode())
        doc.close()
        for text, row in ((base, 30), (span, span_row)):
            positions = [
                i
                for i, (line, modes) in enumerate(doc.rows, 1)
                if line == text and "CLI" in modes
            ]
            CHECK.assertEqual(positions, [row])
            for family in ("cisco@ios", "cisco@ios-xe"):
                CHECK.assertIsNone(reader.identify(family, text))

    samples = genie / ROOT / "iosxe/tests"
    for stem, (text_pin, expected_pin) in SAMPLES.items():
        raw = read(samples / (stem + "_output.txt"), text_pin)
        (entry,) = ast.parse(read(samples / (stem + "_expected.py"), expected_pin)).body
        expected = ast.literal_eval(entry.value)
        body = raw
        if stem.startswith(TEMPLATE + "/"):
            (echo, body) = raw.lstrip().split(b"\n", 1)
            request = echo.decode().partition("#")[2].strip()
            keys = list(expected["peer_policy"])
            CHECK.assertEqual(
                request, base if len(keys) == 2 else named.format(template_name=keys[0])
            )
            labels = re.findall(
                r"^\s*Template:\s*([^,\s]+),", body.decode(), re.MULTILINE
            )
        else:
            keys = list(expected["session"])
            labels = re.findall(
                r"^\s*Session +([0-9]+)\s*$", body.decode(), re.MULTILINE
            )
        CHECK.assertTrue(keys)
        CHECK.assertEqual(labels, keys)
        for role in (reader.TEMPLATES, reader.SPAN):
            for response in (raw, body, body.strip() + b"\r\n\r\n"):
                with CHECK.assertRaisesRegex(ValueError, "^absence_unconfirmed$"):
                    reader.parse(role, response)
    print(
        "Verified two matrix pages, three Genie source files and four populated fixture pairs at",
        GENIE,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("genie", type=Path)
    parser.add_argument("pages", type=Path)
    options = parser.parse_args()
    check(options.genie, options.pages)
