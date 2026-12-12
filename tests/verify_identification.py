"""Offline mixed-record checks using only a pinned public fixture corpus.

The eight matching-literal profiles here are parser checks. The default
automatic network plan still uses the four explicitly permitted profiles.
"""

import io
import re
import subprocess
import sys
from collections import Counter
from itertools import product

from relaymap.catalog import COMMANDS, parse
from relaymap.identification import supports_version
from relaymap.inventory import DETECTABLE, identify, version_command
from tests.test_catalog import COMMIT


def examples(repo):
    def git(*args, body=None):
        return subprocess.check_output(
            ["git", "--no-lazy-fetch", "-C", str(repo), *args], input=body
        )

    names = (
        git("ls-tree", "-r", "--name-only", COMMIT, "--", "tests").decode().splitlines()
    )
    paths = [
        name
        for name in names
        if name.endswith(".raw")
        and re.search(r"version|sysinfo|system_information", name.split("/")[2])
    ]
    stream = io.BytesIO(
        git(
            "cat-file",
            "--batch",
            body="".join(COMMIT + ":" + p + "\n" for p in paths).encode(),
        )
    )
    for name in paths:
        _, kind, length = stream.readline().split()
        assert kind == b"blob"
        data = stream.read(int(length))
        assert stream.read(1) == b"\n"
        yield name, data


def classify(value, candidates=DETECTABLE):
    try:
        return identify(value, candidates)
    except ValueError:
        return None


def verify(repo):
    candidates = [
        p for p, ops in COMMANDS.items() if ops.get("version") == version_command()
    ]
    assert len(candidates) == 8
    corpus = list(examples(repo))
    assert len(corpus) == 75 and len({name.split("/")[1] for name, _ in corpus}) == 26
    counts = Counter()
    automatic = 0
    for name, body in corpus:
        expected = name.split("/")[1]
        matches = []
        for candidate in candidates:
            try:
                parse(candidate, "version", body)
            except ValueError:
                continue
            matches.append(candidate)
        assert matches in ([], [expected]), (name, matches)
        if matches:
            assert supports_version(expected, body), name
            counts[expected] += 1
        decision = classify(body)
        assert classify(body, candidates) == (expected if matches else None), name
        assert decision == (expected if matches and expected in DETECTABLE else None), (
            name
        )
        automatic += decision is not None
    assert counts == {
        "cisco_ios": 9,
        "cisco_nxos": 8,
        "arista_eos": 5,
        "juniper_junos": 2,
        "cisco_xr": 5,
        "cisco_asa": 4,
        "cisco_s300": 2,
        "brocade_fastiron": 1,
    }
    assert automatic == 24
    print(
        f"{len(corpus)} inputs, 26 families. {counts.total()} unique parser matches, {automatic} permitted automatic choices.",
        flush=True,
    )
    attempts = 0
    for (first, a), (second, b) in product(corpus, repeat=2):
        mixed = a.strip(b"\r\n") + b"\n" + b.strip(b"\r\n")
        assert classify(mixed) is None, (first, second)
        assert classify(mixed, candidates) is None, (first, second)
        attempts += 1
    print(
        f"All {attempts:,} ordered pairs rejected in both plans, including repeated inputs."
    )


if __name__ == "__main__":
    verify(sys.argv[1])
