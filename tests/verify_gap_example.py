"""Create and verify the offline follow-up examples with a local RelayMap build.

From a checkout use python -m tests.verify_gap_example NEW_FOLDER. The optional
--cli switch selects an explicitly trusted build. No network methods are used.
"""

import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path


def fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def exercise(root, command, examples, *, more=True):
    def run(*args, expect=0):
        proc = subprocess.run(
            [*map(str, command), *map(str, args)],
            capture_output=True,
            timeout=180,
            env={**os.environ, "PYTHONUTF8": "1"},
            check=False,
        )
        if proc.returncode != expect:
            raise AssertionError(
                (
                    str(args[0]),
                    proc.returncode,
                    expect,
                    proc.stderr.decode("utf-8", errors="replace")[-220:],
                )
            )
        return (
            json.loads(proc.stdout)
            if expect != 1
            else proc.stderr.decode("utf-8", errors="replace")
        )

    def read(path):
        return json.loads(path.read_bytes())

    def check(folder, info):
        receipt = folder / "followup.json"
        original = read(receipt)
        assert {**original, "sha256": fingerprint(receipt)} == info
        assert (folder / "followup.sha256").read_text().strip() == info["sha256"]
        for name, meta in info["files"].items():
            file = folder / name
            assert (
                file.stat().st_size == meta["bytes"]
                and fingerprint(file) == meta["sha256"]
            )
        with (folder / "tables.csv").open(encoding="utf-8-sig") as source:
            return list(csv.DictReader(source))

    demo = run("gaps", "demo", "--out", root, expect=2)
    config = root / "inventory.json"
    parent = root / "baseline"
    pin = fingerprint(parent / "snapshot.json")
    assert read(config) == read(examples / "lab/inventory.json")
    for name in ("updated", "no-neighbor"):
        for key in ("lab-01/lldp.txt", "floor-03/arp.txt"):
            assert (root / name / key).read_bytes() == (
                examples / "lab/before" / key
            ).read_bytes()
    assert (root / "updated/core-01/lldp.txt").read_bytes() == (
        examples / "lab/after/core-01/lldp.txt"
    ).read_bytes()
    assert not (root / "no-neighbor/core-01/lldp.txt").exists()
    meta = demo["plan"]
    assert meta["prior_sha256"] == pin
    assert tuple(
        meta["summary"][k]
        for k in (
            "previous_devices",
            "previous_tables",
            "previous_gaps",
            "target_gaps",
            "prerequisites",
            "planned_tables",
            "conditional_devices",
        )
    ) == (6, 51, 2, 2, 1, 3, 2)
    rows = check(root / "plan", meta)
    assert [item["name"] for item in rows] == ["core-01", "lab-01", "floor-03"]
    assert [item["role"] for item in rows] == ["support", "gap", "gap"]
    assert [item["dataset"] for item in rows] == ["lldp", "lldp", "arp"]
    requests = run("gaps", "plan", config, parent, "--expected", pin)
    assert requests.pop("selection_sha256") == meta["selection_sha256"]
    assert requests == read(root / "plan/selection.json")
    job = root / "plan/followup.site.json"
    assert fingerprint(job) == meta["job_sha256"]
    assert [t["seed"] for t in requests["targets"]] == [True, False, False]
    assert len(requests["discovery"]) == 2
    assert (
        run("gaps", "verify", root / "plan", parent, "--expected", meta["sha256"])
        == meta
    )
    for view, returned, status in (
        ("compared", "followup", 0),
        ("withheld", "conditional", 2),
    ):
        item = demo[view]
        current = root / returned
        assert (
            item["selection_sha256"] == meta["selection_sha256"]
            and item["job_sha256"] == meta["job_sha256"]
        )
        assert item["current_sha256"] == fingerprint(current / "snapshot.json")
        assert (
            run(
                "gaps",
                "verify",
                root / view,
                parent,
                "--current",
                current,
                "--expected",
                item["sha256"],
                expect=status,
            )
            == item
        )
        table = check(root / view, item)
        snap = read(current / "snapshot.json")
        assert [d["name"] for d in snap["devices"]] == [
            d["name"] for d in requests["targets"]
        ]
        assert [t["prior_command"] for t in table] == [
            d["results"][0]["command"] for d in snap["devices"]
        ]
        assert len(list((current / "raw").iterdir())) == (0 if status else 3)
        for i, (t, d) in enumerate(zip(table, snap["devices"], strict=True)):
            (captured,) = d["results"]
            if not status:
                assert t["current_sha256"] == fingerprint(
                    current / "raw" / (str(i) + "-" + t["dataset"] + ".bin")
                )
                assert t["current_sha256"] == fingerprint(
                    root / "updated" / d["name"] / (t["dataset"] + ".txt")
                )
                assert captured["status"] == "ok" and d["depth"] == (0 if i == 0 else 1)
            else:
                assert captured["error"] == ("not_observed" if i else "missing_capture")
                assert not t["current_sha256"] and d["depth"] == (None if i else 0)
        print(view, item["sha256"], item["summary"]["now_accepted"], "goals accepted")
    assert "digest" in run(
        "gaps",
        "verify",
        root / "compared",
        parent,
        "--expected",
        meta["sha256"],
        "--current",
        root / "followup",
        expect=1,
    )
    source = run("sources", "build", "--plan", job, "--out", root / "commands")
    assert source["plan_sha256"] == meta["job_sha256"] and source["groups"] == 3
    assert (
        run(
            "sources",
            "verify",
            root / "commands",
            "--plan",
            job,
            "--expected",
            source["sha256"],
        )
        == source
    )
    selected = run(
        "gaps",
        "build",
        config,
        parent,
        "--expected",
        pin,
        "--table",
        "floor-03/arp",
        "--out",
        root / "one",
    )
    assert (
        selected["summary"]["outside_selection"] == 1
        and selected["summary"]["planned_tables"] == 2
    )
    assert [r["name"] for r in check(root / "one", selected)] == ["core-01", "floor-03"]
    assignment = root / "one/followup.site.json"
    assert "digest" in run(
        "import",
        assignment,
        root / "updated",
        "--job-sha256",
        meta["job_sha256"],
        "--out",
        root / "denied",
        expect=1,
    )
    assert not (root / "denied").exists()
    new = run(
        "import",
        assignment,
        root / "updated",
        "--job-sha256",
        selected["job_sha256"],
        "--out",
        root / "one-return",
    )
    assert (new["requested"], new["parsed"]) == (2, 2)
    paired = run(
        "gaps",
        "compare",
        root / "one",
        parent,
        root / "one-return",
        "--expected",
        selected["sha256"],
        "--current-sha256",
        new["sha256"],
        "--out",
        root / "one-result",
    )
    assert paired["summary"]["now_accepted"] == 1 and not paired["review"]
    check(root / "one-result", paired)
    print(
        "Replayed both outcomes, a two-request subset and its command references. Changed receipts refused."
    )
    if not more:
        return
    for key, folder in (
        ("held", "campus-access"),
        ("limits", "route-limits"),
        ("vlan", "switching/per-vlan"),
    ):
        asset = examples / folder
        old = root / (key + "-original")
        directories = asset / "responses"
        base = run(
            "import", asset / "inventory.json", directories, "--out", old, expect=2
        )
        target = root / key
        report = run(
            "gaps",
            "build",
            asset / "inventory.json",
            old,
            "--expected",
            base["sha256"],
            "--out",
            target,
            expect=2 if key == "held" else 0,
        )
        rows = check(target, report)
        if key == "held":
            assert (
                report["job_sha256"] is None
                and report["summary"]["held"] == 2
                and len(rows) == 2
            )
            assert not (target / "followup.site.json").exists()
            continue
        assert report["summary"]["planned_tables"] == (9 if key == "limits" else 5)
        received = root / (key + "-new")
        again = run(
            "import",
            target / "followup.site.json",
            directories,
            "--out",
            received,
            "--job-sha256",
            report["job_sha256"],
            expect=2,
        )
        comp = root / (key + "-result")
        verified = run(
            "gaps",
            "compare",
            target,
            old,
            received,
            "--current-sha256",
            again["sha256"],
            "--expected",
            report["sha256"],
            "--out",
            comp,
            expect=2,
        )
        confirmations = check(comp, verified)
        assert verified["summary"]["now_accepted"] == 0
        assert all(
            c["delivery"] == "not_sent" for c in confirmations if c["role"] == "gap"
        )
        print(
            key,
            len(confirmations),
            "ordered records. The guarded requests were withheld.",
        )
    devices = [
        {
            "name": f"demo-{i:03}",
            "platform": "cisco_ios",
            "host": f"192.0.2.{i}",
            "datasets": ["version", "arp"],
        }
        for i in range(1, 81)
    ]
    wide = root / "wide.json"
    with wide.open("x", encoding="utf8") as target:
        json.dump({"devices": devices}, target)
    (root / "empty").mkdir()
    sample = run(
        "import", wide, root / "empty", "--out", root / "many-original", expect=2
    )
    page = run(
        "gaps",
        "build",
        wide,
        root / "many-original",
        "--expected",
        sample["sha256"],
        "--out",
        root / "many",
    )
    assert len(check(root / "many", page)) == 160
    print(
        "80 simulated file positions, 160 unavailable tables for report paging. No network operations."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Keep assertions enabled.")
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--cli", type=Path, help="path to a trusted local RelayMap CLI")
    parser.add_argument(
        "--examples",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "examples",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="skip the additional guard and paging exercises",
    )
    args = parser.parse_args()
    executable = (
        [args.cli.resolve(strict=True)]
        if args.cli
        else [sys.executable, "-m", "relaymap"]
    )
    exercise(
        args.folder.resolve(),
        executable,
        args.examples.resolve(strict=True),
        more=not args.compact,
    )
