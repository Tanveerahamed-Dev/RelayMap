"""Operator entry points. Only collect opens SSH connections."""

import argparse
import getpass
import json
import sys
import warnings
from pathlib import Path

from . import __version__
from .analysis import compare, find, lookup
from .catalog import CATALOG
from .engine import SSH, Files, digest, encode, recover, run, verify
from .inventory import inventory, read_json


def _parser():
    parser = argparse.ArgumentParser(prog="relaymap", description="Collect and replay network snapshots")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("catalog", help="list supported platform and command pairs")
    for action, message in [
        ("plan", "validate inventory and print exact SSH plan offline"),
        ("collect", "collect from listed IP addresses via SSH"),
        ("import", "read offline responses or indexed toolkit captures"),
    ]:
        p = sub.add_parser(action, help=message)
        p.add_argument("inventory", type=Path)
        if action == "plan":
            continue
        if action == "collect":
            p.add_argument("--username", required=True)
            p.add_argument("--known-hosts", type=Path, required=True)
            p.add_argument("--timeout", type=int, default=20, help="seconds per exchange (1–600)")
        else:
            p.add_argument("folder", type=Path)
            p.add_argument("--toolkit", action="store_true", help="read indexed Cisco toolkit archives")
        p.add_argument("--out", type=Path, required=True, help="new snapshot directory")
        p.add_argument("--workers", type=int, default=4)
        p.add_argument("--max-bytes", type=int, default=4194304)
    p = sub.add_parser("replay", help="verify digests and regenerate rows and links in memory")
    p.add_argument("snapshot", type=Path)
    p.add_argument("--expected", help="trusted snapshot SHA-256")
    p.add_argument("--report", type=Path, help="write a new report when the original is missing")
    p = sub.add_parser("recover", help="salvage completed device journals offline")
    p.add_argument("snapshot", type=Path)
    p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("compare", help="compare rows and report coverage gaps")
    p.add_argument("before", type=Path)
    p.add_argument("after", type=Path)
    p = sub.add_parser("route", help="longest IPv4 prefix match in captured routes")
    p.add_argument("snapshot", type=Path)
    p.add_argument("device")
    p.add_argument("address")
    p.add_argument("--vrf")
    p = sub.add_parser("find", help="find a value across all captured tables")
    p.add_argument("snapshot", type=Path)
    p.add_argument("term")
    p = sub.add_parser("locate", help="correlate ARP and MAC observations without assuming attachment")
    p.add_argument("snapshot", type=Path)
    p.add_argument("query")
    return parser


def _print(data):
    print(json.dumps(data, ensure_ascii=True, indent=2))


def _summary(path, snapshot):
    devices = snapshot["devices"]
    results = [r for d in devices for r in d["results"]]
    ok = sum(r["status"] == "ok" for r in results)
    _print({"snapshot": snapshot["id"], "source": snapshot["source"], "devices": len(devices),
            "requested": len(results), "parsed": ok, "rows": sum(len(r["rows"]) for r in results),
            "observations": len(snapshot["links"]), "gaps": len(results) - ok,
            "sha256": digest(encode(snapshot)), "directory": str(path.resolve())})
    return 0 if ok == len(results) else 2


def _execute(args):
    if args.action == "catalog":
        _print(CATALOG)
        return 0
    if args.action == "compare":
        result = compare(verify(args.before), verify(args.after))
        _print(result)
        return 2 if result["not_comparable"] else 0
    if args.action == "find":
        result = find(verify(args.snapshot), args.term)
        _print(result)
        return 2 if result["coverage_gaps"] else 0
    if args.action == "locate":
        from .endpoint import locate
        result = locate(verify(args.snapshot), args.query)
        _print(result)
        return 0 if result["status"] == "matched" else 2
    if args.action == "route":
        result = lookup(verify(args.snapshot), args.device, args.address, args.vrf)
        _print(result)
        return 0 if result["status"] == "matched" else 2
    if args.action == "replay":
        replay = verify(args.snapshot, expected=args.expected, check_report=args.report is None)
        if args.report:
            from .engine import write
            from .report import render
            write(args.report, render(replay).encode())
        return _summary(args.snapshot, replay)
    if args.action == "recover":
        recover(args.snapshot, args.out)
        return _summary(args.out, verify(args.out))

    devices = inventory(read_json(args.inventory))
    if args.action == "plan":
        _print([{**d.record(), "commands": d.commands} for d in devices])
        return 0
    if args.action == "collect":
        if not args.known_hosts.is_file() or not 1 <= args.timeout <= 600 or not args.username:
            raise ValueError("check known_hosts file, username and timeout")
        if args.out.exists():
            raise FileExistsError
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("SSH password (never saved in the snapshot): ")
        if not password:
            raise ValueError("password required")
        source = SSH(args.username, password, args.known_hosts, args.timeout)
    else:
        if args.toolkit and any(d.platform not in {"cisco_ios", "cisco_nxos"} for d in devices):
            raise ValueError("toolkit import requires Cisco profiles")
        source = Files(args.folder, args.toolkit)

    def progress(i, record):
        count = sum(r["status"] == "ok" for r in record["results"])
        print(f"Device {i + 1}  {record['status']}  {count}/{len(record['results'])}", file=sys.stderr)

    run(devices, source, args.out, workers=args.workers, limit=args.max_bytes, progress=progress)
    return _summary(args.out, verify(args.out))


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        return _execute(args)
    except FileExistsError:
        message = "output already exists, choose a new destination"
    except FileNotFoundError:
        message = "required local file or folder missing"
    except (getpass.GetPassWarning, EOFError):
        message = "a terminal with hidden password input is required"
    except KeyboardInterrupt:
        print("Interrupted. Completed device journals are available for offline recovery.", file=sys.stderr)
        return 130
    except ValueError as exc:
        message = str(exc)
    except OSError:
        message = "could not read or write local files"
    print(f"RelayMap error — {message}", file=sys.stderr)
    return 1
