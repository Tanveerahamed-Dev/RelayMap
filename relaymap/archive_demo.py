"""Inert local archive fixture, derived only from the packaged synthetic campus.

These records model a subset of the observed file layout. This is neither an
appliance backup writer nor a request format. Never upload these demo files.
"""

import gzip
import io
import json
import sys
import tarfile
import tempfile
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID

from . import archive_bundle, archive_jobs
from .archive_reader import encoded, sha
from .catalog import COMMANDS
from .storage import create_local_folder
from .workspace import copy_wheel_resources


@contextmanager
def _campus():
    source = (
        Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
        / "examples"
        / "demo"
    )
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as temp:
        copy_wheel_resources(
            Path(temp),
            "relaymap_examples",
            r"inventory\.json|responses/[\w-]+/[a-z_]+\.txt",
        )
        yield Path(temp)


def _tar(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT) as tree:
        for path, body in files:
            entry = tarfile.TarInfo(path)
            entry.size = len(body)
            tree.addfile(entry, io.BytesIO(body))
    return out.getvalue()


def _gzip(data):
    # Fixed mtime. Write via GzipFile to avoid the platform-specific OS byte.
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0, compresslevel=7) as stream:
        stream.write(data)
    return out.getvalue()


def _inputs(later):
    with _campus() as base:
        devices = json.loads((base / "inventory.json").read_bytes())["devices"]
        collection = "demo-later" if later else "demo-earlier"
        documents = []
        tasks = []
        for index, device in enumerate(devices, 1):
            if not later and index == 4:
                continue
            host, platform, name = device["host"], device["platform"], device["name"]
            task = "example-task-" + str(index)
            log = f"cli/{host}/structured-1.json.gz"
            record = {
                "sn": {"sn": name, "snHw": "lab-" + str(index)},
                "ip": host,
                "devInfo": {"hostname": name},
                "connType": "ssh",
                "versionDetail": {
                    "vendor": "cisco",
                    "family": "nx-os" if platform == "cisco_nxos" else "ios",
                },
                "isLoggedIn": True,
                "status": "ok",
                "vCollectId": collection,
                "vTaskId": task,
                "logFile": "/snapshots/" + collection + "/" + log,
                "neighbors": [],
            }
            tasks.append(
                {
                    "_id": task,
                    "_ci": collection,
                    "ip": host,
                    "isLoggedIn": True,
                    "status": "ok",
                    "logFile": record["logFile"],
                }
            )
            for j, other in enumerate(devices, 1):
                if j == index or index != 1 and j != 1 or j == 4 and not later:
                    continue
                ends = ("Eth1/" + str(max(j, index) - 1), "Gi1/0/24")
                local, remote = ends if index == 1 else ends[::-1]
                record["neighbors"].append(
                    {
                        "neiIp": other["host"],
                        "srcIntL2Name": local,
                        "dstIntL2Name": remote,
                        "protocols": ["lldp"],
                    }
                )
            if index == 2:
                record["arp"] = [
                    {"ip": "192.0.2.11", "mac": "0200.0000.0011"},
                    {"ip": "192.0.2.1", "mac": "0200.0000.0001"},
                ]
            lines = []
            for n, key in enumerate(device["datasets"], 1):
                path = base / "responses" / name / (key + ".txt")
                if not path.is_file():
                    continue
                body = (
                    path.read_text(encoding="utf8").replace("\n", "\r\n").strip("\r\n")
                )
                request = COMMANDS[platform][key]
                prompt = name + "#"
                # Deliberately leave one matched request blank and repeat one
                # other request. No input from outside the example tree is used.
                if later and index == 2 and key == "ports":
                    body = ""
                copies = 2 if later and index == 3 and key == "vlans" else 1
                for rep in range(copies):
                    sequence = 100 * index + 2 * n + rep
                    command = {
                        "id": str(UUID(int=sequence, version=4)),
                        "name": request,
                        "prompt": prompt,
                        "responseRaw": "\x07"
                        + request
                        + "\r\n"
                        + body
                        + "\r\n"
                        + prompt,
                    }
                    lines.append(
                        encoded(
                            {
                                "messageType": "cli",
                                "messageSubType": "cliSession",
                                "host": host,
                                "protocol": "SSH",
                                "vTaskId": task,
                                "command": command,
                                "error": None,
                                "elapsed": {
                                    "responseStartMs": 4,
                                    "responseEndMs": n * 12,
                                },
                            }
                        )
                    )
            documents.extend(
                [
                    (log, _gzip(b"".join(lines))),
                    ("devices/" + name + ".json", encoded(record)),
                ]
            )
        return collection, documents, tasks, devices


def _pack(collection, documents, tasks):
    return _tar(
        [
            ("data.tgz", _gzip(_tar(documents))),
            ("meta/vCollect.json", encoded([{"_id": collection, "_key": collection}])),
            ("meta/vTask.json", encoded(tasks)),
        ]
    )


def demo(out, *, stop=None, progress=None):
    root = create_local_folder(out)
    before = root / "earlier.tar"
    current = root / "later.tar"
    for flag, path in ((False, before), (True, current)):
        collection, entries, tasks, devices = _inputs(flag)
        with path.open("xb") as f:
            f.write(_pack(collection, entries, tasks))
    config = root / "campus.json"
    with config.open("xb") as f:
        f.write(encoded({"devices": devices}))
    folder = root / "comparison"
    checked = archive_bundle.build(
        current, folder, before=before, identify=True, stop=stop, progress=progress
    )
    options = {"before": before, "expected": checked["sha256"], "stop": stop}
    jobs = {}
    for mode in ("restore", "plan"):
        jobs[mode] = archive_jobs.prepare(
            folder, current, config, root / mode, mode, **options
        )
    # A plan is never executed by the archive reader.
    return {
        "review": checked,
        "assignments": jobs,
        "example": sha(current.read_bytes()),
    }
