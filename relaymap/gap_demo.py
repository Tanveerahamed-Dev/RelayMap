"""Three files from the simulated lab. Never send these addresses to a transport."""

from . import batch_plan, engine, gap_review, site_jobs, workspace
from .editor import read_inventory
from .gap_plan import require
from .inventory import read_file, read_json
from .site_jobs import checksum, encode
from .storage import create_local_folder

INPUTS = "801adc57a8aa5c3cf7244fca65c5e34a47cab70fdee7085a798c5f251482ccc9"
RECEIVED = ("before/lab-01/lldp.txt", "before/floor-03/arp.txt")
WITNESS = "after/core-01/lldp.txt"


def _copy(destination):
    with workspace.lab_assets() as base:
        names = [
            "inventory.json",
            "session-limits.json",
            *RECEIVED,
            *(f.relative_to(base).as_posix() for f in (base / "after").rglob("*.txt")),
        ]
        require(len(names) == 53, "check the installed simulated lab")
        inputs = {name: read_file(base / name, 1 << 20) for name in names}
        require(
            checksum(encode({name: checksum(raw) for name, raw in inputs.items()}))
            == INPUTS,
            "the installed simulated lab has changed",
        )
    root = create_local_folder(destination)
    for name, raw in inputs.items():
        if name in RECEIVED:
            continue
        path = root / name.replace("after/", "initial/")
        path.parent.mkdir(exist_ok=True, parents=True)
        engine.write(path, raw)
    for name in (*RECEIVED, WITNESS):
        for folder in ("updated", "no-neighbor"):
            path = root / folder / name.split("/", 1)[1]
            path.parent.mkdir(exist_ok=True, parents=True)
            if name == WITNESS and folder == "no-neighbor":
                continue
            engine.write(path, inputs[name])
    return root


def run(out, *, stop=None, progress=None):
    def check():
        if stop and stop.is_set():
            raise InterruptedError

    check()
    root = _copy(batch_plan.destination(out))
    config = root / "inventory.json"
    parent = root / "baseline"
    plan = root / "plan"
    check()
    engine.run(
        read_inventory(config),
        engine.Files(root / "initial"),
        parent,
        limits=read_json(root / "session-limits.json"),
        stop=stop,
        progress=progress,
    )
    pin = read_file(parent / "snapshot.sha256", 128).decode().strip()
    record = gap_review.prepare(config, parent, plan, expected=pin, stop=stop)
    require(
        record["summary"]["previous_tables"] == 51
        and record["summary"]["previous_gaps"] == 2
        and record["summary"]["planned_tables"] == 3
    )
    approved = gap_review.verify(plan, parent, expected=record["sha256"])
    job = site_jobs.read_job(plan / gap_review.JOB, approved["job_sha256"])
    require(job.method == "files")
    checks = {}
    for files, child, view in (
        ("updated", "followup", "compared"),
        ("no-neighbor", "conditional", "withheld"),
    ):
        check()
        current = root / child
        engine.run(
            job.devices,
            engine.Files(root / files),
            current,
            site_job=job,
            stop=stop,
            progress=progress,
        )
        current_pin = read_file(current / "snapshot.sha256", 128).decode().strip()
        result = gap_review.compare(
            plan,
            parent,
            current,
            root / view,
            expected=record["sha256"],
            current_sha256=current_pin,
            stop=stop,
        )
        checked = gap_review.verify(
            root / view, parent, expected=result["sha256"], current=current
        )
        require(checked == result)
        checks[view] = checked
    confirmed = checks["compared"]["summary"]
    blocked = checks["withheld"]["summary"]
    require(
        confirmed["now_accepted"] == 2
        and confirmed["accepted_support"] == 1
        and blocked["now_accepted"] == 0
        and blocked["still_unavailable"] == 2
        and blocked["support_gaps"] == 1
    )
    return {"plan": record, **checks}
