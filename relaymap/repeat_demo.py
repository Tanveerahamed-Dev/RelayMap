"""Self-contained repeat exercise with pinned public simulation inputs only."""

from contextlib import ExitStack

from . import apic_contract, batch, batch_plan, batch_repeat, workspace
from .batch_plan import encoded, sha
from .engine import write
from .inventory import read_file
from .storage import create_local_folder

PINS = {
    "forwarding/inventory.json": "359acd1d2d17cf302fdb7a757a0d888c97497501598b4b814a3989ac9131506e",
    "forwarding/responses/branch/cef_detail.txt": "0a7c6fdc4ad5468a7e4c207d4d8c18e5e3d2080d898bc2c0d5bdc2d2b54593f4",
    "forwarding/responses/distribution/fib.txt": "3cb40821551d3f0c567d5db9a06c64fdd6a64542045af3afc368f04fc5485cc1",
    "forwarding/responses/distribution/forwarding_adjacency.txt": "916fb24f6efe961aa7defa5195d3042b54c9ee1872a6209a602d04701610e560",
    "forwarding/responses/distribution/routes.txt": "0ebc2a515dcc4d968d98b133a194ef21bdcc28c9b05c7749fc4e3d3c70991963",
    "forwarding/responses/edge/cef_detail.txt": "e8fc69b7b8533130e186fb257218c59bfac75b7a2de3fba68b0e396d0a6146eb",
    "forwarding/responses/edge/fib.txt": "8d7fda48d0eee281c092d70a5667c726247d3eb87633dfeb2f12d1dcc5545992",
    "forwarding/responses/edge/routes.txt": "af668b7d921d1bd5255d19219d832968663264d147cdd08c8c91aba7260346ac",
    "junos-chassis/inventory.json": "417c000b0444be880375cf517d25ecc21a4b047497ebf3e3ee848de0f662d5e0",
    "junos-chassis/responses/edge-stack/vc_members.txt": "5623ded5593f41e16e58ed2e71dfce380a38eb043ee4aac82ef0f122e04ab759",
    "junos-chassis/responses/edge-stack/vc_ports.txt": "5cb49094196d2df5264d8c4eb1535091eef1ccf90b82b041b31a5baa6a2359fb",
    "junos-chassis/responses/edge-stack/vc_topology.txt": "6eaae2dd4ed719e895959ca5198a739effa05ecb7cdecc096a805ebcf63309d6",
    "junos-chassis/responses/lab-pair/member_versions.txt": "20eb010928adbd2352f1610220762ec75312f8fe95b678664bbf10f304021b58",
}
DELAYED = (
    "junos-chassis/responses/edge-stack/vc_topology.txt",
    "forwarding/responses/distribution/fib.txt",
)


def run(out, *, stop=None, progress=None):
    def check():
        if stop and stop.is_set():
            raise InterruptedError

    check()
    location = batch_plan.destination(out)
    values = {}
    with ExitStack() as stack:
        assets = {
            "junos-chassis": stack.enter_context(workspace.chassis_assets()),
            "forwarding": stack.enter_context(workspace.forwarding_assets()),
        }
        for name, pin in PINS.items():
            folder, file = name.split("/", 1)
            raw = read_file(assets[folder] / file, 1 << 20)
            if sha(raw) != pin:
                raise ValueError("installed repeat demonstration changed")
            values[name] = raw
        apic = stack.enter_context(workspace.apic_assets())
        body = read_file(apic / "sample_export.json", apic_contract.CAPTURE_LIMIT)
        if sha(body) != apic_contract.DEMO:
            raise ValueError("installed APIC sample changed")
        values["apic/sample_export.json"] = body

    check()
    root = create_local_folder(location)
    for name, raw in values.items():
        file = root / name
        file.parent.mkdir(exist_ok=True, parents=True)
        if name not in DELAYED:
            write(file, raw)
    config = root / "example.batch.json"
    document = {
        "parallel": 2,
        "jobs": [
            {
                "name": "Chassis",
                "type": "devices",
                "plan": "junos-chassis/inventory.json",
                "files": "junos-chassis/responses",
                "workers": 2,
            },
            {
                "name": "Fabric",
                "type": "apic_export",
                "files": "apic/sample_export.json",
            },
            {
                "name": "Forwarding",
                "type": "devices",
                "plan": "forwarding/inventory.json",
                "files": "forwarding/responses",
                "workers": 2,
            },
        ],
    }
    write(config, encoded(document))
    plan = batch_plan.load(config)
    before = root / "before"
    first = batch.collect(plan, before, expected=plan.digest, stop=stop)
    check()
    for name in DELAYED:
        write(root / name, values[name])
    selected = batch_repeat.review(
        config, before, expected=first["sha256"], names=["Chassis", "Forwarding"]
    )
    after = root / "selected"
    final = batch.collect(
        selected, after, expected=selected.digest, stop=stop, progress=progress
    )
    return batch.verify_batch(
        after, expected=final["sha256"], plan_digest=selected.digest, parent=before
    )
