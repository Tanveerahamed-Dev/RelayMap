"""Shared PyInstaller entry point for the operator window and CLI."""

import sys
import tempfile
from pathlib import Path

from relaymap import cli, desktop


def check_desktop():
    """Check the bundled Tk runtime and demo without opening a browser or connecting."""
    import tkinter as tk
    from importlib.resources import files

    import paramiko

    from relaymap.catalog import all_templates
    from relaymap.engine import Files, run, verify
    from relaymap.workspace import build_lab, verify_lab

    if not paramiko.Transport:
        raise RuntimeError("Missing SSH transport")
    for name in all_templates():
        if "Value " not in (files("ntc_templates") / "templates" / name).read_text(encoding="utf-8"):
            raise RuntimeError("Missing bundled template")

    root = tk.Tk()
    root.withdraw()
    try:
        desktop.Desktop(root)
        root.update_idletasks()
        with tempfile.TemporaryDirectory() as destination:
            plan = desktop.prepare(desktop.DEMO, "", "", destination)
            run(plan.devices, Files(plan.source), plan.output)
            snapshot = verify(plan.output)
            results = [r for device in snapshot["devices"] for r in device["results"]]
            if (len(results), sum(r["status"] == "ok" for r in results),
                    sum(len(r["rows"]) for r in results), len(snapshot["links"])) != (20, 19, 48, 6):
                raise RuntimeError("Unexpected bundled demo results")
            folder = Path(destination) / "change-lab"
            info = build_lab(folder)
            if (verify_lab(folder) != info or info["changes"].get("rows_changed") != 6
                    or info["checks"] != {"pass": 3, "fail": 1, "unknown": 2}):
                raise RuntimeError("Paired demo or intent checks differ from expected results")
    finally:
        root.destroy()


if __name__ == "__main__":
    if sys.argv[1:] == ["--check-desktop"]:
        check_desktop()
    elif Path(sys.executable).stem.casefold() == "relaymap":
        desktop.main()
    else:
        raise SystemExit(cli.main())
