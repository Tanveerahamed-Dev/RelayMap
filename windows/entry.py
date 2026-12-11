"""Shared PyInstaller entry point for the operator window and CLI."""

import sys
import tempfile
from pathlib import Path

from relaymap import cli, desktop


def check_desktop():
    """Check the bundled Tk runtime and demo without opening a browser or connecting."""
    import tkinter as tk

    import paramiko

    from relaymap.catalog import CATALOG, _template
    from relaymap.engine import Files, run, verify

    if not paramiko.Transport:
        raise RuntimeError("Missing SSH transport")
    for platform, commands in CATALOG.items():
        for key in commands:
            if "Value " not in _template(platform, key):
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
    finally:
        root.destroy()


if __name__ == "__main__":
    if sys.argv[1:] == ["--check-desktop"]:
        check_desktop()
    elif Path(sys.executable).stem.casefold() == "relaymap":
        desktop.main()
    else:
        raise SystemExit(cli.main())
