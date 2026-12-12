"""Optional operator window. No connection is opened while preparing a plan."""

import base64
import hashlib
import queue
import re
import sys
import tempfile
import threading
import uuid
import webbrowser
from dataclasses import dataclass
from datetime import datetime
from importlib.metadata import files
from pathlib import Path

from .engine import SSH, Files, Network, digest, run, verify
from .inventory import Device, inventory, read_file, read_json
from .storage import local_folder
from .transport import PINS_LIMIT

try:
    import tkinter as tk
    from tkinter import filedialog, simpledialog, ttk
except ImportError:
    tk = None


DEMO, RAW, TOOLKIT, LIVE = "Campus demo", "Response files", "Cisco toolkit", "Live collection"
MODES = {
    DEMO: ("Four simulated switches. One deliberately missing capture. No network access.", "Run demo"),
    RAW: ("Choose the parent of the device folders containing dataset text files.", "Import files"),
    TOOLKIT: ("Select the parent of the indexed Cisco device folders. Original hashes are required.", "Import archive"),
    LIVE: ("Review commands before connecting. SSH requires known hosts. HTTPS uses system trust unless you select a CA.", "Review plan"),
}
BLUE, NAVY, MUTED, PALE = "#165acb", "#12274a", "#52647e", "#eaf2ff"
FONT = ("Segoe UI", 10)


@dataclass(frozen=True)
class Plan:
    mode: str
    devices: tuple[Device, ...]
    source: Path | None
    output: Path
    pins_digest: str = ""
    ca_file: Path | None = None
    ca_digest: str = ""


def _source_demo():
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
    return base / "examples" / "demo"


def _copy_wheel_demo(target):
    """Installers may hardlink wheel resources. Verify RECORD before making private copies."""
    for item in files("relaymap") or ():
        name = item.as_posix()
        if not re.fullmatch(r"relaymap_examples/(inventory\.json|responses/[\w-]+/[a-z_]+\.txt)", name):
            continue
        if not item.hash or item.hash.mode != "sha256" or not item.size or item.size > 1 << 20:
            raise ValueError("invalid demo metadata")
        with item.locate().open("rb") as stream:
            payload = stream.read(item.size + 1)
        checksum = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).decode().rstrip("=")
        if len(payload) != item.size or checksum != item.hash.value:
            raise ValueError("packaged demo differs from wheel")
        dest = target / name.removeprefix("relaymap_examples/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as output:
            output.write(payload)


def prepare(mode, config, source, destination, ca_file=None, *, demo_path=None):
    if mode not in MODES or not destination:
        raise ValueError
    if mode == DEMO:
        demo = demo_path or _source_demo()
        config, source = demo / "inventory.json", demo / "responses"
    if not config or not source and mode != LIVE:
        raise ValueError
    devices = tuple(inventory(read_json(Path(config))))
    if mode == TOOLKIT and any(d.platform not in {"cisco_ios", "cisco_nxos"} for d in devices):
        raise ValueError
    path = Path(source) if source else None
    pins, ca_digest, ca = "", "", None
    if mode == LIVE:
        if any(d.transport == "ssh" for d in devices):
            if not path:
                raise ValueError("missing trusted host keys")
            pins = digest(read_file(path, PINS_LIMIT))
        else:
            path = None
        if ca_file and any(d.transport != "ssh" for d in devices):
            ca = Path(ca_file)
            ca_digest = digest(read_file(ca, 4 << 20))
    else:
        path = local_folder(path, strict=True)
    name = datetime.now().strftime("RelayMap-%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:8]
    return Plan(mode, devices, path, local_folder(destination, strict=True) / name, pins, ca, ca_digest)


def preview(plan):
    lines = []
    if any(d.transport != "ssh" for d in plan.devices):
        lines.append("TLS trust • " + (plan.ca_file.name if plan.ca_file else "system root certificates"))
    if any("version" in d.datasets and d.platform in ("auto", "cisco_nxos") for d in plan.devices):
        lines.append("Review Nexus 9000 7.0(3)I7(4) targets. The version command may hang on this release.")
    for device in plan.devices:
        label = "seed" if device.seed else "only if observed"
        plan_entry = device.preview()
        lines.append(f"{device.name}   {device.host}   port {device.port}   {device.platform}   {label}   {device.transport}")
        if "https_post" in plan_entry:
            lines.append("    HTTPS POST " + plan_entry["https_post"] + " once per command")
        if device.disable_paging:
            lines.append("    Session setup • " + plan_entry["session_setup"])
            if device.platform == "juniper_junos":
                lines.append("    Junos also disables restart-on-upgrade for this session.")
        if device.confirm_platform:
            lines.append("    Stop after the first command unless the profile is confirmed.")
        lines.extend("    " + command for command in device.commands.values())
        for profile, branch in plan_entry.get("after_identification", {}).items():
            if branch:
                lines.append("    Only for " + profile)
                lines.extend("        " + command for command in branch.values())
        lines.append("")
    return "\n".join(lines)


def worker(events, stop, *, request=None, plan=None, credentials=None, existing=None):
    """Worker never touches Tk. Only display-safe status and counts cross the queue."""
    error = "Check the inventory, input files and local destination folder."
    temp = None
    try:
        if existing is None:
            if plan is None:
                if request[0] == DEMO and not _source_demo().is_dir():
                    temp = tempfile.TemporaryDirectory()
                    _copy_wheel_demo(Path(temp.name))
                plan = prepare(*request, demo_path=Path(temp.name) if temp else None)
                if plan.mode == LIVE:
                    events.put(("review", plan))
                    return
            if plan.mode == LIVE:
                error = "Connection cancelled. Check the account, known hosts and certificate bundle."
                if (not credentials or not all(credentials)
                        or plan.source and digest(read_file(plan.source, PINS_LIMIT)) != plan.pins_digest
                        or plan.ca_file and digest(read_file(plan.ca_file, 4 << 20)) != plan.ca_digest):
                    raise ValueError
                if any(d.transport != "ssh" for d in plan.devices):
                    source = Network(*credentials, plan.source, 20, ca_file=plan.ca_file)
                else:
                    source = SSH(*credentials, plan.source, 20)
                if (source.mode in {"network", "ssh"} and
                        (source.ca_digest != plan.ca_digest or source.pins_digest != plan.pins_digest)):
                    raise ValueError("trust input changed")
            else:
                source = Files(plan.source, plan.mode == TOOLKIT)
            if stop.is_set():
                raise InterruptedError
            total, count = len(plan.devices), 0

            def progress(_index, _record):
                nonlocal count
                count += 1
                events.put(("progress", (count, total)))
                if stop.is_set():
                    raise InterruptedError

            error = "Collection stopped. Check free space, permissions and the source files."
            local_folder(plan.output.parent, strict=True)
            run(plan.devices, source, plan.output, progress=progress, stop=stop)
            existing = plan.output
        error = "Verification failed. Check the snapshot files and collector version."
        events.put(("checking", None))
        folder = local_folder(existing, strict=True)
        snapshot = verify(folder)
        results = [r for d in snapshot["devices"] for r in d["results"]]
        parsed = sum(r["status"] == "ok" for r in results)
        events.put(("verified", (folder, parsed, len(results))))
    except InterruptedError:
        events.put(("error", "Stopped. Completed device journals may be recoverable."))
    except (OSError, ValueError, TypeError, LookupError, ImportError, RuntimeError, ArithmeticError, MemoryError):
        events.put(("error", error))
    finally:
        if temp:
            temp.cleanup()


def approve(root, plan):
    class Review(simpledialog.Dialog):
        def body(self, frame):
            ttk.Label(frame, text=f"{len(plan.devices)} listed devices    ·    20 seconds per exchange",
                      font=("Segoe UI", 11, "bold")).grid(row=0, columnspan=2, sticky="w", pady=6)
            text = tk.Text(frame, width=78, height=15, font=("Consolas", 10), wrap="word", fg=NAVY)
            scroll = ttk.Scrollbar(frame, command=text.yview)
            text.configure(yscrollcommand=scroll.set)
            text.grid(row=1, columnspan=2, sticky="ew")
            scroll.grid(row=1, column=2, sticky="ns")
            text.insert("1.0", preview(plan))
            text.configure(state="disabled")
            self.note = ttk.Label(frame, text="Use an authorized read-only account. Credentials last for this run only.")
            self.note.grid(row=2, columnspan=2, sticky="w", pady=10)
            self.user = ttk.Entry(frame)
            self.secret = ttk.Entry(frame, show="*", exportselection=False)
            for i, (label, field) in enumerate((("Username", self.user), ("Password", self.secret)), 3):
                ttk.Label(frame, text=label).grid(row=i, sticky="w")
                field.grid(row=i, column=1, sticky="ew", pady=4)
            frame.columnconfigure(1, weight=1)
            return self.user

        def buttonbox(self):
            bar = ttk.Frame(self)
            bar.pack(fill="x", padx=12, pady=10)
            ttk.Button(bar, text="Connect and collect", command=self.ok).pack(side="right")
            ttk.Button(bar, text="Cancel", command=self.cancel).pack(side="right", padx=8)
            self.bind("<Escape>", self.cancel)

        def validate(self):
            if self.user.get().strip() and self.secret.get():
                return True
            self.note.configure(text="Enter both a username and a password to connect.", foreground="#a23d14")
            return False

        def apply(self):
            self.result = (self.user.get().strip(), self.secret.get())
            self.secret.delete(0, "end")

    dialog = Review(root, title="Review live collection")
    credentials, dialog.result = dialog.result, None
    return credentials


class Desktop:
    def __init__(self, root):
        self.root, self.busy = root, False
        self.events = queue.Queue()
        root.title("RelayMap  |  Network collection")
        root.configure(bg="white")
        root.protocol("WM_DELETE_WINDOW", lambda: self.cancel() if self.busy else root.destroy())
        root.resizable(True, False)
        root.minsize(650, 0)
        root.option_add("*Font", FONT)
        tk.Frame(root, bg=BLUE, height=4).pack(fill="x")
        frame = tk.Frame(root, bg="white", padx=24, pady=20)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(1, weight=1)
        tk.Label(frame, text="RelayMap", font=("Segoe UI", 21, "bold"), fg=NAVY, bg="white").grid(
            row=0, column=0, columnspan=2, sticky="w")
        self.open = ttk.Button(frame, text="Open snapshot…", command=self.open_snapshot)
        self.open.grid(row=0, column=2, sticky="e")
        tabs = tk.Frame(frame, bg="white")
        tabs.grid(row=1, columnspan=3, sticky="ew", pady=(15, 8))
        self.tabs = {}
        for i, name in enumerate(MODES):
            tabs.columnconfigure(i, weight=1, uniform="tab")
            button = tk.Button(tabs, text=name, relief="flat", bd=0, padx=10, pady=8,
                               activebackground=PALE, command=lambda m=name: self.select(m))
            button.grid(row=0, column=i, sticky="ew", padx=1)
            self.tabs[name] = button
        self.info = tk.Label(frame, bg="white", fg=MUTED, wraplength=590, justify="left")
        self.info.grid(row=2, columnspan=3, sticky="w", pady=(2, 12))
        self.values = {key: tk.StringVar(root) for key in ("inventory", RAW, TOOLKIT, LIVE, "ca", "out")}
        self.values["out"].set(str(Path.home()))
        self.fields = []
        for i in range(4):
            widgets = (tk.Label(frame, bg="white", fg=NAVY, anchor="w"),
                       ttk.Entry(frame, state="readonly", width=47), ttk.Button(frame, text="Browse…"))
            for j, widget in enumerate(widgets):
                widget.grid(row=3 + i, column=j, sticky="ew", pady=5, padx=6 if j == 1 else 0)
            self.fields.append(widgets)
        tk.Label(frame, text="Each run creates a new folder with raw responses. Keep this location private.",
                 bg="white", fg=MUTED).grid(row=7, columnspan=3, sticky="w", pady=(4, 16))
        self.gauge = ttk.Progressbar(frame)
        self.gauge.grid(row=8, columnspan=3, sticky="ew")
        self.status = tk.Label(frame, fg=NAVY, bg="white", justify="left", wraplength=400, anchor="w")
        self.status.grid(row=9, columnspan=2, sticky="w", pady=(14, 0))
        self.action = tk.Button(frame, bg=BLUE, fg="white", activebackground=NAVY,
                                activeforeground="white", relief="flat", padx=14, pady=8, command=self.start)
        self.action.grid(row=9, column=2, sticky="e", pady=(14, 0))
        self.select(DEMO)

    def select(self, mode):
        self.mode = mode
        for key, button in self.tabs.items():
            button.configure(bg=BLUE if key == mode else PALE, fg="white" if key == mode else NAVY)
        self.info.configure(text=MODES[mode][0])
        self.status.configure(text="Ready for review" if mode == LIVE else "Offline  ·  Ready")
        self.gauge.configure(value=0)
        self.action.configure(text=MODES[mode][1])
        for key, title, widgets in zip(("inventory", mode, "ca", "out"),
                ("Inventory JSON", "SSH known hosts" if mode == LIVE else "Input folder",
                 "HTTPS CA (optional)", "Save under"), self.fields, strict=True):
            if (mode == DEMO and key != "out") or (mode != LIVE and key == "ca"):
                for widget in widgets:
                    widget.grid_remove()
                continue
            for widget in widgets:
                widget.grid()
            label, entry, button = widgets
            label.configure(text=title)
            entry.configure(textvariable=self.values[key], state="normal" if key == "ca" else "readonly")
            button.configure(command=lambda k=key: self.pick(k))

    def pick(self, key):
        if key in ("inventory", LIVE, "ca"):
            path = filedialog.askopenfilename(parent=self.root)
        else:
            path = filedialog.askdirectory(parent=self.root, mustexist=True)
        if path:
            self.values[key].set(path)

    def open_snapshot(self):
        path = filedialog.askdirectory(parent=self.root, mustexist=True, title="Verify and open snapshot")
        if path:
            self.start(existing=Path(path))

    def cancel(self):
        self.stop.set()
        self.action.configure(state="disabled")
        self.status.configure(text="Stopping after current device work…")

    def start(self, existing=None):
        if self.busy:
            self.cancel()
            return
        self.busy, self.stop = True, threading.Event()
        for widget in [self.open, *self.tabs.values(), *(row[2] for row in self.fields)]:
            widget.configure(state="disabled")
        self.action.configure(text="Stop")
        self.status.configure(text="Checking local files…")
        self.gauge.configure(value=0)
        request = (self.mode, self.values["inventory"].get(), self.values.get(self.mode, self.values["out"]).get(),
                   self.values["out"].get(), self.values["ca"].get())
        self.launch(request=request, existing=existing)

    def launch(self, **kwargs):
        threading.Thread(target=worker, args=(self.events, self.stop), kwargs=kwargs).start()
        self.root.after(80, self.poll)

    def poll(self):
        while not self.events.empty():
            kind, data = self.events.get_nowait()
            if kind == "progress":
                if not self.stop.is_set():
                    self.gauge.configure(value=data[0], maximum=data[1])
                    self.status.configure(text=f"Processed {data[0]} of {data[1]} devices")
                continue
            if kind == "checking":
                self.status.configure(text="Checking snapshot integrity…")
                continue
            if self.stop.is_set():
                return self.finish("Stopped. No report opened.")
            if kind == "review":
                credentials = approve(self.root, data)
                if not credentials:
                    return self.finish("Cancelled before connection.")
                self.status.configure(text="Collecting the reviewed inventory…")
                return self.launch(plan=data, credentials=credentials)
            if kind == "verified":
                folder, ok, total = data
                self.gauge.configure(value=1, maximum=1)
                try:
                    opened = webbrowser.open_new_tab((folder / "report.html").as_uri())
                except (webbrowser.Error, OSError, ValueError, RuntimeError):
                    opened = False
                gap = "1 gap" if total - ok == 1 else f"{total - ok} gaps"
                summary = f"Verified  ·  {ok}/{total} parsed  ·  {gap}"
                return self.finish(summary + ("\n" if opened else "\nOpen report.html in ") + folder.name)
            return self.finish(data)
        self.root.after(80, self.poll)

    def finish(self, message):
        self.busy = False
        for widget in [self.open, *self.tabs.values(), *(row[2] for row in self.fields)]:
            widget.configure(state="normal")
        self.action.configure(text=MODES[self.mode][1], state="normal")
        self.status.configure(text=message)


def main():
    if tk is None:
        raise RuntimeError("The optional desktop launcher needs Python with Tk support.")
    root = tk.Tk()
    Desktop(root)
    root.mainloop()


if __name__ == "__main__":
    main()
