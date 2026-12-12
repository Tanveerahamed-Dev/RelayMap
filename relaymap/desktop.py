"""Optional operator window. No connection is opened while preparing a plan."""

import queue
import sys
import tempfile
import threading
import uuid
import webbrowser
from dataclasses import dataclass
from datetime import datetime
from importlib.metadata import files
from pathlib import Path

from .editor import edit_inventory, read_inventory
from .engine import SSH, Files, Network, continuation, digest, recover, run, verify
from .inventory import Device, read_file
from .storage import local_folder
from .transport import PINS_LIMIT
from .workspace import build_lab, build_workspace, copy_wheel_resources, verify_lab

try:
    import tkinter as tk
    from tkinter import filedialog, simpledialog, ttk
except ImportError:
    tk = None


DEMO, RAW, TOOLKIT, LIVE = "Campus demo", "Response files", "Cisco toolkit", "Live collection"
LAB, ANALYZE = "Change lab", "Compare snapshots"
RECOVER = "Recover collection"
MODES = {
    DEMO: ("Four simulated switches. One deliberately missing capture. No network access.", "Run demo"),
    LAB: ("Compare two six-device snapshots. Trace the routing change and inspect a missing LLDP capture.", "Run change lab"),
    LIVE: ("Review commands before connecting. SSH requires known hosts. HTTPS uses system trust unless you select a CA.", "Review plan"),
    RAW: ("Choose the parent of the device folders containing dataset text files.", "Import files"),
    TOOLKIT: ("Select the parent of the indexed Cisco device folders. Original hashes are required.", "Import archive"),
    RECOVER: ("Recover durable command evidence from a stopped, unsealed run. No devices will be contacted.", "Recover offline"),
    ANALYZE: ("Open a verified snapshot with optional baseline and rule files. Original captures remain unchanged.", "Create report"),
}
BLUE, NAVY, MUTED, PALE = "#087869", "#103347", "#52647e", "#e5f5f1"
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
    resume: Path | None = None
    anchor: str | None = None
    retained: tuple[int, ...] = ()


def _source_demo():
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
    return base / "examples" / "demo"


def _copy_wheel_demo(target):
    copy_wheel_resources(target, "relaymap_examples", r"inventory\.json|responses/[\w-]+/[a-z_]+\.txt",
                         resources=files("relaymap"))


def _output(destination):
    if not destination:
        raise ValueError("choose a destination")
    name = datetime.now().strftime("RelayMap-%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:8]
    return local_folder(destination, strict=True) / name


def prepare(mode, config, source, destination, ca_file=None, resume=None, *, demo_path=None):
    if mode not in MODES or not destination:
        raise ValueError
    if mode == DEMO:
        demo = demo_path or _source_demo()
        config, source = demo / "inventory.json", demo / "responses"
    if not config or not source and mode != LIVE:
        raise ValueError
    devices = tuple(read_inventory(config))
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
    if resume and mode in (RAW, TOOLKIT, LIVE):
        folder = local_folder(resume, strict=True)
        kind = {RAW: "files", TOOLKIT: "toolkit", LIVE: "ssh"}[mode]
        if mode == LIVE and any(d.transport != "ssh" for d in devices):
            kind = "network"
        parent, retained = continuation(folder, devices, source=kind, limit=4 << 20)
        return Plan(mode, devices, path, _output(destination), pins, ca, ca_digest,
                    folder, parent["parent_sha256"], tuple(retained))
    return Plan(mode, devices, path, _output(destination), pins, ca, ca_digest)


def preview(plan):
    lines = []
    if plan.resume:
        lines.extend([f"Continuation from {plan.resume.name} • {len(plan.retained)} devices retained",
                      "Interrupted devices restart from their first command. In-flight delivery is uncertain.",
                      f"Recovery SHA-256 {plan.anchor}", ""])
    if any(d.transport != "ssh" for d in plan.devices):
        lines.append("TLS trust • " + (plan.ca_file.name if plan.ca_file else "system root certificates"))
    if any("version" in d.datasets and d.platform in ("auto", "cisco_nxos") for d in plan.devices):
        lines.append("Review Nexus 9000 7.0(3)I7(4) targets. The version command may hang on this release.")
    for index, device in enumerate(plan.devices):
        if index in plan.retained:
            lines.append(f"{device.name}   {device.host}   Retain previous transaction. No new session.")
            continue
        plan_entry = device.preview()
        label = "seed" if device.seed else "only via " + ", ".join(plan_entry["via"])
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
        if existing is None and plan is None and request[0] == RECOVER:
            if not request[1] or stop.is_set():
                raise ValueError
            original = local_folder(request[1], strict=True)
            existing = _output(request[3])
            error = "Recovery unavailable. Check for an unsealed run with intact response files and receipts."
            recover(original, existing)
        if existing is not None:
            folder = local_folder(existing, strict=True)
            if (folder / "workspace.json").exists(follow_symlinks=False):
                error = "Reopen the original snapshots in Compare snapshots, or select an intact change lab."
                info = verify_lab(folder)
                events.put(("verified", (folder, info["parsed"], info["requested"])))
                return
        if existing is None and plan is None and request[0] in {LAB, ANALYZE}:
            if stop.is_set():
                raise InterruptedError
            out = _output(request[3])
            if request[0] == LAB:
                error = "Could not verify the change lab resources. Check the installation and destination."
                info = build_lab(out, stop=stop)
            else:
                error = "Select a verified current run, a distinct optional baseline and a valid rule file."
                if not request[1]:
                    raise ValueError
                current = local_folder(request[1], strict=True)
                baseline = local_folder(request[2], strict=True) if request[2] else None
                if current == baseline:
                    raise ValueError
                rules = Path(request[4]) if request[4] else None
                info = build_workspace(current, out, before=baseline, rules=rules)
            events.put(("verified", (out, info["parsed"], info["requested"])))
            return
        if existing is None:
            if plan is None:
                if request[0] == DEMO and not _source_demo().is_dir():
                    temp = tempfile.TemporaryDirectory()
                    _copy_wheel_demo(Path(temp.name))
                if len(request) > 5 and request[5]:
                    error = "Check the recovery folder, original inventory, session settings and input source."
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
            events.put(("starting", plan.output))
            run(plan.devices, source, plan.output, progress=progress, stop=stop,
                resume=plan.resume, expected=plan.anchor)
            existing = plan.output
        error = "Verification failed. Check the snapshot files and collector version."
        events.put(("checking", None))
        folder = local_folder(existing, strict=True)
        snapshot = verify(folder)
        results = [r for d in snapshot["devices"] for r in d["results"]]
        parsed = sum(r["status"] == "ok" for r in results)
        events.put(("verified", (folder, parsed, len(results))))
    except InterruptedError:
        events.put(("error", "Stopped. Open Recover collection to inspect saved work."))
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
        root.configure(bg=NAVY)
        root.protocol("WM_DELETE_WINDOW", lambda: self.cancel() if self.busy else root.destroy())
        root.resizable(True, True)
        root.minsize(840, 466)
        root.option_add("*Font", FONT)
        root.columnconfigure(1, weight=1)
        root.rowconfigure(0, weight=1)
        rail = tk.Frame(root, bg=NAVY, padx=12, pady=16)
        rail.grid(row=0, column=0, sticky="nsew")
        tk.Label(rail, text="RelayMap", font=("Segoe UI", 20, "bold"), fg="white",
                 bg=NAVY, padx=9).pack(anchor="w", pady=(0, 6))
        self.tabs = {}
        for label, actions in (("EXPLORE", (DEMO, LAB)), ("COLLECT", (LIVE, RAW, TOOLKIT)),
                               ("ANALYZE", (ANALYZE, RECOVER))):
            tk.Label(rail, text=label, bg=NAVY, fg="#aec7d1", padx=10,
                     font=("Segoe UI", 8, "bold")).pack(anchor="w", pady=(14, 4))
            for name in actions:
                button = tk.Button(rail, text=name, width=20, anchor="w", relief="flat", bd=0, padx=10, pady=8,
                                   activebackground="#23605f", activeforeground="white",
                                   command=lambda m=name: self.select(m))
                button.pack(fill="x", pady=1)
                self.tabs[name] = button
        tk.Label(rail, text="Local workspace", bg=NAVY, fg="#a4d4cf", padx=10,
                 font=("Segoe UI", 9)).pack(anchor="w", side="bottom", pady=(22, 0))
        frame = tk.Frame(root, bg="white", padx=26, pady=23)
        frame.grid(row=0, column=1, sticky="nsew")
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(8, weight=1)
        header = tk.Frame(frame, bg="white")
        header.grid(row=0, columnspan=3, sticky="ew", pady=(0, 14))
        self.open = ttk.Button(header, text="Open snapshot…", command=self.open_snapshot)
        self.open.pack(side="right")
        self.edit = ttk.Button(header, text="Build inventory…", command=self.edit_devices)
        self.edit.pack(side="right", padx=6)
        self.headline = tk.Label(frame, bg="white", fg=NAVY, font=("Segoe UI", 18, "bold"))
        self.headline.grid(row=1, columnspan=3, sticky="w")
        self.info = tk.Label(frame, bg="white", fg=MUTED, wraplength=524, justify="left")
        self.info.grid(row=2, columnspan=3, sticky="w", pady=(4, 18))
        self.values = {key: tk.StringVar(root) for key in ("inventory", RAW, TOOLKIT, LIVE, "ca", "out",
                                                         "current", "before", "rules", "resume", "interrupted")}
        self.values["out"].set(str(Path.home()))
        self.fields = []
        for i in range(5):
            widgets = (tk.Label(frame, bg="white", fg=NAVY, anchor="w"),
                       ttk.Entry(frame, state="readonly", width=37), ttk.Button(frame, text="Browse…"))
            for j, widget in enumerate(widgets):
                widget.grid(row=3+i, column=j, sticky="ew", pady=6, padx=8 if j==1 else 0, ipady=2)
            self.fields.append(widgets)
        self.tip = tk.Label(frame, text="Each run creates a new folder. Keep network evidence in a private location.",
                            wraplength=510, justify="left", bg="white", fg=MUTED)
        self.tip.grid(row=8, columnspan=3, sticky="sw", pady=(18, 12))
        self.gauge = ttk.Progressbar(frame)
        self.gauge.grid(row=9, columnspan=3, sticky="ew")
        self.status = tk.Label(frame, fg=NAVY, bg="white", justify="left", wraplength=350, anchor="w")
        self.status.grid(row=10, columnspan=2, sticky="w", pady=(14, 0))
        self.action = tk.Button(frame, bg=BLUE, fg="white", activebackground=NAVY,
                                activeforeground="white", relief="flat", padx=14, pady=9, command=self.start)
        self.action.grid(row=10, column=2, sticky="e", pady=(14, 0))
        self.select(DEMO)

    def select(self, mode):
        self.mode = mode
        for key, button in self.tabs.items():
            button.configure(bg="#1f5b5b" if key == mode else NAVY, fg="white" if key == mode else "#d7e8ef")
        self.headline.configure(text=mode)
        self.info.configure(text=MODES[mode][0])
        self.status.configure(text="Ready for review" if mode == LIVE else "Offline  ·  Ready")
        self.gauge.configure(value=0)
        self.action.configure(text=MODES[mode][1])
        entries = [("inventory", "Inventory JSON / CSV"), (mode, "SSH known hosts" if mode == LIVE else "Input folder"),
                   ("ca", "HTTPS CA (optional)"), ("resume", "Recovery (optional)"), ("out", "Save under")]
        if mode == ANALYZE:
            entries = [("current", "Current snapshot"), ("before", "Baseline (optional)"),
                       ("rules", "Checks (optional)"), (None, ""), ("out", "Save under")]
        if mode == RECOVER:
            entries = [("interrupted", "Interrupted run"), (None, ""), (None, ""), (None, ""), ("out", "Save under")]
        for (key, title), widgets in zip(entries, self.fields, strict=True):
            if key is None or (mode in (DEMO, LAB) and key != "out") or (mode != LIVE and key == "ca"):
                for widget in widgets:
                    widget.grid_remove()
                continue
            for widget in widgets:
                widget.grid()
            label, entry, button = widgets
            label.configure(text=title)
            entry.configure(textvariable=self.values[key],
                            state="normal" if key in {"ca", "before", "rules", "resume"} else "readonly")
            button.configure(command=lambda k=key: self.pick(k))

    def edit_devices(self):
        path = edit_inventory(self.root, self.values["inventory"].get())
        if path:
            self.values["inventory"].set(str(path))
            if self.mode not in (LIVE, RAW, TOOLKIT):
                self.select(LIVE)
            self.status.configure(text="Inventory saved. No connections opened.")

    def pick(self, key):
        if key in ("inventory", LIVE, "ca", "rules"):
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
        self.busy, self.stop, self.running_path = True, threading.Event(), None
        for widget in [self.open, self.edit, *self.tabs.values(), *(row[2] for row in self.fields)]:
            widget.configure(state="disabled")
        self.action.configure(text="Stop")
        self.status.configure(text="Checking local files…")
        self.gauge.configure(value=0)
        request = (self.mode, self.values["inventory"].get(), self.values.get(self.mode, self.values["out"]).get(),
                   self.values["out"].get(), self.values["ca"].get(),
                   self.values["resume"].get() if self.mode in (LIVE, RAW, TOOLKIT) else "")
        if self.mode == ANALYZE:
            request = (ANALYZE, *(self.values[k].get() for k in ("current", "before", "out", "rules")))
        elif self.mode == RECOVER:
            request = (RECOVER, self.values["interrupted"].get(), "", self.values["out"].get())
        self.launch(request=request, existing=existing)

    def launch(self, **kwargs):
        threading.Thread(target=worker, args=(self.events, self.stop), kwargs=kwargs).start()
        self.root.after(80, self.poll)

    def poll(self):
        while not self.events.empty():
            kind, data = self.events.get_nowait()
            if kind == "starting":
                self.running_path = data
                continue
            if kind == "progress":
                if not self.stop.is_set():
                    self.gauge.configure(value=data[0], maximum=data[1])
                    self.status.configure(text=f"Processed {data[0]} of {data[1]} devices")
                continue
            if kind == "checking":
                self.status.configure(text="Checking snapshot integrity…")
                continue
            if self.stop.is_set():
                if self.running_path and kind != "verified":
                    self.values["interrupted"].set(str(self.running_path))
                    return self.finish("Stopped. Use Recover collection for this run.")
                return self.finish("Stopped. No report opened.")
            if kind == "review":
                credentials = approve(self.root, data)
                if not credentials:
                    return self.finish("Cancelled before connection.")
                self.status.configure(text="Collecting the reviewed inventory…")
                return self.launch(plan=data, credentials=credentials)
            if kind == "verified":
                folder, ok, total = data
                if self.mode in (LIVE, RAW, TOOLKIT) and self.running_path:
                    self.values["resume"].set("")
                self.gauge.configure(value=1, maximum=1)
                try:
                    opened = webbrowser.open_new_tab((folder / "report.html").as_uri())
                except (webbrowser.Error, OSError, ValueError, RuntimeError):
                    opened = False
                gap = "1 gap" if total - ok == 1 else f"{total - ok} gaps"
                summary = f"Evidence checked  ·  {ok}/{total} parsed  ·  {gap}"
                return self.finish(summary + ("\n" if opened else "\nOpen report.html in ") + folder.name)
            if self.running_path:
                self.values["interrupted"].set(str(self.running_path))
            return self.finish(data)
        self.root.after(80, self.poll)

    def finish(self, message):
        self.busy = False
        for widget in [self.open, self.edit, *self.tabs.values(), *(row[2] for row in self.fields)]:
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
