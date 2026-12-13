"""Local mixed-collection controls. Only the main Tk thread requests credentials."""

import json
from pathlib import Path
from types import SimpleNamespace

from . import batch, batch_plan, batch_repeat
from .accounts import close_logins
from .storage import local_folder

NAME = "Mixed collection"
DEMO = "Four-source example"
RUN = "Review a saved plan"
VERIFY = "Verify a batch"
VERIFY_PAIR = "Check against previous batch"
PAIR_INPUTS = "Verify pair with original folders"
RECOVER = "Recover an interrupted batch"
CHECK_COPY = "Verify a recovered view"
SELECT = "Repeat selected sources"
REPEAT_DEMO = "Selected-source example"
PICK = "Choose previous positions"
REVIEW_REPEAT = "Review selected positions"
OPTIONS = (DEMO, RUN, SELECT, REPEAT_DEMO, VERIFY, VERIFY_PAIR, RECOVER, CHECK_COPY)
ACTION = {
    DEMO: "Run example",
    SELECT: "Choose sources",
    REPEAT_DEMO: "Run example",
    RUN: "Review plan",
    VERIFY: "Verify reports",
    VERIFY_PAIR: "Check both batches",
    RECOVER: "Recover offline",
    CHECK_COPY: "Check recovery",
}
TEXT = {
    SELECT: "Use the original batch JSON and a checked earlier batch. Choose specific sources and review only those operations before collecting.",
    REPEAT_DEMO: "Recover two missing inputs in a three-source simulation, then repeat only Chassis and Forwarding. No controller access.",
    DEMO: "Run the local access, Dashboard, Manager and Catalyst Center examples in pairs. Review the four reports together. No network access.",
    RUN: "Choose a batch JSON file. Check the complete source list and the maximum parallel work before approving a collection.",
    VERIFY_PAIR: "Check both reports and match each repeated source to its previous result. Use the separately retained digest of the new batch.",
    VERIFY: "Rebuild the combined report from its original child snapshots. Use the separately retained result digest if available.",
    RECOVER: "After collection has stopped, select the original folder and its reviewed plan digest. Only sealed returns can enter the new view.",
    CHECK_COPY: "Select the recovered view and original batch folder. The recovered view can be checked only against the original inputs.",
}
PROCEED = "run reviewed batch"
CHECK_LIVE = "recheck before credentials"
EXPLAIN = "inspect this selection offline"


def entries(mode):
    fields = [(None, "") for _ in range(5)]
    if mode == SELECT:
        fields[1] = ("batch_plan", "Original batch JSON")
        fields[2] = ("batch_folder", "Previous batch")
        fields[3] = ("batch_digest", "Result SHA-256")
    elif mode == VERIFY_PAIR:
        fields[1] = ("batch_folder", "Repeated batch")
        fields[2] = ("batch_previous", "Previous batch")
        fields[3] = ("batch_digest", "New result SHA-256")
    elif mode == RUN:
        fields[1] = ("batch_plan", "Batch JSON")
    elif mode in (VERIFY, RECOVER, CHECK_COPY):
        fields[1] = (
            "batch_folder",
            "Batch folder" if mode != CHECK_COPY else "Recovered view",
        )
        if mode == CHECK_COPY:
            fields[2] = ("batch_parent", "Original batch")
        fields[3] = (
            "batch_approval" if mode == RECOVER else "batch_digest",
            "Plan SHA-256" if mode == RECOVER else "Result SHA-256",
        )
    if mode in (DEMO, RUN, RECOVER, SELECT, REPEAT_DEMO):
        fields[4] = ("out", "Save under")
    return fields


def choose_sources(parent, previous):
    """No selection by default. The operator sees previous outcomes before any prompt."""
    import tkinter as tk
    from tkinter import simpledialog, ttk

    class Pick(simpledialog.Dialog):
        def body(self, host):
            self.result = None
            self.jobs = previous["jobs"]
            total = len(self.jobs)
            title = (
                "Recovered source positions"
                if previous["recovered"]
                else "Previous source jobs"
            )
            ttk.Label(host, text=title, font=("Segoe UI", 13, "bold")).grid(
                row=0, column=0, sticky="w"
            )
            ttk.Label(
                host,
                text="Select the jobs to repeat. Ctrl or Shift selects multiple rows. No earlier response is counted as current.",
                wraplength=665,
            ).grid(row=1, column=0, sticky="w", pady=8)
            columns = ("name", "kind", "mode", "state", "rows")
            box = self.tree = ttk.Treeview(
                host,
                columns=columns,
                show="headings",
                height=min(9, max(3, total)),
                selectmode="extended",
            )
            for k, title, w in zip(
                columns,
                ("Source", "Collector", "Access", "Earlier result", "Accepted"),
                (158, 148, 75, 145, 89),
                strict=True,
            ):
                box.column(k, width=w, stretch=True, minwidth=58)
                box.heading(k, text=title)
            for j in self.jobs:
                captured = (
                    "—"
                    if j["parsed"] is None
                    else f"{j['parsed']} / {j['table_records']}"
                )
                box.insert(
                    "",
                    "end",
                    iid=str(j["position"]),
                    values=(
                        j["name"],
                        batch_plan.LABELS[j["type"]],
                        "LIVE" if j["live"] else "Files",
                        j["state"].replace("_", " "),
                        captured,
                    ),
                )
            host.columnconfigure(0, weight=1)
            box.grid(row=2, column=0, sticky="nsew")
            scrollbar = ttk.Scrollbar(host, command=box.yview)
            scrollbar.grid(row=2, column=1, sticky="ns")
            box.configure(yscrollcommand=scrollbar.set)
            bar = ttk.Frame(host)
            bar.grid(row=3, column=0, sticky="ew", pady=8)
            ttk.Button(
                bar, text="Select jobs needing review", command=self.review_jobs
            ).pack(side="left")
            ttk.Button(bar, text="Clear", command=self.clear).pack(side="left", padx=8)
            self.msg = tk.StringVar(
                host, "Select at least one job. Review and credentials come next."
            )
            ttk.Label(host, textvariable=self.msg, wraplength=665).grid(
                row=4, column=0, sticky="w"
            )
            box.bind("<<TreeviewSelect>>", self.changed)
            return box

        def selected(self):
            keys = set(self.tree.selection())
            return [r for r in self.jobs if str(r["position"]) in keys]

        def changed(self, *_):
            chosen = self.selected()
            self.msg.set(
                f"{len(chosen)} selected. {sum(v['live'] for v in chosen)} live. Review the exact operations before starting."
            )

        def clear(self):
            self.tree.selection_remove(*self.tree.selection())
            self.changed()

        def review_jobs(self):
            matches = [
                str(j["position"]) for j in self.jobs if j["state"] != "complete"
            ]
            if matches:
                self.tree.selection_set(matches)
            else:
                self.clear()
            self.changed()

        def validate(self):
            if not self.selected():
                self.msg.set("Choose one or more sources, or cancel.")
                return False
            return True

        def apply(self):
            self.result = tuple(j["name"] for j in self.selected())

        def buttonbox(self):
            bar = ttk.Frame(self)
            bar.pack(fill="x", padx=12, pady=9)
            ttk.Button(bar, text="Review selected", command=self.ok).pack(side="right")
            ttk.Button(bar, text="Cancel", command=self.cancel).pack(
                side="right", padx=7
            )
            self.bind("<Escape>", self.cancel)

    choice = Pick(parent, title="Repeat selected sources  |  RelayMap")
    return choice.result


def dispose(answers):
    if isinstance(answers, dict):
        for login in answers.values():
            if isinstance(login, dict):
                close_logins(login)
        answers.clear()


class Latest:
    """Stable handle for a single source, containing only the latest display frame."""

    def __init__(self, frame):
        self.value = frame

    def frame(self):
        return self.value


def approve(parent, plan):
    import tkinter as tk
    from tkinter import simpledialog, ttk

    class Review(simpledialog.Dialog):
        def body(self, root):
            title = f"{len(plan.items)} sources · {sum(j.live for j in plan.items)} live · Up to {plan.parallel} at once"
            ttk.Label(root, text=title, font=("Segoe UI", 12, "bold")).grid(
                row=0, column=0, sticky="w"
            )
            details = tk.Text(
                root,
                wrap="word",
                width=79,
                height=18,
                font=("Consolas", 10),
                exportselection=False,
            )
            details.grid(row=1, column=0, sticky="nsew", pady=9)
            scroll = ttk.Scrollbar(root, command=details.yview)
            scroll.grid(row=1, column=1, sticky="ns", pady=9)
            details.configure(yscrollcommand=scroll.set)
            if plan.repeat:
                earlier = plan.preview()["repeat"]
                details.insert(
                    "end",
                    f"Repeating {len(plan.items)} of {earlier['previous_jobs']} previous jobs. Only these sources are current.\n",
                )
                for row in earlier["jobs"]:
                    prompt = " · Changed local export" if row["export_changed"] else ""
                    details.insert(
                        "end",
                        f"Previous {row['previous_position']} · {row['name']} · {row['state']}{prompt}\n",
                    )
                details.insert("end", "\n")
            for i, job in enumerate(plan.items, 1):
                details.insert(
                    "end",
                    f"{i}. {job.name} · {batch_plan.LABELS[job.kind]} · {'LIVE' if job.live else 'Files'}\n",
                )
                if job.plan:
                    details.insert("end", f"   {job.plan}\n")
                if job.files:
                    details.insert("end", f"   {job.files}\n")
            details.insert(
                "end",
                "\nFull scope and reviewed operations\n"
                + json.dumps(plan.preview(), indent=2, ensure_ascii=False),
            )
            details.configure(state="disabled")
            ttk.Label(root, text="Plan SHA-256").grid(row=2, column=0, sticky="w")
            stamp = ttk.Entry(root, width=75)
            stamp.insert(0, plan.digest)
            stamp.configure(state="readonly")
            stamp.grid(row=3, column=0, sticky="ew", pady=4)
            self.confirm = tk.BooleanVar(self, False)
            if plan.live:
                ttk.Checkbutton(
                    root,
                    text="I authorize the listed live connections with read-only accounts.",
                    variable=self.confirm,
                ).grid(row=4, column=0, sticky="w")
            self.note = ttk.Label(
                root,
                text="No connection begins before all required credentials are ready.",
            )
            self.note.grid(row=5, column=0, sticky="w", pady=(5, 0))
            return details

        def buttonbox(self):
            line = ttk.Frame(self)
            line.pack(fill="x", padx=12, pady=12)
            ttk.Button(line, text="Open command sources", command=self.explain).pack(
                side="left"
            )
            ttk.Button(line, text="Cancel", command=self.cancel).pack(side="right")
            ttk.Button(
                line,
                text="Continue to credentials" if plan.live else "Run offline",
                command=self.ok,
            ).pack(side="right", padx=6)
            self.bind("<Escape>", self.cancel)

        def explain(self):
            self.result = EXPLAIN
            self.cancel()

        def validate(self):
            if plan.live and not self.confirm.get():
                self.note.configure(
                    text="Check the full scope and confirm authorization, or cancel."
                )
                return False
            return True

        def apply(self):
            self.result = True

    return Review(parent, title="Review mixed collection").result


def credentials(parent, plan):
    """Only called after plan and trust are rechecked on the worker."""
    from tkinter import simpledialog

    from .account_dialog import approve_accounts

    incoming = {}
    accepted = False
    try:
        for item in plan.items:
            if not item.live:
                continue
            heading = f"{item.name} · {batch_plan.LABELS[item.kind]}"
            if item.kind == "devices":
                logins = approve_accounts(
                    parent,
                    SimpleNamespace(devices=item.devices, retained=()),
                    heading + "\n" + json.dumps(item.record, indent=2),
                )
                if not logins:
                    return None
                incoming[item.name] = logins
            else:
                value = simpledialog.askstring(
                    "Reviewed controller",
                    heading
                    + (
                        "\nExisting APIC session cookie value"
                        if item.kind == "apic"
                        else "\nRead-only access token"
                    ),
                    show="*",
                    parent=parent,
                )
                if not value:
                    return None
                incoming[item.name] = value
                value = None
        accepted = True
        return incoming
    finally:
        if not accepted:
            dispose(incoming)


def process(events, stop, request, answers, destination):
    kind = request[1]
    done = set()

    def progress(number, stage, frame):
        if number and stage in batch.ALLOWED:
            done.add(number)
        if frame:
            totals = frame.totals()
            events.put(
                (
                    "batch_progress",
                    (
                        number,
                        stage,
                        len(done),
                        totals["processed"],
                        totals["accepted"],
                        frame,
                    ),
                )
            )
        else:
            events.put(("batch_check", None))

    failure = "Check the selected source plans and local files. Live operation requires explicit approval."
    try:
        if stop.is_set():
            raise InterruptedError
        if kind in (VERIFY_PAIR, PAIR_INPUTS):
            failure = "Cannot match both batches. Check the new digest, previous folder and any interrupted sources."
            _, _, _, current, previous, digest, _ = request[:7]
            digest = digest.strip().lower()
            if not current or not previous or not batch_plan._sha(digest):
                raise ValueError
            folder = batch_repeat.canonical_folder(current)
            prior = batch_repeat.canonical_folder(previous)
            sources = (None, None)
            if kind == VERIFY_PAIR:
                required = tuple(
                    batch._stored(p / batch.RESULT, batch.MAX_RESULT)["recovered"]
                    is True
                    for p in (folder, prior)
                )
                if any(required):
                    events.put(("batch_need_pair", (request, required)))
                    return
            else:
                sources = request[7:]
            result = batch.verify_batch(
                folder,
                expected=digest,
                source=sources[0],
                parent=prior,
                parent_source=sources[1],
            )
            events.put(
                (
                    "batch_done",
                    (folder, result["summary"], result["sha256"], VERIFY_PAIR),
                )
            )
            return
        if kind == REVIEW_REPEAT:
            _, _, config, source, original, digest, out, names = request
            failure = "Could not confirm the selected jobs. Check the original batch JSON, earlier result digest, selection and trust files."
            plan = batch_repeat.review(
                config, source, expected=digest, source=original, names=names
            )
            batch_repeat.protect(plan, out)
            if stop.is_set():
                raise InterruptedError
            events.put(("batch_review", (plan, out)))
            return
        if kind == EXPLAIN:
            from . import operation_sources

            plan, out = request[2:]
            failure = "Cannot build a source report for this selection. Check the approved files and output folder."
            reviewed = batch_plan.recheck(plan, plan.digest)
            destination_path = batch_plan.destination(out)
            batch_repeat.protect(reviewed, destination_path)
            events.put(("checking_sources", None))
            stats = operation_sources.build(destination_path, reviewed, stop=stop)
            events.put(("sources_ready", (destination_path, stats)))
            return
        if kind == CHECK_LIVE:
            plan, out = request[2:]
            failure = "The approved jobs, previous result or local trust files changed. Review the plan again."
            confirmed = batch_plan.checked(plan, plan.digest, True)
            batch_plan.destination(out)
            batch_repeat.protect(confirmed, out)
            if stop.is_set():
                raise InterruptedError
            events.put(("batch_credentials", (confirmed, out)))
            return
        if kind == PROCEED:
            plan, out = request[2:]
            failure = "The selections, trust settings or credentials differ from the review. Check the original plan and output folder."
            if not isinstance(answers, dict) or set(answers) != {
                i.name for i in plan.items if i.live
            }:
                raise ValueError("missing assignments")
            result = batch.collect(
                plan,
                out,
                expected=plan.digest,
                allow_live=plan.live,
                credential=lambda item: answers.pop(item.name),
                stop=stop,
                progress=progress,
            )
        else:
            _, _, config, source, parent, digest, save = request
            digest = digest.strip().lower() or None
            if kind in (SELECT, PICK):
                failure = "Check the previous result digest and the complete batch directory. For recovery, select the original interrupted source."
                if not config or not source or not digest:
                    raise ValueError
                older = batch_repeat.canonical_folder(source)
                if kind == SELECT:
                    saved = batch._stored(older / batch.RESULT, batch.MAX_RESULT)
                    if saved["recovered"] is True:
                        events.put(("batch_need_original", request))
                        return
                    parent = None
                if kind == PICK and not parent:
                    raise ValueError
                previous = batch_repeat.choices(older, expected=digest, source=parent)
                if stop.is_set():
                    raise InterruptedError
                stage = (
                    NAME,
                    REVIEW_REPEAT,
                    config,
                    older,
                    parent,
                    digest,
                    destination(save),
                )
                events.put(("batch_repeat_pick", (stage, previous)))
                return
            if kind == RUN:
                plan = batch_plan.load(config)
                events.put(("batch_review", (plan, destination(save))))
                return
            if kind == REPEAT_DEMO:
                from . import repeat_demo

                root = destination(save)
                result = repeat_demo.run(root, stop=stop, progress=progress)
                out = root / "selected"
                events.put(("batch_example_input", root / "example.batch.json"))
            elif kind == DEMO:
                out = destination(save)
                result = batch.demo(out, stop=stop, progress=progress)
            elif kind == RECOVER:
                if not source or not digest:
                    raise ValueError
                out = destination(save)
                failure = (
                    "Select an interrupted batch and the matching reviewed plan digest."
                )
                result = batch.recover(
                    local_folder(source, strict=True), out, plan_digest=digest
                )
            elif kind in (VERIFY, CHECK_COPY):
                failure = "Review could not verify the complete batch and its original snapshots."
                if not source or (kind == CHECK_COPY and not parent):
                    raise ValueError
                out = local_folder(source, strict=True)
                result = batch.verify_batch(
                    out,
                    expected=digest,
                    source=local_folder(parent, strict=True)
                    if kind == CHECK_COPY
                    else None,
                )
            else:
                raise ValueError
        if kind not in (VERIFY, CHECK_COPY):
            failure = "The combined report could not be rechecked. Keep the batch folder and original source records."
            result = batch.verify_batch(
                out,
                expected=result["sha256"],
                source=source if kind == RECOVER else None,
                plan_digest=result["plan_sha256"],
                parent=plan.repeat.folder
                if kind == PROCEED and plan.repeat
                else root / "before"
                if kind == REPEAT_DEMO
                else None,
                parent_source=plan.repeat.source
                if kind == PROCEED and plan.repeat
                else None,
            )
        if kind == PROCEED and plan.repeat:
            events.put(("batch_previous", plan.repeat.folder))
        elif kind == REPEAT_DEMO:
            events.put(("batch_previous", root / "before"))
        events.put(("batch_done", (out, result["summary"], result["sha256"], kind)))
    except InterruptedError:
        events.put(
            ("error", "Stopped. Inspect any created batch directory before recovering.")
        )
    except batch.FAILURES:
        events.put(("error", failure))
    finally:
        dispose(answers)


def build(parent):
    """Compose a new local plan from existing, explicitly selected sources."""
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk

    from . import site_jobs
    from .storage import local_output

    kinds = {label: k for k, label in batch_plan.LABELS.items()}
    active = []

    class Editor(simpledialog.Dialog):
        def body(self, frame):
            self.name = tk.StringVar(self)
            self.kind = tk.StringVar(self, next(iter(kinds)))
            self.network = tk.BooleanVar(self, False)
            self.parallel = tk.StringVar(self, "2")
            self.workers = tk.StringVar(self, "4")
            frame.columnconfigure(1, weight=1)
            ttk.Label(
                frame, text="Build a mixed collection", font=("Segoe UI", 13, "bold")
            ).grid(row=0, columnspan=4, sticky="w", pady=4)
            ttk.Label(
                frame,
                text="Add source plans and local inputs. Credentials are requested separately at run time.",
            ).grid(row=1, columnspan=4, sticky="w", pady=(0, 10))
            ttk.Label(frame, text="Source label").grid(row=2, column=0, sticky="w")
            name = ttk.Entry(frame, textvariable=self.name, width=26)
            name.grid(row=2, column=1, sticky="ew", padx=8)
            widget = ttk.Combobox(
                frame,
                values=list(kinds),
                state="readonly",
                textvariable=self.kind,
                width=20,
            )
            widget.grid(row=2, column=2, sticky="ew", padx=8)
            self.live = ttk.Checkbutton(frame, text="Live", variable=self.network)
            self.live.grid(row=2, column=3)
            widget.bind("<<ComboboxSelected>>", self.toggle)
            ttk.Label(frame, text="Device workers").grid(row=3, column=0, sticky="w")
            self.pool = ttk.Spinbox(
                frame, from_=1, to=32, textvariable=self.workers, width=6
            )
            self.pool.grid(row=3, column=1, padx=8, pady=8, sticky="w")
            ttk.Button(frame, text="Choose inputs and add…", command=self.add).grid(
                row=3, column=2, columnspan=2, sticky="ew", padx=(8, 0)
            )
            self.list = tk.Listbox(frame, exportselection=False, height=8, width=83)
            self.list.grid(row=4, column=0, columnspan=4, sticky="ew", pady=4)
            ttk.Button(frame, text="Remove selected", command=self.drop).grid(
                row=5, column=0, sticky="w"
            )
            ttk.Label(frame, text="Parallel sources").grid(
                row=5, column=2, sticky="e", padx=8
            )
            ttk.Spinbox(frame, from_=1, to=4, textvariable=self.parallel, width=5).grid(
                row=5, column=3, sticky="e"
            )
            self.note = ttk.Label(
                frame,
                wraplength=582,
                text="Live starts unchecked. Use existing approved inventories or controller scopes. No requests are sent while building.",
            )
            self.note.grid(row=6, column=0, columnspan=4, sticky="w", pady=9)
            self.toggle()
            return name

        def buttonbox(self):
            box = ttk.Frame(self)
            box.pack(fill="x", padx=14, pady=(3, 12))
            ttk.Button(box, text="Cancel", command=self.cancel).pack(side="right")
            ttk.Button(box, text="Validate and save…", command=self.ok).pack(
                side="right", padx=6
            )
            self.bind("<Escape>", self.cancel)

        def toggle(self, *_):
            code = kinds[self.kind.get()]
            self.network.set(False)
            self.live.configure(
                state="disabled" if code in batch_plan.OFFLINE_ONLY else "normal"
            )
            self.pool.configure(
                state="normal" if code in batch_plan.DIRECT else "disabled"
            )

        def drop(self):
            selected = self.list.curselection()
            if selected:
                active.pop(selected[0])
                self.list.delete(selected[0])
                self.note.configure(
                    text="Removed from this draft. Original inputs are unchanged."
                )

        def pick(self, title, folder=False):
            result = (
                filedialog.askdirectory(parent=self, title=title, mustexist=True)
                if folder
                else filedialog.askopenfilename(parent=self, title=title)
            )
            if not result:
                raise InterruptedError
            return result

        def add(self):
            try:
                name = site_jobs.label(self.name.get())
                if (
                    name.casefold() in {s["name"].casefold() for s in active}
                    or len(active) >= batch_plan.MAX_JOBS
                ):
                    raise ValueError("Use a unique label for each of at most 32 jobs.")
                kind = kinds[self.kind.get()]
                live = self.network.get()
                job = {"type": kind, "name": name, "live": live}
                if kind not in batch_plan.EXPORTS:
                    job["plan"] = self.pick(
                        "Choose a device inventory or site assignment"
                        if kind in batch_plan.DIRECT
                        else "Choose the controller scope"
                    )
                if kind in batch_plan.DIRECT:
                    from .editor import read_inventory

                    if job["plan"].casefold().endswith(".site.json"):
                        key = simpledialog.askstring(
                            "Site assignment",
                            "Enter the issued site job SHA-256",
                            parent=self,
                        )
                        if not key:
                            return
                        job["job_sha256"] = key.strip().lower()
                        devices = site_jobs.read_job(
                            job["plan"], job["job_sha256"]
                        ).devices
                    else:
                        job["workers"] = int(self.workers.get())
                        devices = read_inventory(job["plan"])
                        if messagebox.askyesno(
                            "Session limits",
                            "Attach per-account or site session limits?",
                            parent=self,
                        ):
                            job["limits"] = self.pick("Select session limits JSON")
                    if live and any(d.transport == "ssh" for d in devices):
                        job["known_hosts"] = self.pick("Choose SSH known hosts")
                if not live:
                    job["files"] = self.pick(
                        f"Select the {batch_plan.LABELS[kind]}"
                        if kind in batch_plan.EXPORTS
                        else "Choose the response directory",
                        kind not in batch_plan.EXPORTS,
                    )
                elif (
                    kind != "dashboard"
                    and (
                        kind != "devices" or any(d.transport != "ssh" for d in devices)
                    )
                    and messagebox.askyesno(
                        "TLS trust",
                        "Choose a specific CA file? Select No for system trust.",
                        parent=self,
                    )
                ):
                    job["ca_file"] = self.pick("Choose TLS CA file")
                batch_plan.compile_plan({"jobs": [job], "parallel": 1}, Path.cwd())
            except InterruptedError:
                return
            except (ValueError, OSError, TypeError):
                self.note.configure(
                    text="Check the label, approved inputs, method, worker count and local trust files."
                )
                return
            active.append(job)
            self.list.insert(
                "end",
                f"{name}    ·    {self.kind.get()}    ·    {'LIVE' if live else 'Local files'}",
            )
            self.name.set("")
            self.network.set(False)
            self.note.configure(
                text=f"{len(active)} sources selected. Review all operations before a live run."
            )

        def validate(self):
            try:
                document = {"parallel": int(self.parallel.get()), "jobs": active}
                batch_plan.compile_plan(document, Path.cwd())
                path = filedialog.asksaveasfilename(
                    parent=self,
                    title="Save new batch privately",
                    initialfile="collection.batch.json",
                    defaultextension=".json",
                    filetypes=[("Batch JSON", "*.json")],
                    confirmoverwrite=False,
                )
                if not path:
                    return False
                dest = local_output(path)
                if dest.suffix.casefold() != ".json":
                    raise ValueError
                site_jobs._write(
                    dest,
                    (json.dumps(document, ensure_ascii=True, indent=2) + "\n").encode(),
                )
                self.result = dest
                return True
            except (OSError, TypeError, ValueError):
                self.note.configure(
                    text="Choose distinct sources within the parallel limits and save to a new local JSON file."
                )
                return False

    return Editor(parent, title="RelayMap · New batch").result
