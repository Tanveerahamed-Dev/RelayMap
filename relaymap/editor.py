"""Build an explicit local inventory. No credentials or connection logic live here."""

import csv
import io
import json
from pathlib import Path

from . import (
    collection_scope,
    route_limit_dialog,
    route_limits,
    tree_scopes,
    vedge_tables,
)
from .accounts import DEFAULT, METHODS, PASSWORD
from .catalog import COMMANDS, DEFAULT_DATASETS, profile_commands
from .identification import VERSION_PROFILES
from .inventory import (
    API_PROFILES,
    DEFAULT_VIA,
    PAGING,
    SHARED,
    VIA,
    _unique,
    draft_device,
    inventory,
    read_file,
    read_json,
)
from .scopes import PROFILES, ROUTE_PREFIX, VIA_PREFIX, name_of, peer_scope
from .storage import local_folder
from .tree_scopes import PREFIX as TREE_PREFIX
from .tree_scopes import PROFILES as TREE_PROFILES
from .tree_scopes import selections, tag

REQUIRED = {"name", "host", "platform"}
OPTIONAL = {"transport", "port", "seed", "disable_paging", "confirm_platform", "datasets", "via",
            "account","auth_method","branches","route_limits","require_vlan_layout"}


def read_inventory(path, *, scope_sha256=None):
    path = Path(path)
    if path.suffix.lower() != ".csv":
        data=read_json(path,8<<20)
        if isinstance(data,dict) and "scope_format" in data:
            return collection_scope.verify_document(data,scope_sha256)
        if scope_sha256 is not None:
            raise ValueError("expected a saved RelayMap collection scope")
        return inventory(data)
    if scope_sha256 is not None:
        raise ValueError("expected a saved RelayMap collection scope")
    try:
        reader = csv.DictReader(io.StringIO(read_file(path, 8 << 20).decode("utf-8-sig")), strict=True)
        header = reader.fieldnames or []
        if len(set(header)) != len(header) or not REQUIRED <= set(header) or set(header) - REQUIRED - OPTIONAL:
            raise ValueError("invalid inventory CSV header")
        output = []
        for index, row in enumerate(reader, 2):
            if None in row or None in row.values() or index > 4097:
                raise ValueError("invalid CSV record or too many devices")
            record = {k: v.strip() for k, v in row.items() if v.strip()}
            for key in ("seed", "disable_paging", "confirm_platform","require_vlan_layout"):
                if key in record:
                    if record[key].lower() not in {"true", "false"}:
                        raise ValueError(f"CSV row {index} needs a true or false value")
                    record[key] = record[key].lower() == "true"
            if "port" in record:
                if not record["port"].isascii() or not record["port"].isdecimal() or len(record["port"]) > 5:
                    raise ValueError(f"invalid TCP port in CSV row {index}")
                record["port"] = int(record["port"])
            for key in ("datasets", "via"):
                if key in record:
                    record[key] = [part.strip() for part in record[key].split("|")]
            if "branches" in record:
                try:
                    record["branches"]=json.loads(record["branches"],object_pairs_hook=_unique)
                except (ValueError,RecursionError):
                    raise ValueError(f"invalid profile branches in CSV row {index}") from None
            if "route_limits" in record:
                try:
                    record["route_limits"] = json.loads(record["route_limits"],object_pairs_hook=_unique)
                except (ValueError, RecursionError):
                    raise ValueError(f"invalid route limits in CSV row {index}") from None
            output.append(record)
    except (UnicodeError, csv.Error):
        raise ValueError("invalid UTF-8 inventory CSV") from None
    return inventory({"devices": output})


def save_inventory(records, destination):
    devices = inventory({"devices": records})
    path = Path(destination)
    if path.suffix.casefold() != ".json":
        raise ValueError("choose a JSON file")
    local_folder(path.parent)
    body = json.dumps({"devices": [device.record() for device in devices]}, indent=2) + "\n"
    if len(body) > 8 << 20:
        raise ValueError("split the inventory")
    with path.open("x", encoding="utf-8", newline="\n") as file:
        file.write(body)
    if read_inventory(path) != devices:
        raise ValueError("could not verify inventory")
    return path


class InventoryBook:
    def __init__(self, rows=()):
        self.rows = list(rows)

    def apply(self, record, index=None):
        """Allow a draft without seeds, but enforce full inventory rules at save."""
        draft = draft_device(record).record()
        for position, other in enumerate(self.rows):
            if position != index and (other["name"].casefold() == draft["name"].casefold()
                                      or other["host"] == draft["host"]):
                raise ValueError("duplicate device name or IP address")
            if (position!=index and other.get("account",DEFAULT).casefold()==draft.get("account",DEFAULT).casefold()
                    and (other.get("account",DEFAULT)!=draft.get("account",DEFAULT)
                         or other.get("auth_method",PASSWORD)!=draft.get("auth_method",PASSWORD))):
                raise ValueError("use one exact spelling and one login method per account")
        if index is not None:
            self.rows[index] = draft
        else:
            if len(self.rows) >= 4096:
                raise ValueError("split the inventory")
            self.rows.append(draft)


def edit_inventory(parent, current=None):
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    navy, muted, sea = "#14374b", "#52647e", "#087869"
    win = tk.Toplevel(parent)
    win.title("RelayMap  |  Inventory editor")
    win.transient(parent)
    win.grab_set()
    win.configure(bg="white")
    compact = win.winfo_screenheight() <= 768
    wrapper = tk.Frame(win, bg="white", padx=20, pady=9 if compact else 16)
    wrapper.pack(fill="both", expand=True)
    wrapper.columnconfigure(0, weight=1)
    wrapper.rowconfigure(1, weight=1)
    title = tk.Frame(wrapper, bg="white")
    title.grid(row=0, columnspan=2, sticky="ew", pady=(0, 13))
    tk.Label(title, text="Inventory", bg="white", fg=navy, font=("Segoe UI", 16, "bold")).pack(side="left")
    counts = tk.Label(title, text="0 devices", bg="white", fg=muted)
    counts.pack(side="left", padx=15)
    book = InventoryBook()
    result = None
    selected = None
    dirty = False
    list_frame = tk.Frame(wrapper, bg="white")
    list_frame.grid(row=1, column=0, sticky="nsew", padx=(0, 22))
    list_frame.columnconfigure(0, weight=1)
    list_frame.rowconfigure(0, weight=1)
    table = ttk.Treeview(list_frame, columns=("name", "host", "platform", "seed","account"), show="headings",
                         selectmode="browse", height=14)
    for key, label, size in (("name", "Device", 120), ("host", "IP address", 120),
                             ("platform", "Profile", 112), ("seed", "Seed", 48),("account","Account",96)):
        table.heading(key, text=label, anchor="w")
        table.column(key, width=size, minwidth=40, anchor="w")
    scroll = ttk.Scrollbar(list_frame, command=table.yview)
    table.configure(yscrollcommand=scroll.set)
    table.grid(row=0, column=0, sticky="nsew")
    scroll.grid(row=0, column=1, sticky="ns")
    buttons = tk.Frame(list_frame, bg="white")
    buttons.grid(row=1, column=0, sticky="ew", pady=(9, 0))
    form = tk.Frame(wrapper, bg="white")
    form.grid(row=1, column=1, rowspan=2, sticky="nsew")
    form.columnconfigure(1, weight=1)
    labels = {"name": "Device name", "host": "IP address", "platform": "Platform",
              "transport": "Transport", "port": "TCP port"}
    values = {key: tk.StringVar(win) for key in labels}
    inputs = {}
    for row, (key, text) in enumerate(labels.items()):
        tk.Label(form, text=text, bg="white", fg=navy).grid(row=row, column=0, sticky="w", pady=3, padx=(0, 14))
        if key in {"platform", "transport"}:
            field = ttk.Combobox(form, textvariable=values[key], width=23, state="readonly")
        else:
            field = ttk.Entry(form, textvariable=values[key], width=25)
        field.grid(row=row, column=1, sticky="ew", pady=3)
        inputs[key] = field
    inputs["platform"].configure(values=[*COMMANDS, "auto"])
    toggles = {}
    for i, (key, text) in enumerate([("seed", "Start with this device"),
                                     ("confirm_platform", "Require version confirmation"),
                                     ("disable_paging", "Disable paging for this session")], 5):
        flag = tk.BooleanVar(win, False)
        control = tk.Checkbutton(form, text=text, variable=flag, fg=navy, bg="white", anchor="w")
        control.grid(row=i, columnspan=2, sticky="ew")
        toggles[key] = (flag, control)
    toggles["seed"][1].grid_configure(columnspan=1)
    evidence = {key: tk.BooleanVar(win, key in DEFAULT_VIA) for key in VIA}
    via_button = ttk.Menubutton(form, text="Evidence sources")
    via_menu = tk.Menu(via_button, tearoff=False)
    via_button.configure(menu=via_menu)
    via_button.grid(row=5, column=1, sticky="e")
    for key in VIA:
        via_menu.add_checkbutton(label=key.upper().replace("_", " "), variable=evidence[key])

    def eligibility(*_):
        via_button.configure(state="disabled" if toggles["seed"][0].get() else "normal")
        next_scope_input.configure(state="disabled" if toggles["seed"][0].get() else "normal")
        vpn_input.configure(state="disabled" if toggles["seed"][0].get() else "normal")

    toggles["seed"][0].trace_add("write", eligibility)
    top = tk.Frame(form, bg="white")
    top.grid(row=8, columnspan=2, sticky="ew", pady=(7, 5))
    tk.Label(top, text="Datasets", bg="white", fg=navy, font=("Segoe UI", 10, "bold")).pack(side="left")
    box = tk.Frame(form, bg="white")
    box.grid(row=9, columnspan=2, sticky="nsew")
    box.columnconfigure(0, weight=1)
    form.rowconfigure(9, weight=1)
    box.rowconfigure(0, weight=1)
    choices = tk.Listbox(box, height=5 if compact else 6, selectmode="multiple", exportselection=False, activestyle="none",
                         borderwidth=1, relief="solid", bg="white", fg=navy, selectbackground="#b8e5da",
                         selectforeground=navy, font=("Consolas", 10))
    choice_scroll = ttk.Scrollbar(box, command=choices.yview)
    choices.configure(yscrollcommand=choice_scroll.set)
    choices.grid(row=0, column=0, sticky="nsew")
    choice_scroll.grid(row=0, column=1, sticky="ns")
    route_scopes = tk.StringVar(win)
    next_scopes = tk.StringVar(win)
    for number,(scope_label,variable) in enumerate((("Route VRFs",route_scopes),("VRF triggers",next_scopes)),10):
        tk.Label(form,text=scope_label,bg="white",fg=navy).grid(row=number,column=0,sticky="w",pady=3)
        field=ttk.Entry(form,textvariable=variable)
        field.grid(row=number,column=1,sticky="ew",pady=3)
        if variable is route_scopes:
            route_scope_input=field
        else:
            next_scope_input=field
    selected_trees=tk.StringVar(win)
    tk.Label(form,text="STP VLAN IDs",bg="white",fg=navy).grid(row=12,column=0,sticky="w",pady=3)
    tree_input=ttk.Entry(form,textvariable=selected_trees)
    tree_input.grid(row=12,column=1,sticky="ew",pady=3)
    arp_vpns=tk.StringVar(win)
    tk.Label(form,text="vEdge ARP VPNs",bg="white",fg=navy).grid(row=13,column=0,sticky="w",pady=3)
    vpn_input=ttk.Entry(form,textvariable=arp_vpns)
    vpn_input.grid(row=13,column=1,sticky="ew",pady=3)
    tk.Label(form,text="VRF triggers accept names for routes or bgp.NAME and ospf.NAME for XR.",fg=muted,
             font=("Segoe UI",9),bg="white").grid(row=14,columnspan=2,sticky="w",pady=3)
    account=tk.StringVar(win,DEFAULT)
    method=tk.StringVar(win,PASSWORD)
    login=tk.Frame(wrapper,bg="white")
    login.grid(row=2,column=0,sticky="ew",padx=(0,22),pady=(10,0))
    login.columnconfigure(0,weight=1)
    for i,caption in enumerate(("Account label", "Login method")):
        tk.Label(login,text=caption,bg="white",fg=navy).grid(row=0,column=i,sticky="w")
    ttk.Entry(login,textvariable=account,width=21).grid(row=1,column=0,sticky="ew",padx=(0,12),pady=3)
    auth_choice=ttk.Combobox(login,textvariable=method,width=14,state="readonly",values=METHODS)
    auth_choice.grid(row=1,column=1,sticky="ew")
    tk.Label(login,text="Labels are saved. Enter credentials only during live review.",
             bg="white",fg=muted,font=("Segoe UI",9)).grid(row=2,columnspan=2,sticky="w")
    names = []
    branches = {}
    budgets = {}
    status = tk.Label(wrapper, fg=muted, bg="white", justify="left", wraplength=630,
                      text="Select a row to edit it. Save creates a new JSON file with no credentials.")
    status.grid(row=3, columnspan=2, sticky="w", pady=(7 if compact else 14, 0))
    bottom = tk.Frame(wrapper, bg="white")
    bottom.grid(row=4, columnspan=2, sticky="ew", pady=(6 if compact else 10, 0))

    def notify(message, failed=False):
        status.configure(text=message, fg="#9f3139" if failed else muted)

    def transport(*_):
        ssh = values["transport"].get() == "ssh"
        auth_choice.configure(values=METHODS if ssh else (PASSWORD,))
        values["port"].set("22" if ssh else "443")
        p = values["platform"].get()
        allowed = ssh and p in PAGING
        if not allowed:
            toggles["disable_paging"][0].set(False)
        toggles["disable_paging"][1].configure(state="normal" if allowed else "disabled")

    def select_tables(selected_keys):
        choices.selection_clear(0, "end")
        for n, key in enumerate(names):
            if key in selected_keys:
                choices.selection_set(n)

    def defaults():
        p = values["platform"].get()
        route_scopes.set("")
        selected_trees.set("")
        select_tables(SHARED if p == "auto" else DEFAULT_DATASETS[p])

    def branch_state(selection):
        branches.clear()
        branches.update(selection)
        choices.configure(state="normal")
        choices.delete(0,"end")
        p=values["platform"].get()
        if p=="auto":
            branch_button.configure(text=f"Profiles ({len(branches)})…" if branches else "Profiles…")
            branch_button.pack(side="right",padx=4)
        else:
            branch_button.pack_forget()
        state="disabled" if branches else "normal"
        all_button.configure(state=state)
        defaults_button.configure(state=state)
        if branches:
            names[:]=["version"]
            choices.insert("end","Version first · one approved branch")
            for name,keys in branches.items():
                choices.insert("end",f"{name}  ·  {len(keys)} follow-ups")
            choices.configure(state="disabled")
        else:
            names[:]=list(SHARED if p=="auto" else profile_commands(p))
            for name in names:choices.insert("end",name)
            defaults()

    def choose_profiles():
        from .branch_dialog import choose
        selection=choose(win,branches)
        if selection is not None:
            branch_state(selection)
            notify("Review all branches before connecting." if selection else "Original four-profile plan selected.")

    def refresh_limits():
        label = f"Route limits ({len(budgets)})…" if budgets else "Route limits…"
        limit_button.configure(text=label)
        if values["platform"].get() in route_limits.SUPPORTED or budgets:
            if not limit_button.winfo_manager():
                limit_button.pack(side="right",padx=5)
        else:
            limit_button.pack_forget()

    def set_limits():
        keys = [names[i] for i in choices.curselection()]
        if route_scopes.get().strip():
            if "vrfs" not in keys:
                keys.append("vrfs")
            keys.extend(ROUTE_PREFIX+v.strip() for v in route_scopes.get().split(","))
        try:
            choice = route_limit_dialog.choose(win,values["platform"].get(),keys,budgets)
        except ValueError as exc:
            notify(str(exc), True)
            return
        finally:
            if win.winfo_exists():
                win.grab_set()
        if choice is not None:
            budgets.clear()
            budgets.update(choice)
            refresh_limits()
            notify("Route limits applied to the draft. Review the summary and table commands before collection.")

    def profile(*_):
        p = values["platform"].get()
        route_scope_input.configure(state="normal" if p in PROFILES else "disabled")
        tree_input.configure(state="normal" if p in TREE_PROFILES else "disabled")
        selected_trees.set("")
        api = [kind for kind, platform in API_PROFILES.items() if platform == p]
        inputs["transport"].configure(values=["ssh", *api])
        values["transport"].set("ssh")
        transport()
        toggles["confirm_platform"][0].set(False)
        toggles["disable_paging"][0].set(False)
        toggles["confirm_platform"][1].configure(state="normal" if p in VERSION_PROFILES else "disabled")
        branch_state({})
        refresh_limits()

    def new():
        nonlocal selected
        selected = None
        table.selection_remove(*table.selection())
        budgets.clear()
        values["name"].set("")
        values["host"].set("")
        values["platform"].set("cisco_ios")
        account.set(DEFAULT)
        method.set(PASSWORD)
        next_scopes.set("")
        arp_vpns.set("")
        toggles["seed"][0].set(True)
        for key, flag in evidence.items():
            flag.set(key in DEFAULT_VIA)
        profile()
        apply_button.configure(text="Add device")
        inputs["name"].focus_set()

    def load(*_):
        nonlocal selected
        if not table.selection():
            return
        selected = int(table.selection()[0])
        entry = book.rows[selected]
        budgets.clear()
        budgets.update(entry.get("route_limits",{}))
        account.set(entry.get("account",DEFAULT))
        method.set(entry.get("auth_method",PASSWORD))
        values["platform"].set(entry["platform"])
        profile()
        values["transport"].set(entry["transport"])
        transport()
        for key, value in values.items():
            value.set(str(entry[key]))
        for key, (flag, _) in toggles.items():
            flag.set(entry[key])
        for key, flag in evidence.items():
            flag.set(key in entry.get("via", DEFAULT_VIA))
        if entry.get("branches"):
            branch_state(entry["branches"])
        else:
            select_tables(entry["datasets"])
        route_scopes.set(", ".join(name_of(k) for k in entry["datasets"] if name_of(k)))
        selected_trees.set(", ".join(tag(k) for k in selections(entry["datasets"])))
        next_scopes.set(", ".join(k if peer_scope(k) else name_of(k,VIA_PREFIX)
                                  for k in entry.get("via",[]) if peer_scope(k) or name_of(k,VIA_PREFIX)))
        arp_vpns.set(", ".join(vedge_tables.via(k) for k in entry.get("via",[]) if vedge_tables.via(k)))
        apply_button.configure(text="Apply changes")

    def repaint():
        table.delete(*table.get_children())
        for i, row in enumerate(book.rows):
            table.insert("", "end", iid=str(i), values=(row["name"], row["host"], row["platform"],
                                                        "Yes" if row["seed"] else "No",row.get("account",DEFAULT)))
        counts.configure(text=f"{len(book.rows)} devices  ·  {sum(d['seed'] for d in book.rows)} seeds")
        new()

    def apply_form():
        nonlocal dirty
        row = {k: v.get().strip() for k, v in values.items()}
        if not row["port"].isdecimal() or len(row["port"]) > 5:
            notify("Enter a TCP port from 1 through 65535.", True)
            return False
        row["port"] = int(row["port"])
        row["account"]=account.get().strip()
        row["auth_method"]=method.get()
        if branches:
            row["datasets"]=["version"]
            row["branches"]=dict(branches)
        else:
            row["datasets"] = [names[i] for i in choices.curselection()]
        if route_scopes.get().strip():
            if "vrfs" not in row["datasets"]:
                row["datasets"].append("vrfs")
            row["datasets"].extend(ROUTE_PREFIX+v.strip() for v in route_scopes.get().split(","))
        if selected_trees.get().strip():
            if "vlans" not in row["datasets"]:
                row["datasets"].append("vlans")
            row["datasets"].extend(TREE_PREFIX+v.strip() for v in selected_trees.get().split(","))
        if budgets:
            row["route_limits"] = dict(budgets)
            # IOS has an independently selectable summary. The list box uses
            # catalog order, so place the protected summary before its table.
            if "routes" in budgets and route_limits.SUMMARY in row["datasets"]:
                row["datasets"].remove(route_limits.SUMMARY)
        row.update({k: v[0].get() for k, v in toggles.items()})
        if (selected is not None and book.rows[selected].get("require_vlan_layout")
                and tree_scopes.layout_applies(row["platform"],row["datasets"])):
            row["require_vlan_layout"]=True
        if not row["seed"]:
            choices_via = [key for key, flag in evidence.items() if flag.get()]
            if next_scopes.get().strip():
                for value in next_scopes.get().split(","):
                    value = value.strip()
                    choices_via.append(value if peer_scope(value) else VIA_PREFIX+value)
            if arp_vpns.get().strip():
                choices_via.extend(vedge_tables.VIA_PREFIX+v.strip() for v in arp_vpns.get().split(","))
            if choices_via != list(DEFAULT_VIA):
                row["via"] = choices_via
        try:
            book.apply(row, selected)
        except ValueError as exc:
            notify(str(exc), True)
            return False
        dirty = True
        repaint()
        notify("Device retained in this draft. Add another device or save the inventory.")
        return True

    def remove():
        nonlocal dirty
        if selected is not None:
            book.rows.pop(selected)
            dirty = True
            repaint()
            notify("Device removed from the draft. The original file is unchanged.")

    def import_records(path=None):
        nonlocal dirty
        if not path:
            path = filedialog.askopenfilename(parent=win, title="Load a RelayMap inventory")
        if not path:
            return
        if dirty and not messagebox.askyesno("Load inventory", "Replace the current unsaved draft?", parent=win):
            return
        try:
            rows = read_inventory(path)
            if isinstance(rows,collection_scope.Selection):
                notify("This is a filtered plan. Choose the original inventory to edit devices.",True)
                return
        except (OSError, ValueError, TypeError):
            notify("Cannot load this inventory. Check its IP addresses, column names and selected datasets.", True)
            return
        book.rows = [row.record() for row in rows]
        dirty = False
        repaint()
        notify("Loaded a local copy. Saving will create a new file.")

    def save():
        nonlocal result
        if (selected is not None or values["name"].get() or values["host"].get()) and not apply_form():
            return
        try:
            inventory({"devices": book.rows})
        except ValueError as exc:
            notify(str(exc), True)
            return
        path = filedialog.asksaveasfilename(parent=win, defaultextension=".json",
                                           title="Save as a new JSON inventory")
        if not path:
            return
        try:
            result = save_inventory(book.rows, path)
        except FileExistsError:
            notify("Choose a new file name. The existing inventory was preserved.", True)
            return
        except (OSError, ValueError, TypeError):
            notify("Could not save the JSON inventory. Check the local path.", True)
            return
        win.destroy()

    def cancel():
        if not dirty or messagebox.askyesno("Inventory", "Close without saving this draft?", parent=win):
            win.destroy()

    inputs["platform"].bind("<<ComboboxSelected>>", profile)
    inputs["transport"].bind("<<ComboboxSelected>>", transport)
    table.bind("<<TreeviewSelect>>", load)
    defaults_button=ttk.Button(top,text="Defaults",command=defaults)
    defaults_button.pack(side="right")
    all_button=ttk.Button(top,text="All",width=5,command=lambda:select_tables(names))
    all_button.pack(side="right",padx=5)
    branch_button=ttk.Button(top,text="Profiles…",command=choose_profiles)
    limit_button=ttk.Button(top,text="Route limits…",command=set_limits)
    ttk.Button(buttons, text="New device", command=new).pack(side="left")
    ttk.Button(buttons, text="Remove from draft", command=remove).pack(side="left", padx=6)
    ttk.Button(title, text="Load JSON or CSV…", command=import_records).pack(side="right")
    apply_button = ttk.Button(form, text="Add device", command=apply_form)
    apply_button.grid(row=15, column=0, columnspan=2, sticky="ew", pady=(9, 0))
    tk.Button(bottom, text="Save new inventory", bg=sea, fg="white", padx=12, pady=7,
              relief="flat", command=save).pack(side="right")
    ttk.Button(bottom, text="Cancel", command=cancel).pack(side="right", padx=8)
    win.protocol("WM_DELETE_WINDOW", cancel)
    new()
    if current:
        import_records(current)
    parent.wait_window(win)
    return result
